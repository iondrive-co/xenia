from __future__ import annotations

import http.client
import selectors
import ssl
import threading
import time
import urllib.error
from typing import Any, Callable, NamedTuple

READS = frozenset({"GET", "HEAD"})
GONE = (http.client.RemoteDisconnected, ConnectionResetError,
        ConnectionAbortedError, BrokenPipeError)

TIMES = {"idle_read": (20, 120), "idle_write": (5, 120), "max_age": (300, 3600)}
MOST_PER_KEY = 32
MOST_KEPT = 64
MOST_INTERIM = 16


class Lost(ConnectionError):
    pass


def rule_from(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw.get("hosts"):
        return {}
    if not isinstance(raw["hosts"], list):
        return {}
    hosts = {str(h).lower().rstrip(".") for h in raw["hosts"]}
    if "*" in hosts:
        return {}
    rule = {"hosts": hosts, "keep": int(raw.get("keep", 8))}
    if not 1 <= rule["keep"] <= MOST_PER_KEY:
        return {}
    for name, (usual, most) in TIMES.items():
        rule[name] = float(raw.get(name, usual))
        if not 0 <= rule[name] <= most:
            return {}
    return rule


def quiet(sock) -> bool:
    try:
        with selectors.DefaultSelector() as watch:
            watch.register(sock, selectors.EVENT_READ)
            return not watch.select(0)
    except (OSError, ValueError, KeyError, AttributeError):
        return False


def _drained(stream, sock) -> bool:
    try:
        sock.settimeout(0)
        return not stream.peek(1)
    except (BlockingIOError, ssl.SSLWantReadError):
        return True
    except (OSError, ValueError, AttributeError):
        return False


class Answer(http.client.HTTPResponse):
    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self._wire = sock
        self._clean = False

    def _read_status(self):
        for _ in range(MOST_INTERIM):
            found = super()._read_status()
            if found[1] == 101 or not 100 <= found[1] < 200:
                return found
            http.client.parse_headers(self.fp)
        raise http.client.BadStatusLine("only interim responses arrived")

    def _close_conn(self):
        wire, self._wire = self._wire, None
        if wire is not None and self.will_close is False:
            self._clean = _drained(self.fp, wire)
        super()._close_conn()

    def _framed(self) -> bool:
        if self.status < 200 or self.version != 11 \
                or self.will_close is not False or self.headers.defects:
            return False
        lengths = self.headers.get_all("Content-Length") or []
        codings = self.headers.get_all("Transfer-Encoding") or []
        bodiless = self.status in (204, 304)
        if codings:
            return self.chunked and len(codings) == 1 and not lengths \
                and not bodiless
        if lengths:
            return len(lengths) == 1 and lengths[0].isascii() \
                and lengths[0].isdigit()
        return bodiless or self._method == "HEAD"

    def settled(self) -> bool:
        if not self._framed():
            return False
        if self.length == 0:
            self.read()
        return self.isclosed() and self._clean


class Lease:
    def __init__(self, pool: "Pool", key: tuple, conn, born: float,
                 rule: dict[str, Any], generation: int):
        self.pool = pool
        self.key = key
        self.conn = conn
        self.born = born
        self.rule = rule
        self.generation = generation
        self.response = None

    def ask(self, req):
        self.response = _ask(self.conn, req)
        self.response.url = req.get_full_url()
        self.response.msg = self.response.reason
        return self.response

    def close(self) -> None:
        self.finish(False)

    def finish(self, whole: bool) -> None:
        conn, self.conn = self.conn, None
        response, self.response = self.response, None
        if conn is None:
            return
        sock = None
        try:
            if whole and conn.sock is not None and response.settled():
                sock, conn.sock = conn.sock, None
        finally:
            conn.close()
        if sock is not None:
            self.pool.give(self.key, sock, self.born, self.rule,
                           self.generation)


class Kept(NamedTuple):
    sock: Any
    born: float
    since: float
    until: float


class Pool:
    def __init__(self, most: int = MOST_KEPT):
        self.most = most
        self.generation = 0
        self._idle: dict[tuple, list[Kept]] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return self._count()

    def _count(self) -> int:
        return sum(map(len, self._idle.values()))

    def take(self, key: tuple, rule: dict[str, Any], write: bool) -> Kept | None:
        now = time.monotonic()
        while True:
            with self._lock:
                self._expire(now)
                held = self._idle.get(key)
                if not held or write and now - held[-1].since > rule["idle_write"]:
                    return None
                kept = held.pop()
                if not held:
                    del self._idle[key]
            if quiet(kept.sock):
                return kept
            kept.sock.close()

    def give(self, key: tuple, sock, born: float, rule: dict[str, Any],
             generation: int) -> None:
        now = time.monotonic()
        until = min(now + rule["idle_read"], born + rule["max_age"])
        with self._lock:
            if generation != self.generation or now > until:
                sock.close()
                return
            self._expire(now)
            held = self._idle.setdefault(key, [])
            held.append(Kept(sock, born, now, until))
            if len(held) > rule["keep"]:
                held.pop(0).sock.close()
            while self._count() > self.most:
                oldest = min(self._idle, key=lambda k: self._idle[k][0].since)
                self._idle[oldest].pop(0).sock.close()
                if not self._idle[oldest]:
                    del self._idle[oldest]

    def _only(self, wanted: Callable[[tuple, Kept], bool]) -> int:
        dropped = 0
        for key in list(self._idle):
            fresh = []
            for kept in self._idle[key]:
                if wanted(key, kept):
                    fresh.append(kept)
                else:
                    kept.sock.close()
                    dropped += 1
            if fresh:
                self._idle[key] = fresh
            else:
                del self._idle[key]
        return dropped

    def _expire(self, now: float) -> int:
        return self._only(lambda _key, kept: now <= kept.until)

    def expire(self) -> int:
        now = time.monotonic()
        with self._lock:
            return self._only(
                lambda _key, kept: now <= kept.until and quiet(kept.sock))

    def retain(self, wanted: Callable[[tuple], bool]) -> int:
        with self._lock:
            return self._only(lambda key, _kept: wanted(key))

    def clear(self) -> None:
        with self._lock:
            self.generation += 1
            self._only(lambda _key, _kept: False)


def _ask(conn, req):
    headers = dict(req.unredirected_hdrs)
    headers.update({k: v for k, v in req.headers.items() if k not in headers})
    headers = {name.title(): value for name, value in headers.items()}
    headers["Connection"] = "keep-alive"
    try:
        conn.request(req.get_method(), req.selector, req.data, headers)
    except OSError as exc:
        raise urllib.error.URLError(exc) from exc
    return conn.getresponse()


def send(pool: Pool, rule: dict[str, Any], generation: int, key: tuple, req,
         make: Callable[[], Any], route: Callable[[Any], str],
         wanted: str, fresh: bool = False):
    write = req.get_method() not in READS
    conn = make()
    kept = None if fresh else pool.take((*key, wanted), rule, write)
    if kept is not None:
        conn.sock = kept.sock
        lease = Lease(pool, (*key, wanted), conn, kept.born, rule, generation)
        try:
            kept.sock.settimeout(req.timeout)
            return lease.ask(req), lease
        except BaseException as exc:
            lease.close()
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if write or not isinstance(reason, GONE):
                raise
            raise Lost(f"a kept connection closed before any answer came "
                       f"({type(reason).__name__}: {reason})") from exc
    try:
        try:
            conn.connect()
        except OSError as exc:
            raise urllib.error.URLError(exc) from exc
        lease = Lease(pool, (*key, route(conn.sock)), conn, time.monotonic(),
                      rule, generation)
        return lease.ask(req), lease
    except BaseException:
        conn.close()
        raise
