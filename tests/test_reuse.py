from __future__ import annotations

import gc
import http.client
import json
import os
import socket
import ssl
import threading
import urllib.error

import pytest

from xenia import broker, reuse


LISTED = "api.shop.example.com"
OTHER = "api.infra.example.com"
ADDRESS = "192.0.2.10"
SOURCE = "127.0.0.7"


class Far:
    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.opened = 0
        self.requests = []
        self.sources = []
        self.plan = {}
        self.socks = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                sock, peer = self.listener.accept()
            except OSError:
                return
            self.opened += 1
            self.sources.append(peer[0])
            self.socks.append(sock)
            threading.Thread(target=self._serve, args=(sock, self.opened),
                             daemon=True).start()

    def _serve(self, sock, number):
        stream = sock.makefile("rb")
        served = 0
        try:
            while True:
                line = stream.readline()
                if not line:
                    return
                method, path, _ = line.decode().split(" ", 2)
                headers = {}
                while (raw := stream.readline()) not in (b"\r\n", b""):
                    key, value = raw.decode().split(":", 1)
                    headers[key.lower()] = value.strip()
                body = stream.read(int(headers.get("content-length", 0)))
                self.requests.append((number, method, path, headers, body))
                served += 1
                self.plan.get("before", lambda: None)()
                if self.plan.get("drop_on") == served:
                    sock.shutdown(socket.SHUT_RDWR)
                    sock.close()
                    return
                sock.sendall(self.plan.get("reply", self.answer(b"ok")))
        except OSError:
            return

    @staticmethod
    def answer(body, status="200 OK", extra=""):
        return (f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n"
                f"{extra}\r\n").encode() + body

    def close(self):
        self.listener.close()
        for sock in self.socks:
            sock.close()


@pytest.fixture
def far(monkeypatch):
    server = Far()
    pool = reuse.Pool()
    monkeypatch.setattr(broker, "_pool", pool)
    real = socket.create_connection

    def local(address, timeout=None, source_address=None):
        return real(("127.0.0.1", server.port), timeout, source_address)

    class Context:
        def wrap_socket(self, sock, server_hostname=None):
            return sock

    server.context = Context()

    def secure(self, *args, context=None, **kwargs):
        http.client.HTTPConnection.__init__(self, *args, **kwargs)
        self._context = server.context

    monkeypatch.setattr(broker.socket, "create_connection", local)
    monkeypatch.setattr(http.client.HTTPSConnection, "__init__", secure)
    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    yield server
    pool.clear()
    server.close()


@pytest.fixture
def site(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setenv("XENIA_CONFIG", str(path))
    monkeypatch.setattr(broker, "_egress_cache", {"stamp": None, "rule": {}})
    count = iter(range(1, 100))

    def write(**body):
        path.write_text(json.dumps(body))
        stamp = next(count) * 1_000_000_000
        os.utime(path, ns=(stamp, stamp))

    return write


def send(method="GET", host=LISTED, data=None, owner=("shop-key",),
         pinned=ADDRESS, headers=None, fresh=False):
    return broker._send(f"https://{host}/v1/thing", method, headers or {},
                        data, 5, None, pinned, owner=owner, fresh=fresh)


class Store:
    kind = "memory"

    def get(self, name):
        return f"invented-value-of-{name}"


@pytest.fixture
def shop(conn, monkeypatch):
    monkeypatch.setattr(broker, "_resolved_addresses", lambda host: [ADDRESS])
    broker._metered.clear()
    broker._pending_uses.clear()
    broker.register(conn, "shop-key", backend="memory", hosts=[LISTED],
                    methods=["GET", "POST"])
    broker.grant(conn, "shop-key", LISTED, mutating=True, source="test")
    return conn


def ask(conn, headers=None, path="/v1/thing", **request):
    return broker.fetch(conn, {
        "secret": "shop-key", "url": f"https://{LISTED}{path}",
        "headers": {"X-Key": broker.PLACEHOLDER, **(headers or {})},
        **request}, store=Store(), notify=False)


def ledger(conn):
    return [tuple(row) for row in conn.execute(
        "SELECT status, code FROM secret_use ORDER BY rowid")]


def test_nothing_is_kept_unless_a_host_is_named(site, far):
    site()
    assert send()["raw"] == b"ok"
    assert send()["raw"] == b"ok"
    assert far.opened == 2
    assert far.requests[0][3]["connection"] == "close"


def test_a_named_host_keeps_one_connection(site, far):
    site(reuse={"hosts": [LISTED]})
    answers = [send(), send("POST", data=b"{}"), send()]
    assert [a["raw"] for a in answers] == [b"ok"] * 3
    assert far.opened == 1
    assert [r[1] for r in far.requests] == ["GET", "POST", "GET"]


def test_the_request_is_the_same_but_for_the_connection_header(site, far):
    headers = {"X-Sign": "abc", "Content-Type": "application/json"}
    site()
    send("POST", data=b'{"a":1}', headers=headers)
    site(reuse={"hosts": [LISTED]})
    send("POST", data=b'{"a":1}', headers=headers)
    send("POST", data=b'{"a":1}', headers=headers)
    plain, first, again = [(r[1], r[2], dict(r[3]), r[4])
                           for r in far.requests]
    assert plain[2].pop("connection") == "close"
    assert first[2].pop("connection") == "keep-alive"
    assert again[2].pop("connection") == "keep-alive"
    assert plain == first == again


def test_an_unnamed_host_and_a_wildcard_are_not_kept(site, far):
    site(reuse={"hosts": [LISTED]})
    send(host=OTHER)
    send(host=OTHER)
    site(reuse={"hosts": ["*"]})
    send()
    send()
    assert far.opened == 4


def test_credentials_and_addresses_do_not_share(site, far):
    site(reuse={"hosts": [LISTED]})
    send(owner=("shop-key",))
    send(owner=("infra-key",))
    send(owner=("shop-key",), pinned="192.0.2.11")
    assert far.opened == 3
    send(owner=("shop-key",))
    assert far.opened == 3


def test_an_error_answer_is_read_and_the_connection_kept(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = far.answer(b"no", "403 Forbidden")
    first = send()
    assert (first["status"], first["raw"]) == (403, b"no")
    assert send()["status"] == 403
    assert far.opened == 1


def test_an_empty_answer_leaves_the_connection_usable(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = far.answer(b"")
    assert send()["raw"] == b""
    assert send()["raw"] == b""
    assert far.opened == 1


def test_a_chunked_answer_leaves_the_connection_usable(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                         b"\r\n2\r\nok\r\n0\r\n\r\n")
    assert send()["raw"] == b"ok"
    assert send()["raw"] == b"ok"
    assert far.opened == 1


def test_a_far_side_that_says_close_is_not_kept(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = far.answer(b"ok", extra="Connection: close\r\n")
    send()
    assert len(broker._pool) == 0


def test_a_body_over_the_cap_is_not_kept(site, far, monkeypatch):
    site(reuse={"hosts": [LISTED]})
    monkeypatch.setattr(broker.config, "FETCH_MAX_BYTES", 4)
    far.plan["reply"] = far.answer(b"0123456789")
    assert send()["raw"] == b"01234"
    assert len(broker._pool) == 0


def test_a_connection_the_far_side_closed_is_not_used(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    far.socks[0].shutdown(socket.SHUT_RDWR)
    (held,) = broker._pool._idle.values()
    for _ in range(200):
        if not reuse.quiet(held[0].sock):
            break
        threading.Event().wait(0.01)
    assert send("POST", data=b"{}")["raw"] == b"ok"
    assert far.opened == 2
    assert [r[1] for r in far.requests] == ["GET", "POST"]


def test_a_write_lost_on_a_kept_connection_is_never_sent_again(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    far.plan["drop_on"] = 2
    with pytest.raises((http.client.RemoteDisconnected, ConnectionError,
                        urllib.error.URLError)):
        send("POST", data=b"{}")
    assert [r[1] for r in far.requests] == ["GET", "POST"]
    assert far.opened == 1


def test_the_transport_never_repeats_a_read_by_itself(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    far.plan["drop_on"] = 2
    with pytest.raises(reuse.Lost, match="kept connection closed"):
        send()
    assert len(far.requests) == 2
    assert send(fresh=True)["raw"] == b"ok"
    assert far.opened == 2


def test_a_read_lost_on_a_kept_connection_is_asked_once_more(
        site, far, shop):
    site(reuse={"hosts": [LISTED]})
    ask(shop)
    far.plan["drop_on"] = 2
    answer = ask(shop)
    assert (answer["status"], answer["body"]) == (200, "ok")
    assert any("asked twice" in warning for warning in answer["warnings"])
    assert far.opened == 2
    assert len(far.requests) == 3
    assert ledger(shop) == [(200, None), (None, "sent-outcome-unknown"),
                            (200, None)]


def test_every_attempt_counts_against_the_quota(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    broker.set_quota(shop, "shop-key", max_requests=3, per_s=3600)
    ask(shop)
    far.plan["drop_on"] = 2
    assert ask(shop)["status"] == 200
    assert broker.quota_left(shop, "shop-key")["used_requests"] == 3
    assert ask(shop)["code"] == "quota"
    assert len(far.requests) == 3


def test_a_spent_quota_stops_the_second_attempt(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    broker.set_quota(shop, "shop-key", max_requests=2, per_s=3600)
    ask(shop)
    far.plan["drop_on"] = 2
    answer = ask(shop)
    assert answer["code"] == "sent-outcome-unknown"
    assert any("not asked a second time" in warning
               for warning in answer["warnings"])
    assert len(far.requests) == 2
    assert ledger(shop) == [(200, None), (None, "sent-outcome-unknown")]
    assert broker.quota_left(shop, "shop-key")["used_requests"] == 2


def test_a_write_lost_on_a_kept_connection_is_recorded_once(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    ask(shop)
    far.plan["drop_on"] = 2
    answer = ask(shop, method="POST", body={"count": 1})
    assert answer["code"] == "sent-outcome-unknown"
    assert len(far.requests) == 2
    assert ledger(shop) == [(200, None), (None, "sent-outcome-unknown")]


def test_a_read_lost_on_a_new_connection_is_not_asked_again(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["drop_on"] = 1
    with pytest.raises((http.client.RemoteDisconnected, ConnectionError)):
        send()
    assert len(far.requests) == 1


def test_a_read_that_times_out_is_not_asked_again(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    far.plan["reply"] = b""
    with pytest.raises(TimeoutError):
        broker._send(f"https://{LISTED}/v1/thing", "GET", {}, None, 0.2,
                     None, ADDRESS, owner=("shop-key",))
    assert len(far.requests) == 2
    assert len(broker._pool) == 0


def test_a_write_wants_a_fresher_connection_than_a_read(site, far,
                                                         monkeypatch):
    site(reuse={"hosts": [LISTED], "idle_read": 20, "idle_write": 5})
    now = {"t": 1000.0}
    monkeypatch.setattr(reuse.time, "monotonic", lambda: now["t"])
    send()
    now["t"] += 6
    send()
    assert far.opened == 1
    now["t"] += 6
    send("POST", data=b"{}")
    assert far.opened == 2
    now["t"] += 21
    send()
    assert far.opened == 3


def test_a_connection_is_dropped_at_its_greatest_age(site, far, monkeypatch):
    site(reuse={"hosts": [LISTED], "max_age": 30})
    now = {"t": 1000.0}
    monkeypatch.setattr(reuse.time, "monotonic", lambda: now["t"])
    for _ in range(4):
        send()
        now["t"] += 11
    assert far.opened == 2


def test_calls_at_the_same_time_each_have_their_own(site, far):
    site(reuse={"hosts": [LISTED], "keep": 3})
    failures = []

    def many():
        try:
            for _ in range(20):
                assert send()["raw"] == b"ok"
        except BaseException as exc:
            failures.append(exc)

    workers = [threading.Thread(target=many) for _ in range(6)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert failures == []
    assert len(far.requests) == 120
    assert far.opened < 120
    assert len(broker._pool) <= 3


@pytest.mark.skipif(not os.path.exists("/proc/net"),
                    reason="needs all of 127/8 on the loopback")
def test_a_direct_connection_is_not_used_where_the_egress_source_is_due(
        site, far):
    egress = {"source": SOURCE, "hosts": [LISTED]}
    site(reuse={"hosts": [LISTED]})
    send()
    site(reuse={"hosts": [LISTED]}, egress=egress)
    send()
    send()
    assert far.sources == ["127.0.0.1", SOURCE]
    site(reuse={"hosts": [LISTED]})
    send()
    assert far.opened == 2
    assert far.requests[-1][0] == 1


def test_a_bad_reuse_rule_leaves_egress_alone(site, far):
    egress = {"source": SOURCE, "hosts": [LISTED]}
    for bad in ({"hosts": [LISTED], "idle_read": "soon"}, [LISTED],
                {"hosts": LISTED}, {"hosts": [LISTED], "keep": 0},
                {"hosts": [LISTED], "keep": 33},
                {"hosts": [LISTED], "idle_read": 121},
                {"hosts": [LISTED], "idle_write": float("nan")},
                {"hosts": [LISTED], "max_age": float("inf")}):
        site(reuse=bad, egress=egress)
        assert broker._egress_rule()["source"] == SOURCE
        assert not broker._egress_cache["reuse"]


@pytest.mark.parametrize("hosts", [[], [LISTED]])
def test_interim_answers_are_passed_over_for_the_final_one(site, far, hosts):
    site(reuse={"hosts": hosts})
    far.plan["reply"] = (
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
        + far.answer(b"done"))
    for _ in range(2):
        answer = send()
        assert (answer["status"], answer["raw"]) == (200, b"done")
        assert "Link" not in answer["headers"]
    assert far.opened == (1 if hosts else 2)


def test_interim_answers_without_end_are_an_error(site, far):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = b"HTTP/1.1 102 Processing\r\n\r\n" * 40
    with pytest.raises(http.client.BadStatusLine, match="only interim"):
        send()
    assert len(broker._pool) == 0


@pytest.mark.parametrize("reply", [
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\n\r\n",
    b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n"
    b"\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
    b"Transfer-Encoding: gzip, chunked\r\n\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nbroken line\r\n"
    b"Transfer-Encoding: chunked\r\n\r\nok",
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n"
    b"Content-Length: 4\r\n\r\nmore",
])
def test_an_answer_whose_end_is_in_doubt_is_not_kept(site, far, reply):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = reply
    send()
    assert len(broker._pool) == 0


def test_nothing_of_a_call_stays_with_its_connection(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    far.plan["reply"] = far.answer(
        b"body-marker", extra="Set-Cookie: session=cookie-marker\r\n")
    assert ask(shop, path="/v1/path-marker")["status"] == 200
    ((held,),) = broker._pool._idle.values()
    seen, waiting = set(), [held]
    while waiting:
        found = waiting.pop()
        if id(found) in seen or isinstance(
                found, (type, type(gc), type(ask))):
            continue
        seen.add(id(found))
        assert "marker" not in str(found)
        assert "invented-value" not in str(found)
        assert not isinstance(found, (http.client.HTTPConnection,
                                      http.client.HTTPResponse))
        waiting.extend(gc.get_referents(found))


def test_a_read_with_a_body_has_a_connection_of_its_own(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    send(data=b"{}")
    assert far.opened == 2
    assert far.requests[1][3]["connection"] == "close"


@pytest.mark.parametrize("name", [
    "Content-Length", "transfer-encoding", "Connection", "Keep-Alive",
    "Proxy-Connection", "TE", "Trailer", "Upgrade"])
def test_a_caller_does_not_set_framing_headers(site, far, shop, name):
    answer = ask(shop, headers={name: "0"})
    assert answer["code"] == "off-policy"
    assert f"xenia sets {name} itself" in answer["refused"]
    assert far.requests == []


@pytest.mark.parametrize("headers", [
    {"Content-Length ": "0"}, {"Host\t": "api.infra.example.com"},
    {"X-A:": "b"}, {"": "b"}, {"X-A": "b\r\nX-B: c"},
    {"X-A": "b\n Content-Length: 0"}, {"X-A": "b\0"}])
def test_a_header_that_could_hide_another_is_refused(site, far, shop, headers):
    answer = ask(shop, headers=headers)
    assert answer["code"] == "malformed"
    assert far.requests == []


def test_a_signing_scheme_does_not_set_framing_headers(
        site, far, shop, monkeypatch):
    broker.set_profile(shop, "shop-key", "default", {
        "scheme": "hmac", "template": "{body}"})

    def sign(profile, context):
        context.headers["Content-Length"] = "0"
        return "signature"

    monkeypatch.setattr(broker.signing, "sign", sign)
    answer = ask(shop, headers={"X-Sign": "{{sign}}"}, method="POST",
                 body={"count": 1})
    assert answer["code"] == "off-policy"
    assert "Content-Length" in answer["refused"]
    assert far.requests == []


def test_a_new_approval_or_value_starts_a_new_connection(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    ask(shop)
    ask(shop)
    assert far.opened == 1
    broker.revoke(shop, "shop-key")
    broker.grant(shop, "shop-key", LISTED, mutating=True, source="test")
    ask(shop)
    assert far.opened == 2
    broker.register(shop, "shop-key", backend="memory", hosts=[LISTED],
                    methods=["GET", "POST"])
    ask(shop)
    assert far.opened == 3


def test_the_sweep_closes_connections_whose_approval_ended(site, far, shop):
    site(reuse={"hosts": [LISTED]})
    ask(shop)
    assert broker.sweep_kept(shop) == 0
    assert len(broker._pool) == 1
    broker.revoke(shop, "shop-key")
    assert broker.sweep_kept(shop) == 1
    assert len(broker._pool) == 0


def test_turning_reuse_off_closes_what_was_kept(site, far):
    site(reuse={"hosts": [LISTED]})
    send()
    assert len(broker._pool) == 1
    site()
    broker._egress_rule()
    assert len(broker._pool) == 0


def test_a_call_under_way_when_the_pool_is_cleared_is_not_kept(site, far):
    site(reuse={"hosts": [LISTED]})
    broker._egress_rule()
    far.plan["before"] = broker._pool.clear
    assert send()["raw"] == b"ok"
    assert len(broker._pool) == 0


def test_the_pool_has_a_limit_over_all_its_keys(site, far, monkeypatch):
    site(reuse={"hosts": [LISTED]})
    monkeypatch.setattr(broker._pool, "most", 3)
    for number in range(5):
        send(owner=(f"key-{number}",))
    assert [key[3] for key in broker._pool._idle] == [
        ("key-2",), ("key-3",), ("key-4",)]


def test_idle_connections_expire_without_another_call(site, far, monkeypatch):
    site(reuse={"hosts": [LISTED], "idle_read": 10})
    now = {"t": 1000.0}
    monkeypatch.setattr(reuse.time, "monotonic", lambda: now["t"])
    send()
    now["t"] += 9
    assert broker._pool.expire() == 0
    now["t"] += 2
    assert broker._pool.expire() == 1
    assert len(broker._pool) == 0


def test_the_server_expires_and_closes_kept_connections(
        site, far, tmp_path, monkeypatch):
    site(reuse={"hosts": [LISTED], "idle_read": 0.2})
    monkeypatch.setattr(broker, "KEPT_SWEEP_S", 0.02)
    server = broker.Server(path=str(tmp_path / "b.sock"),
                           db_path=tmp_path / "audit.db")
    server.start()
    try:
        send()
        for _ in range(500):
            if not len(broker._pool):
                break
            threading.Event().wait(0.01)
        assert len(broker._pool) == 0
        site(reuse={"hosts": [LISTED]})
        send()
        assert len(broker._pool) == 1
    finally:
        server.stop()
    assert len(broker._pool) == 0


@pytest.mark.parametrize("hosts", [[], [LISTED]])
@pytest.mark.parametrize("failure,code", [
    (ConnectionRefusedError("refused"), "unavailable"),
    (TimeoutError("timed out"), "timeout"),
    (ssl.SSLCertVerificationError("certificate has expired"), "unavailable"),
])
def test_a_call_that_never_connected_is_not_called_sent(
        site, far, shop, monkeypatch, hosts, failure, code):
    site(reuse={"hosts": hosts})
    broker.set_quota(shop, "shop-key", max_requests=1, per_s=3600)

    def fail(*_args, **_kwargs):
        raise failure

    if isinstance(failure, ssl.SSLError):
        monkeypatch.setattr(far.context, "wrap_socket", fail)
    else:
        monkeypatch.setattr(broker.socket, "create_connection", fail)
    for _ in range(2):
        answer = ask(shop, method="POST", body={"count": 1})
        assert answer["code"] == code
        assert f"no connection to {LISTED}" in answer["refused"]
        assert "This request was not sent" in answer["refused"]
    assert far.requests == []
    assert ledger(shop) == [(None, code)] * 2
    assert broker.quota_left(shop, "shop-key")["used_requests"] == 0


@pytest.mark.parametrize("hosts", [[], [LISTED]])
def test_a_url_that_makes_no_request_is_malformed(site, far, shop, hosts):
    site(reuse={"hosts": hosts})
    ask(shop)
    answer = ask(shop, path="/v1/two words")
    assert answer["code"] == "malformed"
    assert "not sent" in answer["refused"]
    assert len(far.requests) == 1


@pytest.mark.parametrize("hosts", [[], [LISTED]])
def test_a_write_dropped_after_it_was_sent_stays_unknown(
        site, far, shop, hosts):
    site(reuse={"hosts": hosts})
    broker.set_quota(shop, "shop-key", max_requests=1, per_s=3600)
    far.plan["drop_on"] = 1
    answer = ask(shop, method="POST", body={"count": 1})
    assert answer["code"] == "sent-outcome-unknown"
    assert "refused" not in answer
    assert len(far.requests) == 1
    assert broker.quota_left(shop, "shop-key")["used_requests"] == 1


def test_a_write_cut_off_part_way_stays_unknown(site, far, shop, monkeypatch):
    site(reuse={"hosts": []})
    real = http.client.HTTPConnection.send

    def cut(self, data):
        real(self, data[:20])
        raise BrokenPipeError("cut off")

    monkeypatch.setattr(http.client.HTTPConnection, "send", cut)
    answer = ask(shop, method="POST", body={"count": 1})
    assert answer["code"] == "sent-outcome-unknown"


def test_a_second_attempt_that_cannot_connect_leaves_the_first_on_record(
        site, far, shop, monkeypatch):
    site(reuse={"hosts": [LISTED]})
    broker.set_quota(shop, "shop-key", max_requests=9, per_s=3600)
    ask(shop)
    far.plan["drop_on"] = 2

    def fail(*_args, **_kwargs):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(broker.socket, "create_connection", fail)
    assert ask(shop)["code"] == "unavailable"
    assert ledger(shop) == [(200, None), (None, "sent-outcome-unknown"),
                            (None, "unavailable")]
    assert broker.quota_left(shop, "shop-key")["used_requests"] == 2
