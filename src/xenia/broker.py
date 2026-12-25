"""The credential broker: the only part of xenia that reads a secret value.

An agent names a credential and says where it goes. The broker decides whether
it may, reads the value, makes the request, and returns the response. The
value is never returned, never written to the database, and never leaves this
process: the filled-in request is built in `_resolve` and passed straight to
the HTTP client, while what gets stored and quoted back is the template. The
scrub over the response is the second line of defence, not the first.

This runs in the service. The MCP server is a client of the socket here — it
makes no request, opens no store and holds no value.
"""

from __future__ import annotations

import base64
import contextlib
import fnmatch
import hashlib
import http.client
import ipaddress
import ssl
import json
import os
import posixpath
import re
import shlex
import socket
import sqlite3
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from . import config, policy as bodies, providers, reuse, signing, vault

PLACEHOLDER = "{{secret}}"

#: `{{secret}}`, `{{secret:name}}`, `{{sign}}`, `{{sign:profile}}`.
PLACEHOLDER_RE = re.compile(
    r"\{\{(secret|sign)(?::([A-Za-z0-9_.\-]+))?\}\}")

#: The machine-readable half of every refusal. A program branches on these; the
#: prose beside them is what makes a refusal actionable for an agent, and both
#: are always present. Adding a code is a protocol change — see PROTOCOL_VERSION.
CODES = {
    "unapproved": "no live grant covers this credential, host and method",
    "off-policy": "the credential is registered, and not for this",
    "no-value": "registered, but the credential store holds no value for it",
    "unavailable": "xenia cannot do this here — a missing signing scheme, a "
                   "locked store, a busy database, a service that is not "
                   "running, a host that cannot be reached. Nothing was sent",
    "timeout": "no connection inside the timeout. Nothing was sent",
    "sent-outcome-unknown": "the request went out and no answer came back. "
                            "Whether the far side acted on it is NOT known "
                            "from here, so it must not simply be repeated",
    "malformed": "the request could not be understood",
    "quota": "the credential's byte or request quota for its window is "
             "spent. A refusal sent nothing; a download cut by it is an "
             "error, and the bytes that did arrive are not the object",
}

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_METHODS = ("GET", "HEAD")

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

#: Headers never passed back. A cookie is a credential the far side minted,
#: and the agent has no more business holding one of those than the token it
#: was made from.
DROPPED_HEADERS = frozenset({"set-cookie", "set-cookie2"})

#: Headers the caller does not get to choose. `Host` is the routing decision
#: on a shared address: the policy binds the hostname in the URL, and a Host
#: header of the agent's own would send the credential to a different virtual
#: host at the same place while every check still passed.
CALLER_MAY_NOT_SET = frozenset({"host"})

FRAMING_HEADERS = frozenset({
    "connection", "content-length", "keep-alive", "proxy-connection", "te",
    "trailer", "transfer-encoding", "upgrade"})
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")

#: The pseudo-host a signature-only use is approved against. There is no
#: hostname in a `sign` call, and a grant has to be scoped to something.
SIGN_SCOPE = "(sign)"


_clock = threading.local()


class Timing:
    STAGES = ("keyring", "sign", "upstream", "bookkeep")

    def __init__(self, accepted: tuple[float, float] | None = None) -> None:
        self.began = time.monotonic()
        self.accepted, self.received_wall = accepted or (self.began, time.time())
        self.spent = dict.fromkeys(self.STAGES, 0.0)

    def report(self) -> dict:
        ended = time.monotonic()
        staged = sum(self.spent.values())

        def ms(seconds: float) -> float:
            return round(max(0.0, seconds) * 1000, 1)

        return {"received_wall_ms": int(self.received_wall * 1000),
                "queued_ms": ms(self.began - self.accepted),
                "approval_ms": ms(ended - self.began - staged),
                **{f"{stage}_ms": ms(spent)
                   for stage, spent in self.spent.items()},
                "total_ms": ms(ended - self.accepted)}


@contextlib.contextmanager
def _stage(name: str):
    timing = getattr(_clock, "current", None)
    began = time.monotonic()
    try:
        yield
    finally:
        if timing is not None:
            timing.spent[name] += time.monotonic() - began


def _timed(work, accepted: tuple[float, float] | None) -> dict:
    timing = Timing(accepted)
    previous = getattr(_clock, "current", None)
    _clock.current = timing
    try:
        reply = work()
    finally:
        _clock.current = previous
    reply["timing"] = timing.report()
    return reply


class BrokerError(RuntimeError):
    """The broker could not be reached, or would not answer."""


def utcnow() -> datetime:
    from . import ingest
    return datetime.fromisoformat(ingest.utcnow())


def stamp(when: datetime) -> str:
    return when.isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------
# The registry: which credentials exist, and where each may be sent
# --------------------------------------------------------------------------

def methods_for(methods: list[str] | None) -> list[str]:
    """The methods a policy may name, normalised — or a refusal naming the typo.

    Separate from `register` so a caller holding a value can find out whether
    the policy will be accepted before it puts anything in the store.
    """
    out = [m.upper() for m in (methods or DEFAULT_METHODS)]
    unknown = [m for m in out if m not in METHODS]
    if unknown:
        raise ValueError(f"not an HTTP method: {', '.join(unknown)}")
    return out


def register(conn, name: str, *, backend: str | None = None,
             hosts: list[str] | None = None,
             methods: list[str] | None = None,
             paths: list[str] | None = None, note: str | None = None,
             service: str | None = None, scope: list[str] | None = None,
             verified_at: str | None = None,
             expires_hint: str | None = None) -> dict:
    """Record a credential xenia may use. The value is not passed here."""
    if not name or not name.strip():
        raise ValueError("a credential needs a name")
    methods = methods_for(methods)

    if service and not body_policy_of(entry(conn, name)):
        # Naming a service says this credential does more than read: a harmless
        # call and a damaging one there share a host and a method, so route
        # policy alone cannot separate them.
        raise ValueError(
            f"'{name}' names a service ({service}) and has no body policy, so "
            f"nothing here could tell one of its requests from another. Set "
            f"the actions it may take first:\n"
            f"    xenia secret body {name} < policy.json")

    hosts = list(hosts or [])
    now = stamp(utcnow())
    conn.execute(
        "INSERT INTO secret (name, backend, hosts, methods, paths, note, "
        "                    created_at, service, scope, scope_verified_at, "
        "                    expires_hint) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (name) DO UPDATE SET backend = excluded.backend, "
        "  hosts = excluded.hosts, methods = excluded.methods, "
        "  paths = excluded.paths, note = excluded.note, "
        "  service = excluded.service, scope = excluded.scope, "
        "  scope_verified_at = excluded.scope_verified_at, "
        "  expires_hint = excluded.expires_hint",
        (name, backend or vault.configured_kind(), json.dumps(hosts),
         json.dumps(methods), json.dumps(paths) if paths else None, note, now,
         service, json.dumps(scope) if scope else None, verified_at,
         expires_hint))
    conn.commit()
    return dict(entry(conn, name) or {})


def set_profile(conn, name: str, profile: str,
                config_json: dict) -> tuple[dict, list[dict]]:
    """Store one signing profile on a credential.

    Both the scheme and the string it signs live here rather than in the
    caller's request: a caller that chooses what gets signed could have
    arbitrary bytes signed with the key.
    """
    if entry(conn, name) is None:
        raise ValueError(f"no credential called '{name}'")
    scheme = config_json.get("scheme")
    if not isinstance(scheme, str) or scheme not in signing.schemes():
        raise ValueError(f"no signing scheme called {scheme!r} — xenia has: "
                         f"{', '.join(sorted(signing.schemes()))}")
    conn.execute("BEGIN IMMEDIATE")
    with conn:
        row = entry(conn, name)
        if row is None:
            raise ValueError(f"no credential called '{name}'")
        try:
            held = json.loads(row["schemes"]) if row["schemes"] else {}
        except (TypeError, ValueError):
            held = {}
        if not isinstance(held, dict):
            held = {}
        if profile in held and (json.dumps(held[profile], sort_keys=True)
                                == json.dumps(config_json, sort_keys=True)):
            return held, []
        held[profile] = config_json
        conn.execute("UPDATE secret SET schemes = ? WHERE name = ?",
                     (json.dumps(held), name))
        return held, _revoke_grants_for_profile(conn, name, profile)


def _revoke_grants_for_profile(conn, name: str, profile: str) -> list[dict]:
    now = stamp(utcnow())
    covering = [dict(row) for row in conn.execute(
        "SELECT * FROM secret_grant WHERE name = ? AND host = ? "
        "  AND revoked_at IS NULL AND ceiling_at > ? ORDER BY id",
        (name, SIGN_SCOPE, now)).fetchall() if grant_covers(row, profile)]
    conn.executemany("UPDATE secret_grant SET revoked_at = ? WHERE id = ?",
                     [(now, row["id"]) for row in covering])
    return [row for row in covering if row["expires_at"] > now]


def body_policy_of(row) -> dict:
    if row is None:
        return {}
    return bodies.load(row["body_policy"])


def _require_policy_support(actions: dict) -> None:
    try:
        reply = request({"op": "ping"}, timeout=2)
    except (BrokerError, OSError, ValueError) as exc:
        raise ValueError(f"cannot verify the broker's policy support: {exc}") from exc
    keys = reply.get("action_keys") if isinstance(reply, dict) and reply.get("ok") else None
    if not isinstance(keys, list) or not all(
            key in keys for action in actions.values() for key in action):
        raise ValueError("the broker cannot confirm support for these policy "
                         "rules. Restart xenia and try again")


def set_body_policy(conn, name: str, policy: dict) -> dict:
    """Store the actions a credential may take.

    Validated on the way in: a policy that cannot be read is a policy nobody
    finds out is broken until the call it should have refused.
    """
    if entry(conn, name) is None:
        raise ValueError(f"no credential called '{name}'")
    actions = bodies.validate(policy)
    if bodies.needs_v2(actions) and _database_of(conn) == str(config.db_path().resolve()):
        _require_policy_support(actions)
    conn.execute("UPDATE secret SET body_policy = ? WHERE name = ?",
                 (bodies.dump(policy), name))
    conn.commit()
    return policy


def forget(conn, name: str) -> bool:
    cursor = conn.execute("DELETE FROM secret WHERE name = ?", (name,))
    conn.execute("DELETE FROM secret_grant WHERE name = ?", (name,))
    conn.commit()
    return cursor.rowcount > 0


def entry(conn, name: str):
    return conn.execute("SELECT * FROM secret WHERE name = ?", (name,)).fetchone()


def rename(conn, name: str, to: str) -> None:
    """Give a credential a different name, and take its history with it.

    The grants and the uses move too: it is the same credential, and a history
    left behind under a name nothing answers to would say it had never been
    used.

    The new row goes in before the old one comes out, because `secret_grant`
    references the name and a grant orphaned for even one statement is a grant
    the foreign key deletes.
    """
    to = (to or "").strip()
    if not to:
        raise ValueError("a credential needs a name")
    row = entry(conn, name)
    if row is None:
        raise ValueError(f"no credential called '{name}'")
    if to == name:
        return
    if entry(conn, to) is not None:
        raise ValueError(f"there is already a credential called '{to}'")

    columns = list(row.keys())
    conn.execute(
        f"INSERT INTO secret ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' * len(columns))})",
        [to if column == "name" else row[column] for column in columns])
    conn.execute("UPDATE secret_grant SET name = ? WHERE name = ?", (to, name))
    conn.execute("UPDATE secret_use SET name = ? WHERE name = ?", (to, name))
    conn.execute("DELETE FROM secret WHERE name = ?", (name,))
    conn.commit()


def registry(conn) -> list[dict]:
    return [_readable(row) for row in
            conn.execute("SELECT * FROM secret ORDER BY name")]


def _readable(row) -> dict:
    out = dict(row)
    out["hosts"] = json.loads(out.get("hosts") or "[]")
    out["methods"] = json.loads(out.get("methods") or "[]")
    out["paths"] = json.loads(out["paths"]) if out.get("paths") else None
    out["scope"] = json.loads(out["scope"]) if out.get("scope") else None
    try:
        out["schemes"] = (sorted(json.loads(out["schemes"]))
                          if out.get("schemes") else [])
    except (TypeError, ValueError):
        out["schemes"] = []
    out["scope_stale"] = scope_is_stale(out.get("scope_verified_at"))
    out["actions"] = bodies.describe(body_policy_of(row))
    return out


def scope_is_stale(verified_at: str | None) -> bool:
    """Whether a scope check is old enough to have stopped being evidence.

    A scope verified eleven months ago is a label rather than a fact, and
    never verified counts as stale.
    """
    if not verified_at:
        return True
    try:
        age = utcnow() - datetime.fromisoformat(verified_at)
    except (TypeError, ValueError):
        return True
    return age > timedelta(days=config.SCOPE_MAX_AGE_DAYS)


# --------------------------------------------------------------------------
# Grants: one human approval, with two clocks on it
# --------------------------------------------------------------------------

def default_window(mutating: bool) -> float:
    return (config.GRANT_WRITE_SECONDS if mutating
            else config.GRANT_READ_SECONDS)


def grant(conn, name: str, host: str, *, mutating: bool = False,
          seconds: float | None = None, source: str = "cli",
          ceiling_seconds: float | None = None,
          profiles: list[str] | None = None, reason: str | None = None,
          hold: bool = False) -> dict:
    """Approve one credential against one host, until one of two clocks stops.

    `ceiling_seconds` is the clock that does not slide. It defaults to the
    interactive ceiling, and a STANDING approval — `source='standing'` — is
    the one caller that passes its own, because the work it covers runs when
    nobody is there to answer a prompt. See `standing()`, which is the only
    way to make one and enforces what one costs.
    """
    if entry(conn, name) is None:
        raise ValueError(f"no credential called '{name}'")
    if hold and source != "standing":
        raise ValueError("only a standing approval can hold a credential's value")

    now = utcnow()
    window = seconds if seconds is not None else default_window(mutating)
    ceiling = now + timedelta(
        seconds=(config.GRANT_CEILING_SECONDS if ceiling_seconds is None
                 else ceiling_seconds))
    expires = min(now + timedelta(seconds=window), ceiling)

    profiles_json = json.dumps(sorted(profiles)) if profiles else None
    if source == "standing":
        # A standing approval only supersedes an existing grant covering the
        # exact same profile scope (or another unscoped grant on the same host).
        # It must not revoke standing approvals for other profiles on the same
        # credential.
        if profiles_json is not None:
            conn.execute(
                "UPDATE secret_grant SET revoked_at = ? "
                "WHERE name = ? AND host = ? AND mutating = ? AND revoked_at IS NULL "
                "  AND profiles = ?",
                (stamp(now), name, host, int(mutating), profiles_json))
        else:
            conn.execute(
                "UPDATE secret_grant SET revoked_at = ? "
                "WHERE name = ? AND host = ? AND mutating = ? AND revoked_at IS NULL "
                "  AND profiles IS NULL",
                (stamp(now), name, host, int(mutating)))
    else:
        # An interactive / session grant (from a desktop prompt or CLI --for)
        # only supersedes prior session grants. It MUST NOT revoke standing
        # approvals: an unattended job running on a timer must not lose its
        # standing approval just because someone answered a prompt on the desktop.
        conn.execute(
            "UPDATE secret_grant SET revoked_at = ? "
            "WHERE name = ? AND host = ? AND mutating = ? AND revoked_at IS NULL "
            "  AND (source IS NULL OR source != 'standing')",
            (stamp(now), name, host, int(mutating)))

    cursor = conn.execute(
        "INSERT INTO secret_grant (name, host, mutating, granted_at, "
        "                          window_s, expires_at, ceiling_at, source, "
        "                          profiles, reason, hold) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, host, int(mutating), stamp(now), window, stamp(expires),
         stamp(ceiling), source, profiles_json, (reason or None), int(hold)))
    conn.commit()
    return dict(conn.execute("SELECT * FROM secret_grant WHERE id = ?",
                             (cursor.lastrowid,)).fetchone())


def standing(conn, name: str, host: str, *, until: datetime,
             profiles: list[str] | None = None, reason: str = "",
             mutating: bool = True, source: str = "standing",
             hold: bool = False) -> dict:
    """An approval for work that runs while nobody is at the keyboard.

    THE PROBLEM IT SOLVES. An ordinary grant assumes a person: the first use
    raises a prompt, and an unanswered one is a delay. On a timer there is
    nobody to ask, so the prompt times out and the call is REFUSED — silently,
    at 03:00, with no second chance. Handing that case a longer ordinary grant
    would be the wrong fix, because the four-hour ceiling is what stops "for
    thirty minutes" from meaning "until you stop".

    WHAT IT COSTS INSTEAD. A standing approval buys its length with
    narrowness and with accountability:

      * an END DATE, not a sliding window — it expires on the day it was
        given for, and `_extend` cannot move it;
      * a REASON, in the grantor's words, on the row and in the report;
      * for signing, the PROFILES it covers. An interactive `(sign)` approval
        covers every profile on the credential; this one covers the ones
        named, so a standing approval for one job's profiles is not a
        signing oracle for the others.

    It is still revocable at any moment, and it is bounded by
    `GRANT_STANDING_MAX_SECONDS` however far out `until` is.
    """
    now = utcnow()
    reason = (reason or "").strip()
    if not reason:
        raise ValueError(
            "a standing approval needs a reason: it outlives the ceiling that "
            "would otherwise end it, so the record has to say what for")
    seconds = (until - now).total_seconds()
    if seconds <= 0:
        raise ValueError(f"{stamp(until)[:19]} is not in the future")
    if seconds > config.GRANT_STANDING_MAX_SECONDS:
        days = config.GRANT_STANDING_MAX_SECONDS / 86400
        raise ValueError(
            f"a standing approval may not run past {days:g} days "
            f"(asked for {seconds / 86400:.0f}); give a shorter one and renew it")
    if host == SIGN_SCOPE and not profiles:
        raise ValueError(
            "a standing approval for signing has to name the profiles it "
            "covers — without them it approves every profile on the "
            "credential for the whole period, which is the thing the ceiling "
            "was stopping")
    if host == SIGN_SCOPE and profiles:
        installed = installed_profiles(conn, name)
        if installed and not any(fnmatch.fnmatchcase(p, pat)
                                 for p in installed for pat in profiles):
            shown = ", ".join(installed[:4]) + (
                f" … ({len(installed)} in all)" if len(installed) > 4 else "")
            raise ValueError(
                f"none of the profiles named ({', '.join(profiles)}) is "
                f"installed on '{name}' — it has {shown}. An approval that "
                f"covers nothing is a mistake, not a narrow one; "
                f"'{suggest_profiles(installed)}' would cover the installed set")
    return grant(conn, name, host, mutating=mutating, seconds=seconds,
                 source=source, ceiling_seconds=seconds, profiles=profiles,
                 reason=reason, hold=hold)


def is_standing(row) -> bool:
    try:
        return (row["source"] or "") == "standing"
    except (KeyError, IndexError, TypeError):
        return False


def holds(row) -> bool:
    try:
        return is_standing(row) and bool(row["hold"])
    except (KeyError, IndexError, TypeError):
        return False


def grant_profiles(row) -> list[str] | None:
    """The profile patterns a grant covers, or None for every profile."""
    try:
        raw = row["profiles"]
    except (KeyError, IndexError, TypeError):
        return None
    if not raw:
        return None
    try:
        loaded = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return [str(x) for x in loaded] if isinstance(loaded, list) else None


def grant_covers(row, profile: str | None) -> bool:
    """Whether this approval reaches the signing profile being asked for.

    A grant that names no profiles covers all of them — that is what
    answering a prompt gives, and what it has always given. A grant that
    names some covers exactly those, matched as shell globs so one line can
    say `worker-*` rather than hundreds.
    """
    patterns = grant_profiles(row)
    if patterns is None:
        return True
    if profile is None:
        return False
    return any(fnmatch.fnmatchcase(profile, pattern) for pattern in patterns)


def installed_profiles(conn, name: str) -> list[str]:
    """The signing profiles installed on a credential, by name, sorted."""
    row = entry(conn, name)
    if row is None or not row["schemes"]:
        return []
    try:
        held = json.loads(row["schemes"])
    except (TypeError, ValueError):
        return []
    if isinstance(held, dict):
        return sorted(str(k) for k in held)
    return sorted(str(x) for x in held) if isinstance(held, list) else []


def suggest_profiles(profiles: list[str]) -> str:
    """One pattern covering the largest family of installed profiles.

    A family shares the text before the first '-': `worker-open-…` and
    `worker-close-…` beside `sync-job` and `sync-batch` suggest `worker-*`;
    a lone profile suggests its own name; nothing installed suggests nothing.
    """
    if not profiles:
        return ""
    if len(profiles) == 1:
        return profiles[0]
    families: dict[str, list[str]] = {}
    for p in profiles:
        families.setdefault(p.split("-", 1)[0] if "-" in p else p, []).append(p)
    prefix, members = max(families.items(), key=lambda kv: (len(kv[1]), kv[0]))
    return members[0] if len(members) == 1 else f"{prefix}-*"


def suggest_standing(conn, name: str, host: str) -> dict:
    """What the Approve form should open WITH, not what it should ask for.

    The answer is already known twice over: the profiles installed on the
    credential, and any standing approval given for it before — which is the
    ordinary case after a hard stop revokes one.

    Prefers the most recent standing approval for this credential and host,
    revoked or not (a revoked approval is usually the one being re-given).
    Falls back to the installed profiles when there is none, or when the last
    one reached none of them — a mistake is not offered a second time.
    """
    installed = installed_profiles(conn, name)
    last = conn.execute(
        "SELECT * FROM secret_grant WHERE name = ? AND host = ? "
        "AND source = 'standing' ORDER BY granted_at DESC, id DESC LIMIT 1",
        (name, host)).fetchone()
    if last is not None:
        covers = grant_profiles(last) or []
        reaches = not installed or not covers or any(
            fnmatch.fnmatchcase(p, pat) for p in installed for pat in covers)
        return {"until": (last["expires_at"] or "")[:10],
                "profiles": ", ".join(covers) if reaches else suggest_profiles(installed),
                "reason": last["reason"] or "",
                "writes": bool(last["mutating"]),
                "from": "last" if reaches else "installed",
                "installed": len(installed)}
    return {"until": "",
            "profiles": suggest_profiles(installed) if host == SIGN_SCOPE else "",
            "reason": "",
            "writes": host == SIGN_SCOPE,
            "from": "installed" if (installed and host == SIGN_SCOPE) else "none",
            "installed": len(installed)}


def revoke(conn, name: str, host: str | None = None, *,
           grant_id: int | None = None) -> int:
    now = stamp(utcnow())
    if grant_id is not None:
        cursor = conn.execute(
            "UPDATE secret_grant SET revoked_at = ? WHERE id = ? AND "
            "name = ? AND revoked_at IS NULL", (now, grant_id, name))
    elif host:
        cursor = conn.execute(
            "UPDATE secret_grant SET revoked_at = ? WHERE name = ? AND "
            "host = ? AND revoked_at IS NULL", (now, name, host))
    else:
        cursor = conn.execute(
            "UPDATE secret_grant SET revoked_at = ? WHERE name = ? AND "
            "revoked_at IS NULL", (now, name))
    conn.commit()
    return cursor.rowcount


def live_grant(conn, name: str, host: str, mutating: bool,
               profile: str | None = None):
    """The approval that covers this call, if there is one.

    A grant that covers writing covers reading too — nobody approving a POST
    means to withhold the GET. The reverse is not true, which is the point of
    keeping the two apart.

    `profile` narrows a SIGNING call to the approvals that reach it. More than
    one can be live at once — a standing approval scoped to one job's
    profiles, and an interactive one from a prompt answered five minutes ago —
    so the rows are walked rather than the first one taken.
    """
    now = stamp(utcnow())
    rows = conn.execute(
        "SELECT * FROM secret_grant "
        "WHERE name = ? AND host = ? AND mutating >= ? AND revoked_at IS NULL "
        "  AND expires_at > ? AND ceiling_at > ? "
        "ORDER BY mutating, expires_at DESC",
        (name, host, int(mutating), now, now)).fetchall()
    for row in rows:
        if grant_covers(row, profile):
            return row
    return None


def grants(conn, *, live_only: bool = True) -> list[dict]:
    now = stamp(utcnow())
    sql = "SELECT * FROM secret_grant"
    args: tuple = ()
    if live_only:
        sql += (" WHERE revoked_at IS NULL AND expires_at > ? "
                "AND ceiling_at > ?")
        args = (now, now)
    sql += " ORDER BY name, host"
    return [dict(row) for row in conn.execute(sql, args)]


def _extend(row, mutating: bool) -> tuple[str, tuple]:
    """Slide the window forward, but never past the ceiling.

    The window sliding keeps a live piece of work from being interrupted; the
    ceiling not sliding keeps "for 30 minutes" from meaning "until you stop".
    The window is the one this grant was given rather than the current
    default, or a grant deliberately made small is silently made large.
    """
    now = utcnow()
    stored = row["window_s"] if "window_s" in row.keys() else None
    window = stored if stored is not None else default_window(row["mutating"])
    ceiling = datetime.fromisoformat(row["ceiling_at"])
    expires = min(now + timedelta(seconds=window), ceiling)
    return ("UPDATE secret_grant SET expires_at = max(expires_at, ?), "
            "last_used_at = max(coalesce(last_used_at, ''), ?), "
            "uses = uses + 1 WHERE id = ?",
            (stamp(expires), stamp(now), row["id"]))


# --------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------

def _matches(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(value, pattern) for pattern in patterns)


def normalised(path: str) -> str:
    """The path the far side will actually route on.

    `/allowed/../admin` matches the glob `/allowed/*` and is served as
    `/admin`. Checking the string the agent wrote rather than the one it
    resolves to is checking the wrong thing, so the resolved path is both what
    the policy sees and what gets sent.
    """
    resolved = posixpath.normpath(path or "/")
    if path.endswith("/") and not resolved.endswith("/"):
        resolved += "/"
    return resolved if resolved.startswith("/") else "/" + resolved


def _resolved_addresses(host: str) -> list[str]:
    try:
        info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise Refusal(f"{host} does not resolve: {exc}") from exc
    return list(dict.fromkeys(item[4][0] for item in info))


def check_target(url: str) -> tuple[str, str, str]:
    """Refuse anything that is not an ordinary outbound HTTPS call.

    Returns the host, the resolved path, and **the address the connection must
    use**. That third value is what closes the gap between checking a name and
    connecting to it.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http"):
        raise Refusal(f"only http(s) URLs can be brokered, not '{parts.scheme}'")
    host = parts.hostname or ""
    if not host:
        raise Refusal("no host in that URL")
    if parts.scheme == "http" and host not in LOCAL_HOSTS:
        raise Refusal(
            f"http would put the credential on the wire in clear — use https "
            f"for {host}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    pinned = host if address is not None else ""
    if address is not None and address.is_link_local:
        raise Refusal(
            f"{host} is link-local — that range is where cloud instance "
            f"metadata lives, and no credential of yours belongs there")

    # A name is not an address, and not the same address twice: resolving here
    # and letting the connection resolve again leaves a gap for DNS rebinding.
    # The address that passed is the one connected to, and the hostname travels
    # separately for SNI, certificate validation and the Host header.
    if address is None:
        for candidate in _resolved_addresses(host):
            try:
                resolved = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if resolved.is_link_local:
                raise Refusal(
                    f"{host} resolves to {candidate}, which is link-local — "
                    f"that range is where cloud instance metadata lives, and "
                    f"no credential of yours belongs there")
            if not pinned or (resolved.version == 4 and ":" in pinned
                              and _egress_for(host, pinned)):
                pinned = candidate

    return host, normalised(parts.path or "/"), pinned


class Refusal(Exception):
    """A call xenia will not make.

    Two audiences, one object: `code` is what a program branches on and the
    message is what an agent reads and acts on. Neither substitutes for the
    other — a code cannot say which host to add, and a sentence cannot be
    switched on.
    """

    def __init__(self, message: str, code: str = "off-policy") -> None:
        super().__init__(message)
        self.code = code


def check_policy(row, host: str, method: str, path: str) -> None:
    hosts = json.loads(row["hosts"])
    if not _matches(host, hosts):
        raise Refusal(
            f"'{row['name']}' may only be sent to {', '.join(hosts)} — not "
            f"{host}. This is a policy refusal, not a missing approval: "
            f"widen it with `xenia secret add {row['name']} --host {host}` if "
            f"that is really where it belongs.")

    methods = json.loads(row["methods"])
    if method not in methods:
        raise Refusal(
            f"'{row['name']}' is registered for {', '.join(methods)}, so "
            f"{method} is refused")

    paths = json.loads(row["paths"]) if row["paths"] else None
    if paths and not _matches(path, paths):
        raise Refusal(
            f"'{row['name']}' is limited to {', '.join(paths)} on that host, "
            f"and {path} is outside it")


def permit(row, url: str, method: str) -> tuple[str, str, str]:
    """Everything that must hold before a credential goes on this URL.

    Returns the host, the URL to actually send — the one that was checked, path
    normalised, rather than the string it came in as — and the address that URL
    must be connected to.
    """
    host, path, pinned = check_target(url)
    check_policy(row, host, method, path)
    parts = urlsplit(url)
    return host, urlunsplit((parts.scheme, parts.netloc, path, parts.query,
                             parts.fragment)), pinned


# --------------------------------------------------------------------------
# Putting the credential where the agent said it goes
# --------------------------------------------------------------------------

def _json_escaped(value: str) -> str:
    return json.dumps(value)[1:-1]


def _slots(url: str, headers: dict, body: Any) -> set[tuple[str, str | None]]:
    """Every placeholder the request carries, as (kind, name)."""
    text = " ".join([url, json.dumps(headers or {}, default=str),
                     json.dumps(body, default=str) if body is not None else ""])
    return {(m.group(1), m.group(2)) for m in PLACEHOLDER_RE.finditer(text)}


def credentials_named(url: str, headers: dict, body: Any,
                      primary: str) -> list[str]:
    """Which credentials this request needs, primary first.

    Some APIs want a key, a secret and a passphrase in one call, so a request
    can name more than one. Each is checked against its own policy: a
    credential's policy borrows nothing from the company it keeps.
    """
    names = [primary]
    for kind, name in sorted(_slots(url, headers, body),
                             key=lambda slot: (slot[0], slot[1] or "")):
        if kind == "secret" and name and name not in names:
            names.append(name)
    return names


def next_nonce(conn, name: str, now: float) -> int:
    """A strictly increasing counter for one credential, kept across restarts.

    The broker sees every call for a credential, so it is the only thing that
    can keep one: two callers with their own would race. Seeded from the clock
    so a restored backup cannot re-issue a number already used.

    ONE STATEMENT, AND COMMITTED BEFORE THE CALLER REACHES THE NETWORK. Both
    halves are load-bearing:

      the RACE   doing the max() inside the UPDATE leaves no gap between the
                 read and the write, so two callers cannot read the same
                 `last_nonce`.
      the LOCK   sqlite opens a write transaction on the first DML and holds it
                 until commit, and `fetch` calls this BEFORE it sends. Left
                 open, the transaction would last the whole request, and every
                 other xenia write would block behind a download.

    A nonce is consumed even when the request that asked for it then fails.
    That is what a nonce is for, not a leak: numbers may be skipped, never
    reissued.
    """
    floor = int(now * 1000)
    writer = _writer
    if writer is None:
        row = conn.execute(
            "UPDATE secret SET last_nonce = max(?, coalesce(last_nonce, 0) + 1) "
            "WHERE name = ? RETURNING last_nonce", (floor, name)).fetchone()
        conn.commit()
        return row["last_nonce"] if row else floor
    row = conn.execute("SELECT last_nonce FROM secret WHERE name = ?",
                       (name,)).fetchone()
    stored = (row["last_nonce"] or 0) if row else 0
    key = (_database_of(conn), name)
    with _nonce_lock:
        issued = max(floor, _issued.get(key, 0) + 1, stored + 1)
        _issued[key] = issued
    writer.put(conn, [("UPDATE secret SET last_nonce = "
                       "max(coalesce(last_nonce, 0), ?) WHERE name = ?",
                       (issued, name))], name)
    return issued


_nonce_lock = threading.Lock()

_issued: dict[tuple[str, str], int] = {}


def _database_of(conn) -> str:
    for row in conn.execute("PRAGMA database_list"):
        if row[1] == "main":
            return row[2] or ""
    return ""


def _read_body_file(path: Any) -> tuple[str, int, str]:
    if not isinstance(path, str) or not path.strip():
        raise Refusal("'body_file' must be an absolute path", code="malformed")
    target = Path(path)
    if not target.is_absolute():
        raise Refusal(f"'body_file' must be an absolute path, not {path!r}",
                      code="malformed")
    limit = config.FETCH_MAX_REQUEST_BYTES
    root = config.bodies_dir()
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        root.chmod(0o700)
    except OSError:
        pass
    root = Path(os.path.realpath(root))
    resolved = Path(os.path.realpath(target))
    if resolved != root and root not in resolved.parents:
        raise Refusal(
            f"'body_file' must be a file inside {root}, the one directory "
            f"xenia reads request bodies from. Write the body there, then "
            f"pass its path. Anything elsewhere (a symlink or '..' that "
            f"leads out included) is refused so that a file the caller "
            f"cannot read itself is never sent on its behalf.",
            code="off-policy")
    target = resolved
    try:
        with open(target, "rb") as handle:
            import stat
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise Refusal(f"'body_file' is not a regular file: {path}",
                              code="malformed")
            raw = handle.read(limit + 1)
    except Refusal:
        raise
    except OSError as exc:
        raise Refusal(f"'body_file' could not be read: {exc.strerror or exc}",
                      code="malformed") from exc
    if len(raw) > limit:
        raise Refusal(f"'body_file' is larger than the {limit:,} bytes xenia "
                      f"will send as a request body", code="malformed")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal(f"'body_file' is not UTF-8 text: {exc}",
                      code="malformed") from exc
    return text, len(raw), hashlib.sha256(raw).hexdigest()


def _check_headers(headers: dict) -> None:
    for key, value in headers.items():
        if not HEADER_NAME.fullmatch(str(key)):
            raise Refusal(f"not an HTTP header name: {str(key)!r}",
                          code="malformed")
        if any(mark in str(value) for mark in "\r\n\0"):
            raise Refusal(f"the {key} header has a line break or a NUL in its "
                          f"value, which could start a header of its own",
                          code="malformed")
    named = {str(key).lower(): str(key) for key in headers}
    routing = sorted(named[key] for key in named.keys() & CALLER_MAY_NOT_SET)
    if routing:
        raise Refusal(
            f"xenia sets {', '.join(routing)} itself. A Host header of your "
            f"own would send the credential to a different virtual host on "
            f"the approved address, which is the binding this refusal exists "
            f"to keep.", code="off-policy")
    framing = sorted(named[key] for key in named.keys() & FRAMING_HEADERS)
    if framing:
        raise Refusal(
            f"xenia sets {', '.join(framing)} itself, from the body it sends "
            f"and the connection it sends it on. One that disagreed could make "
            f"the far side read part of this request as another. Leave it out "
            f"and send the rest as it is.", code="off-policy")


def _json_body(body: Any) -> tuple[str, bool]:
    if isinstance(body, (dict, list)):
        return json.dumps(body), True
    return ("" if body is None else str(body)), False


def _resolve(url: str, headers: dict, body: Any, values: dict[str, str],
             primary: str, profiles: dict[str, dict], nonce: int, now: float,
             scrubber: Scrubber, gate=None
             ) -> tuple[str, dict, bytes | None, list[str], list[str]]:
    """Put every credential, and every signature, where the request says.

    Credentials go in first, then signatures are computed over the request
    that results, so what is signed and what is sent cannot differ. `gate`
    runs between the two and may refuse — a callback rather than a step the
    caller takes first, so no signature can exist for a refused request.
    """
    placed: list[str] = []
    signed: list[str] = []
    parts = urlsplit(url)
    netloc = parts.netloc
    out_headers = {str(k): str(v) for k, v in (headers or {}).items()}

    def value_of(name: str | None) -> str:
        return values[name or primary]

    def swap(text: str, encode) -> str:
        def one(match):
            if match.group(1) != "secret":
                return match.group(0)
            return encode(value_of(match.group(2)))
        return PLACEHOLDER_RE.sub(one, text)

    # -- userinfo becomes basic auth, before the URL is rebuilt
    if "@" in netloc:
        userinfo, _, hostpart = netloc.rpartition("@")
        if PLACEHOLDER_RE.search(userinfo):
            pair = swap(userinfo, lambda v: v)
            encoded = base64.b64encode(pair.encode()).decode()
            out_headers["Authorization"] = "Basic " + encoded
            scrubber.add_form(primary, pair)
            scrubber.add_form(primary, encoded)
            netloc = hostpart
            placed.append("basic")

    # In the path and the query a credential is a URL component, so it goes in
    # percent-encoded — and that form is scrubbed coming back, because it is
    # the shape the far side will echo.
    path, query = parts.path, parts.query
    if PLACEHOLDER_RE.search(path):
        path = swap(path, lambda v: quote(v, safe=""))
        placed.append("path")
    if PLACEHOLDER_RE.search(query):
        query = swap(query, lambda v: quote(v, safe=""))
        placed.append("query")

    for key, header in list(out_headers.items()):
        if PLACEHOLDER_RE.search(header):
            filled = swap(header, lambda v: v)
            if filled != header:
                out_headers[key] = filled
                placed.append(f"header:{key}")

    text, is_json = _json_body(body)
    if body is not None:
        if is_json:
            out_headers.setdefault("Content-Type", "application/json")
        filled = swap(text, _json_escaped if is_json else (lambda v: v))
        if filled != text:
            placed.append("body")
        text = filled

    target = urlunsplit((parts.scheme, netloc, path, query, parts.fragment))

    # -- the gate, on the substituted request and before any signature exists
    if gate is not None:
        gate(target, out_headers, text if body is not None else None)

    # -- pass two: sign what is now actually going to be sent
    sign_slots = [(kind, name) for kind, name in _slots(target, out_headers,
                                                        text if body is not None
                                                        else None)
                  if kind == "sign"]
    for _kind, profile_name in sign_slots:
        key = profile_name or "default"
        profile = profiles.get(key)
        if profile is None:
            raise Refusal(
                f"'{primary}' has no signing profile called '{key}'"
                + (f" — it has: {', '.join(sorted(profiles))}" if profiles else
                   ". Signing profiles are set with `xenia secret sign`, and "
                   "live on the credential rather than in the request."),
                code="off-policy")

        # The headers the signature covers must not include the one the
        # signature is about to land in: SigV4 excludes Authorization by
        # definition, and any scheme would otherwise sign a placeholder.
        marker = f"{{{{sign:{profile_name}}}}}" if profile_name else "{{sign}}"
        for_signing = {k: v for k, v in out_headers.items() if marker not in v}

        extras = {}
        source = profile.get("key_id_from")
        if source:
            extras["key_id"] = values[source]
        context = signing.Context(
            secret=value_of(profile.get("credential")),
            method=profile.get("_method", "GET"), url=target,
            headers=for_signing, body=text if body is not None else "",
            config=profile, nonce=nonce, now=now, extras=extras)
        try:
            with _stage("sign"):
                signature = signing.sign(profile, context)
        except signing.SchemeError as exc:
            raise Refusal(str(exc), code=exc.code) from exc

        # A scheme may need headers of its own on the wire — SigV4 signs
        # x-amz-date, so the value it signed has to be the value that is sent.
        for key_name, value in context.headers.items():
            out_headers.setdefault(key_name, value)

        for header_key, header_value in list(out_headers.items()):
            if marker in header_value:
                out_headers[header_key] = header_value.replace(marker, signature)
        if marker in target:
            target = target.replace(marker, quote(signature, safe=""))
        if body is not None and marker in text:
            if is_json:
                placed_signature = _json_escaped(signature)
            elif bodies.content_type(out_headers) in bodies.FORM_TYPES:
                # base64 carries '+' and '=', which mean something else in a
                # form body: the far side would verify a different string.
                placed_signature = quote(signature, safe="")
            else:
                placed_signature = signature
            text = text.replace(marker, placed_signature)
        signed.append(key)
        placed.append(f"sign:{key}")

    data = text.encode() if body is not None else None
    return target, out_headers, data, placed, signed


def _forms(value: str) -> list[str]:
    """Every shape a credential could come back in.

    Raw; percent-encoded, as a server echoes it from a query string; base64,
    as it echoes a basic-auth header; and JSON-escaped, as a JSON body renders
    a value containing a quote or a backslash.
    """
    forms = {value, quote(value, safe=""), _json_escaped(value)}
    try:
        forms.add(base64.b64encode(value.encode()).decode())
    except Exception:
        pass
    return [form for form in forms if form]


class Scrubber:
    """Every credential a call touched, and every shape each could return in.

    One call can carry several credentials, so this is a set rather than a
    value. A signature is not added to it: it is derived from a credential but
    is not one, and blanking it would remove the field the caller needs.
    """

    def __init__(self) -> None:
        self._forms: list[tuple[str, str]] = []

    def add(self, name: str, value: str) -> None:
        for form in _forms(value):
            self._forms.append((form, f"[REDACTED:{name}]"))

    def add_form(self, name: str, form: str) -> None:
        if form:
            self._forms.append((form, f"[REDACTED:{name}]"))

    def text(self, text: str | None) -> str | None:
        if not text:
            return text
        for form, label in self._forms:
            text = text.replace(form, label)
        return text

    def echoed(self, text: str) -> bool:
        return any(form in text for form, _ in self._forms)

    def echoed_bytes(self, payload: bytes) -> bool:
        """The same question over bytes nothing has decoded.

        A binary body is never turned into text, so `echoed` cannot see it.
        Encoding the forms is right where decoding the body would be wrong.
        """
        return any(form.encode("utf-8", "ignore") in payload
                   for form, _ in self._forms)


# --------------------------------------------------------------------------
# The request itself
# --------------------------------------------------------------------------

class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Let a 3xx come back as a response instead of being followed blindly.

    urllib will happily carry an Authorization header to wherever a Location
    points, which is the ordinary way a token ends up at a host nobody
    approved. Redirects are handled a level up, where the origin can be
    compared first.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_egress_cache: dict[str, Any] = {"stamp": None, "rule": {}}
EGRESS_TRIES = 3
EGRESS_LONGEST = 30
EGRESS_HOST = re.compile(r"[\w.*?-]+")
_pool = reuse.Pool()


class NoRoute(OSError):
    pass


class Unsent(Exception):
    def __init__(self, cause: BaseException, host: str) -> None:
        reason = getattr(cause, "reason", None)
        failed = reason if isinstance(reason, OSError) else cause
        detail = f"{type(failed).__name__}: {failed}"
        self.code = "unavailable"
        if isinstance(failed, NoRoute):
            detail = str(failed)
        elif isinstance(failed, OSError):
            detail = f"no connection to {host} ({detail})"
            if isinstance(failed, TimeoutError):
                self.code = "timeout"
        else:
            detail = f"no HTTP request can be made of this ({detail})"
            self.code = "malformed"
        super().__init__(f"{detail}. This request was not sent.")


def _egress_from(raw: Any) -> dict[str, Any]:
    if raw is None or raw == {}:
        return {}
    listed = raw.get("hosts") if isinstance(raw, dict) else None
    if listed == []:
        return {}
    if not isinstance(listed, list) or not all(
            isinstance(host, str) and EGRESS_HOST.fullmatch(host)
            for host in listed):
        return {"hosts": ["*"], "broken": "'hosts' has to be a list of "
                                          "hostnames, or patterns such as '*'"}
    hosts = [host.lower().rstrip(".") for host in listed]
    try:
        source = ipaddress.IPv4Address(str(raw.get("source")))
        limit = float(raw.get("connect_timeout", 2))
    except (ValueError, TypeError) as exc:
        return {"hosts": hosts, "broken": str(exc)}
    if source.is_unspecified or not 0 < limit <= EGRESS_LONGEST:
        return {"hosts": hosts,
                "broken": f"'source' has to be one IPv4 address of this "
                          f"machine, and 'connect_timeout' above 0 and at "
                          f"most {EGRESS_LONGEST} seconds"}
    return {"source": str(source), "hosts": hosts, "connect_timeout": limit}


def _egress_rule() -> dict[str, Any]:
    path = config.site_config_path()
    try:
        stat = path.stat()
        stamp: Any = (stat.st_mtime_ns, stat.st_size)
    except FileNotFoundError:
        stamp = None
    except OSError as exc:
        stamp = str(exc)
    if stamp != _egress_cache["stamp"]:
        before = _egress_cache["rule"]
        loaded: Any = {}
        try:
            text = path.read_text() if stamp else ""
            loaded = json.loads(text) if text.strip() or before else {}
            if not isinstance(loaded, dict):
                raise ValueError("not a JSON object")
            rule = _egress_from(loaded.get("egress"))
        except (OSError, ValueError) as exc:
            print(f"xenia: {path} cannot be read ({type(exc).__name__}: "
                  f"{exc}); the egress rule stays as it was",
                  file=sys.stderr, flush=True)
            loaded = {}
            rule = before if before or _egress_cache["stamp"] else {
                "hosts": ["*"], "broken": "the file cannot be read as JSON"}
        try:
            kept = reuse.rule_from(loaded.get("reuse"))
        except (ValueError, TypeError, AttributeError, OverflowError):
            kept = {}
        changed = kept != _egress_cache.get("reuse", {})
        _egress_cache.update(stamp=stamp, rule=rule, reuse=kept)
        if changed:
            _pool.clear()
    return _egress_cache["rule"]


def sweep_kept(conn) -> int:
    database, now = _database_of(conn), stamp(utcnow())
    live = {tuple(row) for row in conn.execute(
        "SELECT secret.name, secret.revision, secret_grant.id "
        "FROM secret_grant JOIN secret USING (name) "
        "WHERE secret_grant.revoked_at IS NULL "
        "  AND secret_grant.expires_at > ? AND secret_grant.ceiling_at > ?",
        (now, now))}

    def wanted(key: tuple) -> bool:
        owner = key[3]
        return owner[:1] != (database,) or live.issuperset(owner[1:])

    return _pool.retain(wanted)


def _reuse_for(target: str, pinned: str, owner: tuple,
               fresh: bool = False) -> dict[str, Any] | None:
    _egress_rule()
    generation = _pool.generation
    rule = _egress_cache.get("reuse")
    parts = urlsplit(target)
    host = (parts.hostname or "").lower().rstrip(".")
    if not rule or not pinned or parts.scheme != "https" \
            or host not in rule["hosts"]:
        return None
    egress = _egress_for(host, pinned)
    if egress and "broken" in egress:
        return None
    source = _egress_rule().get("source", "")

    def route(sock) -> str:
        return source if source and sock.getsockname()[0] == source else ""

    return {"pool": _pool, "rule": rule, "generation": generation,
            "route": route, "fresh": fresh,
            "key": (host, parts.port or 443, pinned, owner),
            "wanted": egress["source"] if egress else ""}


def _egress_for(host: str, address: str) -> dict[str, Any] | None:
    rule = _egress_rule()
    if not rule:
        return None
    try:
        if ipaddress.ip_address(address).is_loopback:
            return None
    except ValueError:
        pass
    name = (host or "").lower().rstrip(".")
    return rule if _matches(name, rule["hosts"]) else None


def _connect(address: str, port: int, timeout, source_address, host: str):
    rule = _egress_for(host, address) if source_address is None else None
    if rule is None:
        return socket.create_connection((address, port), timeout, source_address)
    if "broken" in rule:
        raise NoRoute(
            f"the 'egress' setting in {config.site_config_path()} cannot be "
            f"used ({rule['broken']}), so xenia cannot tell how a request to "
            f"{host} has to leave this machine")
    if ":" in address:
        raise NoRoute(f"{host} has no IPv4 address, and requests to it have "
                      f"to leave from a configured IPv4 source address")
    budget = rule["connect_timeout"] * EGRESS_TRIES
    if isinstance(timeout, (int, float)):
        budget = min(budget, timeout)
    deadline = time.monotonic() + budget
    limit = min(rule["connect_timeout"], budget)
    for attempt in range(1, EGRESS_TRIES + 1):
        try:
            sock = socket.create_connection(
                (address, port), limit, (rule["source"], 0))
        except OSError as exc:
            limit = min(rule["connect_timeout"], deadline - time.monotonic())
            if attempt < EGRESS_TRIES and limit > 0:
                continue
            print(f"xenia: egress via {rule['source']} to {host} failed "
                  f"{attempt} times ({type(exc).__name__}: {exc}); "
                  "not sent, no direct route", file=sys.stderr, flush=True)
            raise NoRoute(
                f"no connection to {host} from its configured source address "
                f"in {attempt} tries ({type(exc).__name__}: {exc}), and it "
                f"has no other route") from exc
        sock.settimeout(timeout if isinstance(timeout, (int, float))
                        else socket.getdefaulttimeout())
        return sock


def _opener(pinned: str = ""):
    """An opener that connects where the check said, not where DNS says now.

    The socket goes to the address `check_target` approved; the hostname is
    still what TLS presents for SNI, what the certificate is validated against,
    and what the `Host` header carries. Rebinding between the two lookups has
    nothing left to rebind.
    """
    if not pinned:
        return urllib.request.build_opener(_NoRedirects)

    class Watched:
        def send(self, data):
            if self.sock is None:
                self.connect()
            opener.wrote = True
            super().send(data)

    class Secure(Watched, http.client.HTTPSConnection):
        response_class = reuse.Answer

        def connect(self):
            self.sock = _connect(pinned, self.port, self.timeout,
                                 self.source_address, self.host)
            if self._tunnel_host:
                self._tunnel()
            context = getattr(self, "_context", None) or \
                ssl.create_default_context()
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)

    class Plain(Watched, http.client.HTTPConnection):
        response_class = reuse.Answer

        def connect(self):
            self.sock = _connect(pinned, self.port, self.timeout,
                                 self.source_address, self.host)

    class SecureHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            plan = getattr(req, "reuse", None)
            if plan and not req._tunnel_host and not req.has_proxy():
                def make():
                    return Secure(req.host, timeout=req.timeout,
                                  context=getattr(self, "_context", None))

                response, req.lease = reuse.send(req=req, make=make, **plan)
                return response
            return self.do_open(Secure, req,
                                context=getattr(self, "_context", None))

    class PlainHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(Plain, req)

    opener = urllib.request.build_opener(_NoRedirects, SecureHandler(),
                                         PlainHandler())
    opener.wrote = False
    return opener


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or ""), parts.port


def _send(target: str, method: str, headers: dict, data: bytes | None,
          timeout: float, opener=None, pinned: str = "",
          sink: Path | None = None, watch=None,
          deadline: float | None = None, meter=None,
          owner: tuple = (), fresh: bool = False) -> dict:
    request = urllib.request.Request(target, data=data, method=method)
    for key, value in headers.items():
        request.add_header(key, value)
    request.lease = None
    unread = data is not None and method in reuse.READS
    request.reuse = None if opener or unread or sink is not None \
        else _reuse_for(target, pinned, owner, fresh)

    opener = opener or _opener(pinned)
    whole = False
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except BaseException as exc:
        if request.lease is not None:
            request.lease.close()
        if isinstance(exc, Exception) \
                and getattr(opener, "wrote", True) is False:
            raise Unsent(exc, urlsplit(target).hostname or "") from exc
        raise
    try:
        # ONLY a success is streamed. A redirect's body is routing, not
        # content, and has to stay in `raw` for the hop loop to read; an error
        # body is the reason the call failed, and a caller handed a file path
        # instead of it is left guessing. Both are small and both are text.
        if sink is not None and 200 <= response.status < 300:
            return {"status": response.status, "reason": response.reason or "",
                    "headers": dict(response.headers.items()), "raw": b"",
                    "streamed": _drain_to_file(response, sink, watch,
                                               deadline, timeout, meter)}
        raw, cut = _read_response(response, config.FETCH_MAX_BYTES + 1, meter)
        whole = cut is None
        return {"status": response.status, "reason": response.reason or "",
                "headers": dict(response.headers.items()), "raw": raw,
                "cut": cut}
    finally:
        if request.lease is not None:
            request.lease.finish(whole)
        close = getattr(response, "close", None)
        if close is not None:
            close()


def _authorise(conn, names: list[str], url: str, method: str, *,
               store=None, notify: bool = True):
    """Every check, for every credential the call names, before any value moves.

    A credential's policy is a statement about that credential. Two of them in
    one request do not pool their permissions: each is checked on its own, and
    the call proceeds only if all of them permit it.
    """
    rows: dict[str, Any] = {}
    grants: dict[str, Any] = {}
    values: dict[str, str] = {}
    host = ""
    sending = url
    pinned = ""

    for name in names:
        row = entry(conn, name)
        if row is None:
            known = [item["name"] for item in registry(conn)]
            raise Refusal(
                f"no credential called '{name}'"
                + (f" — xenia holds {', '.join(known)}" if known else
                   " — none are registered; the user adds one with "
                   "`xenia secret new`"),
                code="off-policy")
        # The hard checks first: no prompt can make a link-local address or
        # a cleartext URL acceptable.
        host, _path, _pinned = check_target(url)

        approval = live_grant(conn, name, host, method in MUTATING)
        if approval is None or not _approved_for(row, host, method):
            _let_go(conn, name)
            row, approval = _decide(conn, row, host, method, notify=notify)

        rows[name] = row
        host, sending, pinned = permit(row, url, method)
        grants[name] = approval

        value = _value_of(conn, row, approval, store)
        if value is None:
            raise Refusal(
                f"'{name}' is registered but the credential store has no "
                f"value under that name. The user can set one with "
                f"`xenia secret add {name}`.",
                code="no-value")
        values[name] = value

    return rows, grants, values, host, sending, pinned


def profiles_for(row, method: str) -> dict[str, dict]:
    """The signing profiles on a credential, with the request's method folded in.

    The method is part of what almost every scheme signs and is not something
    the profile can know, so it is passed rather than templated — a profile
    that could name a method could sign a GET and send a DELETE.
    """
    try:
        loaded = json.loads(row["schemes"]) if row["schemes"] else {}
    except (TypeError, ValueError):
        loaded = {}
    return {key: {**profile, "_method": method}
            for key, profile in loaded.items()}


_profiles: dict[tuple[str, str], tuple[int, dict[str, str]]] = {}
_profiles_lock = threading.Lock()


def _profile_texts(conn, name: str) -> dict[str, str] | None:
    key = (_database_of(conn), name)
    found = conn.execute("SELECT revision FROM secret WHERE name = ?",
                         (name,)).fetchone()
    if found is None:
        return None
    with _profiles_lock:
        cached = _profiles.get(key)
    if cached is not None and found["revision"] is not None \
            and cached[0] == found["revision"]:
        return cached[1]
    row = conn.execute("SELECT revision, schemes FROM secret WHERE name = ?",
                       (name,)).fetchone()
    if row is None:
        return None
    try:
        loaded = json.loads(row["schemes"]) if row["schemes"] else {}
    except (TypeError, ValueError):
        loaded = {}
    texts = ({str(key): json.dumps(value) for key, value in loaded.items()
              if isinstance(value, dict)} if isinstance(loaded, dict) else {})
    if row["revision"] is not None:
        with _profiles_lock:
            _profiles[key] = (row["revision"], texts)
    return texts


def profile_of(conn, name: str, profile: str, method: str) -> dict | None:
    texts = _profile_texts(conn, name)
    if not texts or profile not in texts:
        return None
    return {**json.loads(texts[profile]), "_method": method}


_held: dict[tuple[str, str], tuple[int, int, str]] = {}
_held_lock = threading.Lock()


def _value_of(conn, row, approval, store=None) -> str | None:
    key = (_database_of(conn), row["name"])
    keep = holds(approval) and row["revision"] is not None
    with _held_lock:
        found = _held.get(key)
        if not keep:
            _held.pop(key, None)
        elif found is not None and found[:2] == (approval["id"], row["revision"]):
            return found[2]
    with _stage("keyring"):
        value = (store or vault.backend(row["backend"])).get(row["name"])
    if keep and value is not None:
        with _held_lock:
            _held[key] = (approval["id"], row["revision"], value)
    return value


def _let_go(conn, name: str) -> None:
    with _held_lock:
        _held.pop((_database_of(conn), name), None)


def held_names() -> list[str]:
    with _held_lock:
        return sorted({name for _database, name in _held})


def sweep_held(conn) -> int:
    database = _database_of(conn)
    with _held_lock:
        held = [(key, found[:2]) for key, found in _held.items()
                if key[0] == database]
    now = stamp(utcnow())
    dropped = 0
    for key, (grant_id, revision) in held:
        live = conn.execute(
            "SELECT 1 FROM secret_grant JOIN secret USING (name) "
            "WHERE secret_grant.id = ? AND secret_grant.name = ? "
            "  AND secret_grant.hold = 1 AND secret_grant.revoked_at IS NULL "
            "  AND secret_grant.expires_at > ? AND secret_grant.ceiling_at > ? "
            "  AND secret.revision = ?",
            (grant_id, key[1], now, now, revision)).fetchone()
        if live is None:
            with _held_lock:
                if _held.get(key, (None, None))[:2] == (grant_id, revision):
                    del _held[key]
                    dropped += 1
    return dropped


def forget_held() -> None:
    with _held_lock:
        _held.clear()


#: How much of a binary body is read at a time, and how much of the previous
#: chunk each echo check sees again — a credential could straddle the boundary.
BINARY_CHUNK = 1 << 20
ECHO_OVERLAP = 512


def _capture_target(name: str, kind: str) -> Path:
    """Where a capture goes. The name is a name and not a path: the caller is
    the agent, and it does not choose where xenia writes."""
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:80] or "capture"
    root = config.capture_dir()
    root.mkdir(parents=True, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    return root / f"{safe}.{kind}"


def _capture(name: str, kind: str, payload: bytes) -> tuple[str, str]:
    """Write whole bytes where a program can read them, and return where.

    The reply caps exist because a client discards an over-large reply; a
    program parsing one has the opposite problem, since a truncated body does
    not fail loudly.
    """
    target = _capture_target(name, kind)
    target.write_bytes(payload)
    try:
        target.chmod(0o600)
    except OSError:
        pass
    return str(target), hashlib.sha256(payload).hexdigest()


def _past(deadline: float | None, timeout: float, done: int) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutError(
            f"the response was still arriving when the {timeout:g}s timeout "
            f"ran out ({done:,} bytes read)")


def _response_complete(response, done: int) -> bool:
    remaining = getattr(response, "length", None)
    if remaining is not None:
        return remaining == 0
    isclosed = getattr(response, "isclosed", None)
    if callable(isclosed) and isclosed():
        return True
    headers = {k.lower(): v for k, v in response.headers.items()}
    if getattr(response, "chunked", False) or "transfer-encoding" in headers:
        return False
    try:
        length = int(headers["content-length"])
        return length >= 0 and done >= length
    except (KeyError, TypeError, ValueError):
        return False


def _read_response(response, size: int, meter=None, done: int = 0):
    if _response_complete(response, done):
        return b"", None
    granted = meter.take(size) if meter is not None else size
    if not granted:
        return b"", "quota"
    try:
        chunk = response.read(granted)
    except BaseException as exc:
        if meter is not None:
            partial = getattr(exc, "partial", None)
            if partial is None:
                meter.uncertain = True
            else:
                meter.refund(max(0, granted - len(partial)))
        raise
    if meter is not None:
        meter.refund(granted - len(chunk))
    cut = ("quota" if granted < size and len(chunk) == granted
           and not _response_complete(response, done + len(chunk)) else None)
    return chunk, cut


def _drain_to_file(response, target: Path, watch,
                   deadline: float | None = None, timeout: float = 0.0,
                   meter=None) -> dict:
    """Stream a response body to disk without decoding it, and without holding it.

    THE DECODE IS THE BUG THIS EXISTS TO AVOID. The text path does
    `raw[:FETCH_MAX_BYTES].decode("utf-8", "replace")`, which is right for a
    reply a person reads and fatal for bytes: every invalid byte becomes U+FFFD
    and the object can never be reconstructed. Splitting a download into
    sub-cap Range requests does not rescue it either, because the loss is in
    the decode and not in the length. So nothing here decodes, nothing here
    holds the whole body, and the caller gets a path, a length and a digest
    rather than a string.
    """
    digest = hashlib.sha256()
    written = 0
    cut = None
    tail = b""
    ceiling = config.FETCH_MAX_BINARY_BYTES
    try:
        with target.open("wb") as handle:
            try:
                target.chmod(0o600)
            except OSError:
                pass
            while True:
                _past(deadline, timeout, written)
                chunk, cut = _read_response(
                    response, min(BINARY_CHUNK, ceiling - written + 1),
                    meter, written)
                if not chunk:
                    break
                keep = min(len(chunk), max(0, ceiling - written))
                if keep < len(chunk):
                    cut = "ceiling"
                chunk = chunk[:keep]
                if chunk:
                    if watch is not None:
                        watch(tail + chunk)
                        tail = chunk[-ECHO_OVERLAP:]
                    handle.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
                if cut:
                    break
    except BaseException:
        try:
            target.unlink()
        except OSError:
            pass
        raise
    finally:
        try:
            response.close()
        except Exception:
            pass
    return {"path": str(target), "bytes": written,
            "sha256": digest.hexdigest(), "truncated": cut is not None,
            "cut": cut}


MAX_DOWNLOADS = int(os.environ.get("XENIA_BROKER_MAX_DOWNLOADS", 4))

_downloads = threading.BoundedSemaphore(max(1, MAX_DOWNLOADS))


def set_quota(conn, name: str, *, max_bytes: int | None = None,
              max_requests: int | None = None,
              per_s: int | None = None) -> None:
    if entry(conn, name) is None:
        raise ValueError(f"no credential named '{name}'")
    bounded = max_bytes is not None or max_requests is not None
    if bounded and not per_s:
        raise ValueError("a quota needs a window: how long its count runs")
    for value in (max_bytes, max_requests, per_s):
        if value is not None and value <= 0:
            raise ValueError("a quota's bytes, requests and window are positive")
    conn.execute("UPDATE secret SET quota_bytes = ?, quota_requests = ?, "
                 "quota_window_s = ? WHERE name = ?",
                 (max_bytes, max_requests, per_s if bounded else None, name))
    conn.commit()


def _ledger_use(conn, name: str, window_s: int) -> tuple[int, int]:
    since = stamp(utcnow() - timedelta(seconds=window_s))
    used_bytes, used_requests = conn.execute(
        "SELECT coalesce(sum(bytes), 0), count(*) FROM secret_use "
        "WHERE name = ? AND decision = 'allowed' AND method <> 'SIGN' AND at >= ?",
        (name, since)).fetchone()
    return int(used_bytes), int(used_requests)


def quota_left(conn, name: str) -> dict | None:
    row = entry(conn, name)
    if row is None or not row["quota_window_s"]:
        return None
    with _metered_lock:
        used_bytes, used_requests = _quota_use(conn, name, row["quota_window_s"])
    return {
        "window_s": row["quota_window_s"],
        "max_bytes": row["quota_bytes"],
        "max_requests": row["quota_requests"],
        "used_bytes": used_bytes,
        "used_requests": used_requests,
        "bytes": (None if row["quota_bytes"] is None
                  else row["quota_bytes"] - used_bytes),
        "requests": (None if row["quota_requests"] is None
                     else row["quota_requests"] - used_requests),
    }


class _Reservation:
    def __init__(self) -> None:
        self.bytes = 0
        self.at: str | None = None


_metered: dict[tuple[str, str], list[_Reservation]] = {}
_pending_uses: dict[int, tuple[tuple, tuple[str, str], _Reservation]] = {}
_metered_lock = threading.Lock()


def _quota_use(conn, name: str, window_s: int) -> tuple[int, int]:
    used_bytes, used_requests = _ledger_use(conn, name, window_s)
    since = stamp(utcnow() - timedelta(seconds=window_s))
    for reservation in _metered.get((_database_of(conn), name), ()):
        if reservation.at is None or reservation.at >= since:
            used_bytes += reservation.bytes
            used_requests += 1
    return used_bytes, used_requests


def _forget_reservation(key, reservation) -> None:
    reservations = _metered.get(key, [])
    if reservation in reservations:
        reservations.remove(reservation)
    if not reservations:
        _metered.pop(key, None)


class _Meter:
    def __init__(self) -> None:
        self.conn = None
        self.rows = {}
        self.active = {}
        self.bytes = 0
        self.sent = False
        self.uncertain = False

    def open(self, conn, names: str | list[str]) -> None:
        names = [names] if isinstance(names, str) else names
        rows = {name: entry(conn, name) for name in names}
        with _metered_lock:
            if sum(map(len, _metered.values())) + len(names) > DEFERRED_LIMIT:
                raise Refusal(
                    "too many credential uses are waiting to be recorded "
                    "to account for another request. Nothing was sent.",
                    code="unavailable")
            for name, row in rows.items():
                if row is None or not row["quota_window_s"]:
                    continue
                spent_bytes, spent_requests = _quota_use(
                    conn, name, row["quota_window_s"])
                for unit, spent, maximum in (
                        ("requests", spent_requests, row["quota_requests"]),
                        ("bytes", spent_bytes, row["quota_bytes"])):
                    if maximum is not None and spent >= maximum:
                        raise Refusal(
                            f"'{name}' has used its {maximum:,} {unit} for "
                            f"the last {_window_words(row['quota_window_s'])}. "
                            f"Nothing was sent. The quota rolls as old calls "
                            f"leave the window; `xenia secret quota "
                            f"{shlex.quote(name)}` shows it.", code="quota")
            for name in names:
                reservation = _Reservation()
                _metered.setdefault((_database_of(conn), name), []).append(
                    reservation)
                self.active[name] = reservation
        self.conn = conn
        self.rows = rows
        self.bytes = 0
        self.sent = False
        self.uncertain = False

    def take(self, size: int) -> int:
        with _metered_lock:
            granted = size
            for name, row in self.rows.items():
                if row is not None and row["quota_bytes"] is not None:
                    used, _requests = _quota_use(
                        self.conn, name, row["quota_window_s"])
                    granted = max(0, min(granted, row["quota_bytes"] - used))
            for reservation in self.active.values():
                reservation.bytes += granted
            self.bytes += granted
        return granted

    def refund(self, size: int) -> None:
        with _metered_lock:
            for reservation in self.active.values():
                reservation.bytes -= size
            self.bytes -= size

    def record(self, conn, *, grants, writes=(), **row) -> str | None:
        uses = list(writes)
        with _metered_lock:
            for name, reservation in self.active.items():
                use = _use(**{**row, "name": name, "size": self.bytes,
                              "grant_id": grants[name]["id"]})
                reservation.at = use[1][0]
                _pending_uses[id(use[1])] = (
                    use[1], (_database_of(conn), name), reservation)
                uses.append(use)
            self.active = {}
        return _bookkeep(conn, uses, row["name"])

    def close(self) -> None:
        with _metered_lock:
            for name, reservation in self.active.items():
                if self.sent:
                    reservation.at = stamp(utcnow())
                else:
                    _forget_reservation((_database_of(self.conn), name),
                                        reservation)
            self.active = {}


def _window_words(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def fetch(conn, request: dict, *, store=None, opener=None,
          notify: bool = True,
          accepted: tuple[float, float] | None = None) -> dict:
    """Make one authenticated request on an agent's behalf."""
    return _timed(lambda: _admitted(conn, request, store=store, opener=opener,
                                    notify=notify), accepted)


def _admitted(conn, request: dict, *, store=None, opener=None,
              notify: bool = True) -> dict:
    meter = _Meter()
    try:
        return _admitted_metered(conn, request, store=store, opener=opener,
                                 notify=notify, meter=meter)
    finally:
        meter.close()


def _admitted_metered(conn, request: dict, *, store, opener, notify,
                      meter: _Meter) -> dict:
    if not request.get("binary") or not request.get("capture"):
        return _fetch(conn, request, store=store, opener=opener, notify=notify,
                      meter=meter)
    if not _downloads.acquire(blocking=False):
        name = str(request.get("secret") or "").strip()
        url = str(request.get("url") or "").strip()
        method = str(request.get("method") or "GET").upper()
        reason = (f"xenia is already streaming {MAX_DOWNLOADS} binary "
                  f"downloads, and keeps its other slots for ordinary calls. "
                  f"Nothing was sent. Retry when one of yours has finished.")
        _record(conn, name=name, client=request.get("client"),
                host=urlsplit(url).hostname or "", method=method, url=url,
                placed=None, decision="refused", reason=reason,
                code="unavailable", grant_id=None, status=None, size=None,
                duration_ms=0, echoed=False)
        return {"refused": reason, "code": "unavailable", "secret": name,
                "url": url}
    try:
        return _fetch(conn, request, store=store, opener=opener, notify=notify,
                      meter=meter)
    finally:
        _downloads.release()


def _fetch(conn, request: dict, *, store=None, opener=None,
           notify: bool = True, meter: _Meter | None = None) -> dict:
    started = time.monotonic()
    meter = meter or _Meter()
    name = str(request.get("secret") or "").strip()
    url = str(request.get("url") or "").strip()
    method = str(request.get("method") or "GET").upper()
    headers = request.get("headers") or {}
    body = request.get("body")
    client = request.get("client")
    capture = request.get("capture")
    body_file = request.get("body_file")
    file_bytes = file_sha = file_note = None
    binary = bool(request.get("binary"))
    timeout = min(float(request.get("timeout") or config.FETCH_TIMEOUT),
                  config.FETCH_MAX_TIMEOUT)
    mutating = method in MUTATING
    scrubber = Scrubber()
    host = ""

    def refuse(exc: Refusal, placed=None, grant_id=None) -> dict:
        reason = scrubber.text(str(exc))
        _record(conn, name=name, client=client, host=host, method=method,
                url=url, placed=placed, decision="refused", reason=reason,
                code=exc.code, grant_id=grant_id, status=None, size=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                echoed=False)
        return {"refused": reason, "code": exc.code, "secret": name,
                "url": url}

    try:
        if not name:
            raise Refusal("no credential named — pass 'secret'", code="malformed")
        if method not in METHODS:
            raise Refusal(f"not an HTTP method xenia will send: {method}",
                          code="malformed")
        if body_file is not None:
            if body is not None:
                raise Refusal("pass 'body' or 'body_file', not both",
                              code="malformed")
            body, file_bytes, file_sha = _read_body_file(body_file)
            file_note = (f"body_file: {file_bytes} bytes sha256 {file_sha}")
        if binary and not capture:
            raise Refusal(
                "a binary response needs 'capture' to name it: xenia will not "
                "decode these bytes, so there is nowhere in the reply to put "
                "them and a file is the only answer that keeps them whole",
                code="malformed")
        _check_headers(headers)

        names = credentials_named(url, headers, body, name)
        rows, grants, values, host, sending, pinned = _authorise(
            conn, names, url, method, store=store, notify=notify)

        profiles = profiles_for(rows[name], method)
        for profile in profiles.values():
            source = profile.get("key_id_from")
            if source and source not in values:
                raise Refusal(
                    f"the '{name}' signing profile reads its key id from "
                    f"'{source}', which this call did not authorise — name it "
                    f"with {{{{secret:{source}}}}} so its policy is checked "
                    f"too.",
                    code="off-policy")

        for extra in names:
            scrubber.add(extra, values[extra])
        with _stage("bookkeep"):
            nonce = next_nonce(conn, name, time.time())

        policies = {extra: body_policy_of(rows[extra]) for extra in names
                    if rows[extra]["body_policy"] is not None}
        permitted = None

        def gate(target_url: str, sent: dict, sent_body: str | None) -> None:
            nonlocal permitted
            for credential, rules in policies.items():
                try:
                    action = bodies.check(rules, method, target_url, sent, sent_body)
                except bodies.Unparsed as exc:
                    raise Refusal(
                        f"'{credential}' has a body policy and this request "
                        f"cannot be read: {exc}", code="off-policy") from exc
                except bodies.Denied as exc:
                    raise Refusal(f"'{credential}' does not permit this request — {exc}",
                                  code="off-policy") from exc
                if credential == name and permitted is None:
                    permitted = action

        target, sent_headers, data, placed, signed = _resolve(
            sending, headers, body, values, name, profiles, nonce,
            time.time(), scrubber, gate=gate)
        _check_headers(sent_headers)

        if not placed:
            raise Refusal(
                f"nothing in that request says where '{name}' goes. Put "
                f"{PLACEHOLDER} where the credential belongs — commonly a "
                f"header, e.g. headers: {{\"Authorization\": \"Bearer "
                f"{PLACEHOLDER}\"}} — or {{{{sign}}}} where the far side "
                f"wants a signature instead of the credential itself.",
                code="malformed")

        with _stage("bookkeep"):
            meter.open(conn, names)

    except Refusal as refusal:
        return refuse(refusal)
    except vault.VaultError as exc:
        text = str(exc)
        if "locked" in text.lower():
            return refuse(Refusal("the keyring is locked", code="unavailable"))
        return refuse(Refusal(
            f"the credential store would not answer: {exc}", code="unavailable"))
    except sqlite3.OperationalError as exc:
        _rollback(conn)
        return refuse(Refusal(
            f"xenia's database would not take a write before sending: {exc}. "
            f"Nothing was sent.", code="unavailable"))

    approval = grants[name]
    warnings: list[str] = []
    if "query" in placed:
        warnings.append(
            "the credential went into the query string, where it will sit in "
            "that server's access log — a header is free and does not")

    redirects: list[str] = []
    echoed_binary = False
    sink = _capture_target(str(capture), "response") if binary else None

    def watch(payload: bytes) -> None:
        """The echo check, over bytes, while they go past.

        A streamed body is never decoded and never held, so the text check at
        the end cannot see it. This is the only chance to notice a far side
        handing the credential back.
        """
        nonlocal echoed_binary
        if not echoed_binary and scrubber.echoed_bytes(payload):
            echoed_binary = True

    deadline = time.monotonic() + timeout

    def record(answer=None, *, reason=None, code=None, writes=(),
               echoed=False, captured=None):
        return meter.record(
            conn, grants=grants, writes=writes, name=name, client=client,
            host=host, method=method, url=url, placed=",".join(placed),
            decision="allowed", reason=reason, code=code,
            status=answer["status"] if answer is not None else None,
            duration_ms=int((time.monotonic() - started) * 1000),
            echoed=echoed, **(captured or {}))

    owner = (_database_of(conn), *sorted(
        (each, rows[each]["revision"], grants[each]["id"]) for each in names))

    def ask(limit: float, fresh: bool = False) -> dict:
        meter.sent = True
        with _stage("upstream"):
            return _send(target, method, sent_headers, data, limit, opener,
                         pinned, sink=sink, watch=watch, deadline=deadline,
                         meter=meter, owner=owner, fresh=fresh)

    def upstream() -> dict:
        began = time.monotonic()
        try:
            return ask(timeout)
        except reuse.Lost as lost:
            left = timeout - (time.monotonic() - began)
            if left <= 0:
                raise
            unrecorded = record(reason=scrubber.text(str(lost)),
                                code="sent-outcome-unknown")
            if unrecorded:
                warnings.append(f"call not recorded: {unrecorded}")
            try:
                meter.open(conn, names)
            except Refusal as refused:
                warnings.append(f"not asked a second time: {refused}")
                raise lost from None
            warnings.append(
                f"asked twice: {scrubber.text(str(lost))}. Both requests are "
                f"on record and count against the quota")
        return ask(left, fresh=True)

    try:
        answer = upstream()
        for _hop in range(config.FETCH_MAX_REDIRECTS):
            location = answer["headers"].get("Location") or \
                answer["headers"].get("location")
            if answer.get("cut") or not (
                    300 <= answer["status"] < 400 and location):
                break
            following = urljoin(target, location)
            redirects.append(scrubber.text(following) or "")
            if mutating:
                # A redirected write is a second write, and the far side has
                # already seen the first.
                warnings.append(
                    "did not follow a redirect on a mutating call: re-sending "
                    "the body would be a second write. Re-issue against the "
                    "new location yourself if that is what you meant.")
                break
            if _origin(following) != _origin(target):
                warnings.append(
                    f"stopped at a redirect to "
                    f"{scrubber.text(_origin(following)[1])}: the credential "
                    f"is not carried across origins")
                break
            try:
                for extra in names:
                    _host, following, pinned = permit(rows[extra], following,
                                                      method)
                if policies:
                    gate(following, sent_headers,
                         data.decode() if data is not None else None)
            except Refusal as refused:
                warnings.append(f"stopped at a redirect: {scrubber.text(str(refused))}")
                break
            unrecorded = record(answer)
            if unrecorded:
                warnings.append(f"call not recorded: {unrecorded}")
            try:
                meter.open(conn, names)
            except Refusal as refused:
                warnings.append(f"stopped at a redirect: {refused}")
                break
            target = following
            answer = upstream()
    except Unsent as unsent:
        meter.sent = False
        return refuse(Refusal(str(unsent), code=unsent.code))
    except Exception as exc:
        detail = scrubber.text(f"{type(exc).__name__}: {exc}")
        if meter.uncertain:
            detail += ("; the failed read did not report its byte count, so "
                       "its reserved allowance remains charged to HTTP quotas")
        # After the bytes went out a timeout is not a failure but an unknown:
        # the far side may have acted. Saying 'timeout' would invite a retry.
        code = "sent-outcome-unknown"
        unrecorded = record(reason=detail, code=code)
        if unrecorded:
            warnings.append(f"call not recorded: {unrecorded}")
        return {"error": detail, "code": code, "secret": name, "url": url,
                "warnings": warnings, "signed": signed}

    raw: bytes = answer["raw"]
    streamed = answer.get("streamed")
    if (answer.get("cut") == "quota"
            or streamed and streamed.get("cut") == "quota"):
        if streamed:
            try:
                Path(streamed["path"]).unlink()
            except OSError:
                pass
        detail = (f"A credential used by this call reached its byte quota "
                  f"after {meter.bytes:,} bytes in this response. Xenia "
                  f"stopped reading before it could establish a complete "
                  f"response; any partial file was removed. Received bytes "
                  f"count against "
                  f"each credential's HTTP quota.")
        unrecorded = record(answer, reason=detail, code="quota",
                            echoed=echoed_binary)
        if unrecorded:
            warnings.append(f"call not recorded: {unrecorded}")
        return {"error": detail, "code": "quota", "secret": name, "url": url,
                "warnings": warnings, "signed": signed}
    if streamed:
        # Nothing was decoded and nothing is held: the body is already on disk.
        truncated_bytes = streamed["truncated"]
        text = ""
    else:
        truncated_bytes = len(raw) > config.FETCH_MAX_BYTES
        text = raw[:config.FETCH_MAX_BYTES].decode("utf-8", "replace")
    size = streamed["bytes"] if streamed else len(raw)

    out_headers = {k: v for k, v in answer["headers"].items()
                   if k.lower() not in DROPPED_HEADERS}
    cookies = [k for k in answer["headers"] if k.lower() in DROPPED_HEADERS]

    echoed = echoed_binary or scrubber.echoed(text) or any(
        scrubber.echoed(str(v)) for v in out_headers.values())
    if echoed:
        warnings.append(
            f"that response contained a credential this call used — the far "
            f"side has it in something it sent back, and the fix for that is "
            f"to rotate it, not to redact this reply")

    scrubbed = scrubber.text(text) or ""
    captured: dict[str, Any] = {}
    if capture:
        request_path, request_digest = _capture(
            str(capture), "request", scrubber.text(
                f"{method} {url}\n" + json.dumps(
                    {k: v for k, v in (headers or {}).items()}, indent=1)
                + "\n\n" + (_json_body(body)[0] if body is not None else "")
            ).encode())
        if streamed:
            # Already written, byte for byte, by the drain. It is NOT scrubbed:
            # these bytes are the object the caller asked for, and rewriting
            # them would corrupt it as surely as decoding would. `echoed` is
            # how a credential in there is reported instead.
            response_path = streamed["path"]
            response_digest = streamed["sha256"]
            response_bytes = streamed["bytes"]
        else:
            response_path, response_digest = _capture(
                str(capture), "response", scrubbed.encode())
            response_bytes = len(scrubbed.encode())
        captured = {"request_path": request_path,
                    "request_sha256": request_digest,
                    "response_path": response_path,
                    "response_sha256": response_digest,
                    "response_bytes": response_bytes}

    body_text = scrubbed
    if streamed:
        body_text = (f"[{streamed['bytes']:,} bytes written undecoded to "
                     f"{streamed['path']}; sha256 {streamed['sha256']}"
                     + ("; TRUNCATED at the binary ceiling]" if truncated_bytes
                        else "]"))
    elif len(body_text) > config.FETCH_BODY_CHARS:
        kept = f"…[+{len(body_text) - config.FETCH_BODY_CHARS} chars"
        kept += f"; whole response at {captured['response_path']}]" if captured \
            else ("; pass 'capture' for the whole response in a file, since a "
                  "cut JSON body does not fail loudly]")
        body_text = body_text[:config.FETCH_BODY_CHARS] + kept
    elif truncated_bytes:
        body_text += "…[response longer than xenia will read]"

    duration = int((time.monotonic() - started) * 1000)
    unrecorded = record(answer, writes=[
        _extend(approval, mutating),
        ("UPDATE secret SET last_used_at = max(coalesce(last_used_at, ''), ?) "
         "WHERE name = ?", (stamp(utcnow()), name)),
    ], reason="; ".join(part for part in (
        f"action: {permitted}" if permitted else None, file_note) if part)
        or None,
        echoed=echoed, captured={key: captured.get(key) for key in
                                ("request_path", "response_path",
                                 "request_sha256", "response_sha256")})
    if unrecorded:
        warnings.append(f"call not recorded: {unrecorded}")

    if cookies:
        warnings.append(
            f"dropped {len(cookies)} cookie header(s): a session cookie is a "
            f"credential too")

    return {
        "status": answer["status"],
        "reason": scrubber.text(answer["reason"]),
        "headers": {scrubber.text(k): scrubber.text(v)
                    for k, v in out_headers.items()},
        "body": body_text,
        "bytes": size,
        "binary": bool(streamed),
        "duration_ms": duration,
        # The template, not the request that was sent. They differ by exactly
        # the credential.
        "url": url,
        "secret": name,
        "used": names,
        "signed": signed,
        "action": permitted,
        "placed": placed,
        "redirects": redirects,
        "warnings": warnings,
        **({"body_file": body_file, "body_file_bytes": file_bytes,
            "body_file_sha256": file_sha} if file_sha else {}),
        **captured,
    }


def sign_only(conn, request: dict, *, store=None, notify: bool = True,
              accepted: tuple[float, float] | None = None) -> dict:
    """Sign a payload xenia is not going to send.

    Where the caller sends the request itself, there is nothing here to make
    — only a signature. It comes back because a signature is not the
    credential: it is specific to this payload and worth nothing against
    another.
    """
    return _timed(lambda: _sign_only(conn, request, store=store,
                                     notify=notify), accepted)


def _sign_only(conn, request: dict, *, store=None, notify: bool = True) -> dict:
    started = time.monotonic()
    name = str(request.get("secret") or "").strip()
    profile_name = str(request.get("profile") or "default")
    payload = request.get("payload")
    client = request.get("client")

    scrubber = Scrubber()

    def refuse(exc: Refusal) -> dict:
        reason = scrubber.text(str(exc))
        _record(conn, name=name, client=client, host="(sign)", method="SIGN",
                url=f"profile:{profile_name}", placed=None, decision="refused",
                reason=reason, code=exc.code, grant_id=None, status=None,
                size=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                echoed=False)
        return {"refused": reason, "code": exc.code, "secret": name}

    try:
        if not name or payload is None:
            raise Refusal("sign needs 'secret' and 'payload'", code="malformed")
        row = conn.execute("SELECT name, backend, revision FROM secret "
                           "WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise Refusal(f"no credential called '{name}'", code="off-policy")

        # A SIGNATURE IS A USE. There is no host to bind it to, so the grant is
        # the whole control here and it is required exactly as for a request.
        # The PROFILE is part of the question: a standing approval names the
        # profiles it covers, so one job's unattended approval is not a
        # signing oracle for every other profile on the same credential.
        approval = live_grant(conn, name, SIGN_SCOPE, True, profile_name)
        if approval is None:
            _let_go(conn, name)
            # ASK THE SAME WAY A REQUEST DOES. The prompt, the cool-off and the
            # grant are the same on both.
            ended: dict[str, Any] = {}
            allowed = None
            if notify and (time.monotonic()
                           - _asked.get((name, SIGN_SCOPE), 0.0)) > ASK_COOLOFF:
                _asked[(name, SIGN_SCOPE)] = time.monotonic()
                allowed = ask_to_use(name, SIGN_SCOPE, "SIGN", known=False,
                                     ended=ended)
            if not allowed:
                raise Refusal(
                    f"'{name}' is not approved for signing "
                    f"'{profile_name}' right now."
                    + _why_not(ended if allowed is not None
                               else {"how": "unasked"},
                               name, SIGN_SCOPE, True, profile_name),
                    code="unapproved")
            approval = grant(conn, name, SIGN_SCOPE, mutating=True,
                             source="prompt")
            _asked.pop((name, SIGN_SCOPE), None)

        value = _value_of(conn, row, approval, store)
        if value is None:
            raise Refusal(f"the credential store has no value for '{name}'",
                          code="no-value")
        scrubber.add(name, value)

        profile = profile_of(conn, name, profile_name, "SIGN")
        if profile is None:
            raise Refusal(
                f"'{name}' has no signing profile called '{profile_name}'",
                code="off-policy")
        if live_grant(conn, name, SIGN_SCOPE, True, profile_name) is None:
            _let_go(conn, name)
            raise Refusal(
                f"the approval for signing '{profile_name}' with '{name}' "
                f"ended while this call was waiting: it was revoked, it ran "
                f"out, or the profile was changed. Nothing was signed."
                + _why_not({"how": "unasked"}, name, SIGN_SCOPE, True,
                           profile_name),
                code="unapproved")

        text, is_json = _json_body(payload)
        with _stage("bookkeep"):
            nonce = next_nonce(conn, name, time.time())
        context = signing.Context(
            secret=value, method="SIGN", url="", headers={}, body=text,
            config=profile, nonce=nonce, now=time.time())
        try:
            with _stage("sign"):
                signature = signing.sign(profile, context)
        except signing.SchemeError as exc:
            raise Refusal(str(exc), code=exc.code) from exc
    except Refusal as refusal:
        return refuse(refusal)
    except vault.VaultError as exc:
        text = str(exc)
        if "locked" in text.lower():
            return refuse(Refusal("the keyring is locked", code="unavailable"))
        return refuse(Refusal(f"the credential store would not answer: {exc}",
                              code="unavailable"))
    except sqlite3.OperationalError as exc:
        _rollback(conn)
        return refuse(Refusal(
            f"xenia's database would not take a write before signing: {exc}. "
            f"Nothing was signed.", code="unavailable"))

    unrecorded = _bookkeep(conn, [
        _extend(approval, True),
        _use(name=name, client=client, host=SIGN_SCOPE, method="SIGN",
             url=f"profile:{profile_name}", placed=f"sign:{profile_name}",
             decision="allowed", reason=None, code=None,
             grant_id=approval["id"], status=None, size=len(text),
             duration_ms=int((time.monotonic() - started) * 1000),
             echoed=False),
    ], name)
    reply = {"signature": signature, "secret": name, "profile": profile_name,
             "nonce": context.nonce, "signed_bytes": len(text),
             "headers": dict(context.headers)}
    if unrecorded:
        reply["warnings"] = [f"signature not recorded: {unrecorded}"]
    return reply


DEFERRED_LIMIT = 1000

DEFERRED_ATTEMPTS = 20

_deferred: list[tuple[str, tuple, int, str | None]] = []
_deferred_lock = threading.Lock()


def _use(**row) -> tuple[str, tuple]:
    return ("INSERT INTO secret_use (at, name, client, host, method, url, "
            "  placed, decision, reason, code, grant_id, status, bytes, "
            "  duration_ms, echoed, request_path, response_path, "
            "  request_sha256, response_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (stamp(utcnow()), row["name"], row.get("client"), row["host"],
             row["method"], row["url"], row["placed"], row["decision"],
             row["reason"], row.get("code"), row["grant_id"], row["status"],
             row["size"], row["duration_ms"], int(bool(row["echoed"])),
             row.get("request_path"), row.get("response_path"),
             row.get("request_sha256"), row.get("response_sha256")))


def _record(conn, **row) -> str | None:
    return _bookkeep(conn, [_use(**row)], row.get("name"))


def _rollback(conn) -> None:
    try:
        conn.rollback()
    except Exception:
        pass


def _bookkeep(conn, writes: list[tuple[str, tuple]], name: str | None) -> str | None:
    with _stage("bookkeep"):
        writer = _writer
        if writer is not None:
            writer.put(conn, writes, name)
            return None
        return _write_down(conn, writes, name)


class Writer:

    def __init__(self) -> None:
        import queue

        self._jobs: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self._conns: dict[str, sqlite3.Connection] = {}

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="xenia-broker-writer")
        self._thread.start()

    def put(self, conn, writes: list[tuple[str, tuple]], name: str | None) -> None:
        self._jobs.put((_database_of(conn), list(writes), name))

    def flush(self, timeout: float = 30.0) -> bool:
        done = threading.Event()
        self._jobs.put(done)
        return done.wait(timeout)

    def stop(self, timeout: float = 30.0) -> None:
        self.flush(timeout)
        self._jobs.put(None)
        if self._thread is not None:
            self._thread.join(timeout)
        for conn in self._conns.values():
            try:
                conn.close()
            except Exception:
                pass
        self._conns.clear()

    def _run(self) -> None:
        while True:
            job = self._jobs.get()
            if job is None:
                return
            if isinstance(job, threading.Event):
                job.set()
                continue
            path, writes, name = job
            try:
                conn = self._conns.get(path)
                if conn is None:
                    from . import db
                    conn = self._conns[path] = db.connect(path)
                _write_down(conn, writes, name)
            except Exception as exc:
                self._conns.pop(path, None)
                _write_down_failed(writes, name, exc)


def _write_down_failed(writes, name, exc) -> None:
    with _deferred_lock:
        _deferred.extend((sql, params, 0, name) for sql, params in writes)
        overflow = max(0, len(_deferred) - DEFERRED_LIMIT)
        del _deferred[:overflow]
    try:
        from . import ingest
        path = config.fallback_log()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as handle:
            handle.write(f"{ingest.utcnow()}\tbroker\tcould not open the "
                         f"database to record a credential use for {name}: "
                         f"{type(exc).__name__}: {exc}; {len(writes)} write(s) "
                         f"queued, {overflow} dropped\n")
    except Exception:
        pass


_writer: Writer | None = None


def _write_down(conn, writes: list[tuple[str, tuple]], name: str | None) -> str | None:
    with _deferred_lock:
        waiting = list(_deferred)
        _deferred.clear()
    fresh = [(sql, params, 0, name) for sql, params in writes]
    try:
        for sql, params, _tries, _owner in waiting + fresh:
            conn.execute(sql, params)
        with _metered_lock:
            conn.commit()
            for _sql, params, _tries, _owner in waiting + fresh:
                pending = _pending_uses.pop(id(params), None)
                if pending is not None:
                    _forget_reservation(pending[1], pending[2])
        return None
    except Exception as exc:
        _rollback(conn)
        problem = str(exc) or type(exc).__name__
        busy = isinstance(exc, sqlite3.OperationalError) and any(
            word in problem.lower() for word in ("locked", "busy"))
    if busy:
        retry = waiting + fresh
    else:
        retry = [(sql, params, tries + 1, owner)
                 for sql, params, tries, owner in waiting
                 if tries + 1 < DEFERRED_ATTEMPTS]
    with _deferred_lock:
        _deferred[:0] = retry
        overflow = max(0, len(_deferred) - DEFERRED_LIMIT)
        del _deferred[:overflow]
    lost = len(waiting) + len(fresh) - len(retry) + overflow
    try:
        from . import ingest
        path = config.fallback_log()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as handle:
            handle.write(f"{ingest.utcnow()}\tbroker\tcould not record a "
                         f"credential use for {name}: {problem}; "
                         f"{len(retry)} write(s) queued, {lost} dropped\n")
    except Exception:
        pass
    return problem


#: How long a prompt stays in front of the user before the call gives up on
#: it. Short enough to sit inside an agent's own timeout, so the answer
#: usually arrives while the call is still waiting for it.
APPROVAL_WAIT = float(os.environ.get("XENIA_APPROVAL_WAIT", 25))

#: After a refusal or an unanswered prompt, how long before the same question
#: may be put on screen again. An agent in a retry loop must not be able to
#: paper the desktop with prompts.
ASK_COOLOFF = float(os.environ.get("XENIA_ASK_COOLOFF", 60))

_asked: dict[tuple[str, str], float] = {}


#: How long after taking a prompt down an answer already on the wire still
#: counts. Not politeness: the daemon sends ActionInvoked before it answers a
#: close, so a click in that last instant is an answer xenia already has, and
#: would otherwise throw away for having asked one moment too late.
CLOSE_GRACE = float(os.environ.get("XENIA_PROMPT_CLOSE_GRACE", 0.75))

#: What the reason in NotificationClosed means, in the words the refusal uses.
#: 3 is "a CloseNotification call", which here is only ever xenia's own.
CLOSED_REASONS = {1: "expired", 2: "dismissed", 3: "timed-out", 4: "dismissed"}


def _short(text: str, limit: int = 34) -> str:
    """A name that still fits in a notification, recognisable at both ends.

    The prompt is a fixed-width box with its buttons UNDER the body, so a long
    name grows the body until the daemon pushes Allow and Deny off the bottom
    and the user is left holding a question they cannot answer. Eliding the
    middle keeps the head and the tail, which is where a long identifier
    carries its identity.
    """
    text = str(text)
    if len(text) <= limit:
        return text
    head = limit // 2
    tail = limit - head - 1
    return f"{text[:head]}…{text[-tail:]}"


def ask_to_use(name: str, host: str, method: str, *, known: bool,
               wait: float | None = None,
               ended: dict | None = None) -> bool | None:
    """Put the decision in front of the user. True, False, or None if unasked.

    A notification with buttons, because it is the one dialogue this machine
    can raise without a toolkit — and dismissing it counts as no.

    xenia takes the prompt down itself, on every path out of here. The
    expire_timeout in the spec is a hint and the daemons that matter ignore it
    for any notification carrying actions. A prompt left to the daemon
    therefore outlives the call it belongs to, and
    what is left on screen is Allow and Deny on a question nobody is waiting
    on any more — a click that gets no grant, no error and no feedback at all,
    and a refusal that then tells the agent the user declined. It is worst
    with two calls queued: the prompts stack up on the desktop while the calls
    run one at a time, so all but one of them is already dead.

    `ended` is filled in with how it ended, which is what the refusal an agent
    reads is written from.
    """
    from .dbus import Connection, Variant

    ended = {} if ended is None else ended
    window = APPROVAL_WAIT if wait is None else wait
    ended["seconds"] = window
    answer: dict[str, Any] = {}
    wanted: dict[str, Any] = {}
    done = threading.Event()

    try:
        conn = Connection().connect()
    except Exception:
        ended["how"] = "unasked"
        return None

    def take_down() -> None:
        """Take the prompt off the screen, once, whatever happened to it."""
        if not wanted.get("id") or wanted.get("gone"):
            return
        wanted["gone"] = True
        try:
            conn.call("org.freedesktop.Notifications",
                      "/org/freedesktop/Notifications",
                      "org.freedesktop.Notifications", "CloseNotification",
                      "u", [wanted["id"]], timeout=2.0)
        except Exception:
            pass

    try:
        caps = conn.call("org.freedesktop.Notifications",
                         "/org/freedesktop/Notifications",
                         "org.freedesktop.Notifications", "GetCapabilities")[0]
        if "actions" not in list(caps):
            ended["how"] = "unasked"
            return None

        def invoked(message) -> None:
            if message.body and message.body[0] == wanted.get("id"):
                answer["choice"] = message.body[1]
                done.set()

        def closed(message) -> None:
            if message.body and message.body[0] == wanted.get("id"):
                answer.setdefault(
                    "closed", message.body[1] if len(message.body) > 1 else 0)
                wanted["gone"] = True
                done.set()

        for member, handler in (("ActionInvoked", invoked),
                                ("NotificationClosed", closed)):
            conn.on_signal("/org/freedesktop/Notifications",
                           "org.freedesktop.Notifications", member, handler)

        wanted["id"] = conn.call(
            "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications", "Notify", "susssasa{sv}i",
            ["xenia", 0, "dialog-password",
             # SHORT, because the buttons sit under this text. Naming the
             # credential and the host once each is the whole message.
             f"Use '{_short(name)}' at {_short(host, 28)}?",
             (f"An agent wants to "
              f"{'sign with it' if host == SIGN_SCOPE else ('send ' + method) if method in MUTATING else ('read ' + method)}"
              f"{'' if host == SIGN_SCOPE else ' here'}."
              + ("" if known else " Allowing also keeps it allowed.")),
             ["allow", "Allow", "deny", "Deny"],
             {"urgency": Variant("y", 2)},
             # Still sent, because a daemon that honours it is a backstop for
             # a xenia that dies holding the prompt. Nothing here depends on
             # it being honoured.
             int(window * 1000)])[0]

        if not done.wait(window):
            take_down()
            done.wait(CLOSE_GRACE)

        if answer.get("choice"):
            ended["how"] = ("allowed" if answer["choice"] == "allow"
                            else "denied")
            return answer["choice"] == "allow"
        if "closed" in answer:
            ended["how"] = CLOSED_REASONS.get(answer["closed"], "dismissed")
            return False
        ended["how"] = "timed-out"
        return False
    except Exception:
        ended.setdefault("how", "unasked")
        return None
    finally:
        # Every path, including the ones that got here by raising: a prompt
        # that outlives the call is a button with nothing behind it.
        take_down()
        try:
            conn.close()
        except Exception:
            pass


#: What to tell an agent about a prompt that did not come back as an approval.
#: Which of these it was is the difference between the user having said no and
#: the user never having been given a live prompt to say it with.
PROMPT_ENDINGS = {
    "allowed": "",
    "denied": " The prompt on the user's desktop was declined.",
    "dismissed": " The prompt on the user's desktop was dismissed without an "
                 "answer.",
    "expired": " The prompt on the user's desktop closed before it was "
               "answered.",
    "timed-out": " The prompt on the user's desktop went unanswered for "
                 "{seconds:.0f}s and has been taken down, so there is nothing "
                 "left on screen to click.",
}

#: What it says for a caller that did not ask how it ended.
PROMPT_ENDED_SOMEHOW = (" The prompt on the user's desktop was declined or "
                        "went unanswered.")


def _why_not(ended: dict, name: str, host: str, mutating: bool,
             profile: str | None = None) -> str:
    """The second half of an unapproved refusal: what happened, then what to do."""
    how = ended.get("how")
    if how is None:
        said = PROMPT_ENDED_SOMEHOW
    elif how == "unasked":
        said = ""
    else:
        said = PROMPT_ENDINGS.get(how, PROMPT_ENDED_SOMEHOW).format(
            seconds=ended.get("seconds") or APPROVAL_WAIT)

    if how in ("denied", "dismissed"):
        return said

    # NOBODY WAS THERE. A prompt that timed out is the signature of work on a
    # timer, and telling that caller to "ask the user to run" something is
    # advice for a case that will recur at the same hour tomorrow. Name the
    # standing approval instead, and say where it is given with a mouse.
    if how in ("timed-out", "expired"):
        said += (" Nobody answered, which is what unattended work looks like: "
                 "a prompt is not a control when there is no one at the "
                 "keyboard. If this runs on a schedule it wants a STANDING "
                 "approval — an end date and a written reason instead of a "
                 "four-hour ceiling"
                 + (f", scoped to the profiles it needs ('{profile}')"
                    if profile else "")
                 + ". Open the xenia report, Credentials, Approve…, or see "
                   "`xenia grant --help`.")

    # QUOTED, because this is an instruction someone pastes. A credential named
    # after a service has spaces in it and the signing scope is literally
    # "(sign)", so an unquoted form is a command that fails in any shell — a
    # parenthesis error, or a grant for the wrong name.
    return (f"{said} ACTION: ask the user to run "
            f"`xenia grant {shlex.quote(name)} --host {shlex.quote(host)}"
            f"{' --write' if mutating else ''}` in their own terminal, "
            f"then retry.")


def _approved_for(row, host: str, method: str) -> bool:
    """Whether this exact use has been said yes to before."""
    return (_matches(host, json.loads(row["hosts"]))
            and method in json.loads(row["methods"]))


def _decide(conn, row, host: str, method: str, *, notify: bool = True):
    """Ask whether this use is allowed, and let the answer set the scope.

    Store credential scope on approval
    """
    name = row["name"]
    mutating = method in MUTATING
    known = _approved_for(row, host, method)
    recent = _asked.get((name, host), 0.0)
    allowed = None
    ended: dict[str, Any] = {}

    if notify and time.monotonic() - recent > ASK_COOLOFF:
        _asked[(name, host)] = time.monotonic()
        allowed = ask_to_use(name, host, method, known=known, ended=ended)

    if not allowed:
        raise Refusal(
            f"'{name}' is not approved for {method} {host}."
            + _why_not(ended if allowed is not None else {"how": "unasked"},
                       name, host, mutating),
            code="unapproved")

    hosts = json.loads(row["hosts"])
    methods = json.loads(row["methods"])
    if not _matches(host, hosts):
        hosts.append(host)
    if method not in methods:
        methods.append(method)
    conn.execute("UPDATE secret SET hosts = ?, methods = ? WHERE name = ?",
                 (json.dumps(hosts), json.dumps(methods), name))
    conn.commit()
    _asked.pop((name, host), None)
    return entry(conn, name), grant(conn, name, host, mutating=mutating,
                                    source="prompt")


def _ask(name: str, host: str, mutating: bool, *, notify: bool = True) -> None:
    """Tell the user an agent is waiting on them, on their own desktop.

    A refusal the agent can read is not enough on its own: the person who can
    lift it is looking at something else, and the message telling them what to
    run is inside a transcript they are not reading.
    """
    if not notify:
        return
    verb = "write with" if mutating else "read with"
    # The body keeps the command VERBATIM — it is there to be copied — but the
    # summary is elided like every other prompt.
    _notify(f"xenia: {_short(name)} not approved",
            f"An agent wants to {verb} it against {_short(host, 28)}.\n"
            f"xenia grant {shlex.quote(name)} --host {shlex.quote(host)}"
            f"{' --write' if mutating else ''}")


def _notify(summary: str, body: str) -> None:
    try:
        if sys.platform == "darwin":
            import subprocess
            subprocess.run(
                ["osascript", "-e",
                 f'display notification {json.dumps(body)} with title '
                 f'{json.dumps(summary)}'],
                capture_output=True, timeout=5)
            return
        from .dbus import Connection, Variant
        conn = Connection().connect()
        try:
            conn.call("org.freedesktop.Notifications",
                      "/org/freedesktop/Notifications",
                      "org.freedesktop.Notifications", "Notify",
                      "susssasa{sv}i",
                      ["xenia", 0, "dialog-password", summary, body, [],
                       {"urgency": Variant("y", 2)}, 0])
        finally:
            conn.close()
    except Exception:
        pass


# --------------------------------------------------------------------------
# The socket: how the MCP server asks for a call it cannot make itself
# --------------------------------------------------------------------------

def socket_path() -> str:
    return str(config.broker_socket())


class BrokerAlreadyListening(BrokerError, OSError):
    """Another xenia is already answering on this socket. Not ours to take."""


def socket_is_live(path: str, timeout: float = 1.0) -> bool:
    """Is something ANSWERING at `path`, as opposed to a file left behind?

    The two are indistinguishable by `os.path.exists`, and telling them apart
    is the whole difference between a restart and a machine where every
    credentialed call fails. A unix socket whose listener is gone still leaves
    the file; connecting to it raises ECONNREFUSED.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return True


#: The socket contract. A program outside this repo depends on it, so this is
#: documentation of an interface xenia intends to keep, not a list of what the
#: code happens to do today.
OPS = {
    "ping": "is the broker up. -> {ok, pid, action_keys}",
    "ops": "this contract, the refusal codes, and which signing schemes are "
           "available on this machine. -> {ops, codes, schemes}",
    "fetch": "make one authenticated HTTP request. Takes {secret, url, "
             "method, headers, body, body_file, timeout, capture, binary}; "
             "'body_file' is an absolute path xenia reads and sends exactly as "
             "an inline body (never with 'body'), and the reply adds "
             "{body_file, body_file_bytes, body_file_sha256}; credentials go "
             "where {{secret}} / {{secret:name}} appear and signatures where "
             "{{sign}} / {{sign:profile}} do. -> {status, reason, headers, "
             "body, bytes, duration_ms, url, used, signed, placed, redirects, "
             "warnings, binary} or {refused, code} or {error, code}. With "
             "'capture', also {request_path, response_path, request_sha256, "
             "response_sha256}. 'binary' needs 'capture' and streams the body "
             "to that file undecoded and uncut, up to FETCH_MAX_BINARY_BYTES: "
             "the ordinary path decodes as UTF-8 with 'replace', which "
             "silently corrupts anything that is not text. 'timeout' bounds "
             "the whole binary transfer, and at most MAX_DOWNLOADS binary "
             "fetches run at once; past that one is refused 'unavailable'. "
             "Every reply also carries 'timing'.",
    "sign": "sign a payload xenia will not send, for a chain the caller "
            "broadcasts to itself. Takes {secret, profile, payload}. -> "
            "{signature, nonce, signed_bytes, timing} or {refused, code, "
            "timing}.",
}

TIMING = ("{received_wall_ms: epoch ms when the broker accepted the "
          "connection, queued_ms: accepted -> handler started, keyring_ms: "
          "reading credentials from the store, sign_ms: computing signatures, "
          "upstream_ms: connect, send and read the far side's answer, "
          "bookkeep_ms: xenia's own database writes, approval_ms: everything "
          "else the handler did (grants, policy, building the request), "
          "total_ms}; monotonic clocks, milliseconds")


#: How long an accepted connection has to finish sending its request, and how
#: many may be in flight at once. Without these a same-uid process opens
#: connections, sends no newline, and every handler thread blocks in recv
#: forever — the broker stops answering anyone, having refused nothing.
CLIENT_READ_TIMEOUT = float(os.environ.get("XENIA_BROKER_READ_TIMEOUT", 20))
MAX_CLIENTS = int(os.environ.get("XENIA_BROKER_MAX_CLIENTS", 16))
HELD_SWEEP_S = float(os.environ.get("XENIA_HELD_SWEEP_S", 30))
KEPT_SWEEP_S = float(os.environ.get("XENIA_KEPT_SWEEP_S", 5))


class Server:
    """Listens on a unix socket in the service, one request per connection."""

    def __init__(self, path: str | None = None, db_path=None) -> None:
        self.path = path or socket_path()
        self.db_path = db_path
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False
        self._inode: int | None = None
        self._slots = threading.Semaphore(MAX_CLIENTS)
        self._writer: Writer | None = None
        self._migrated = False
        self._stopping = threading.Event()

    def start(self) -> str:
        parent = os.path.dirname(self.path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        if os.path.exists(self.path):
            # NEVER unlink a socket something is still answering on. Doing that
            # is how a machine ends up with a live broker nobody can reach:
            # the second instance unlinks the first's socket, binds a NEW inode
            # at the same path and then exits, leaving a file that every client
            # gets ECONNREFUSED from while the first instance listens happily
            # on an inode with no name. `ss -lx` still shows a LISTEN row at the
            # path, which is what makes it look like the service is fine.
            if socket_is_live(self.path):
                raise BrokerAlreadyListening(
                    f"another xenia is already listening on {self.path}; "
                    "stop it before starting a second one. Nothing was "
                    "changed, and the running broker still answers.")
            os.unlink(self.path)

        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        os.chmod(self.path, 0o600)
        # Which inode we bound, so stop() removes OUR socket and not whatever
        # is at the path by then. The unlink is the same hazard as the bind.
        try:
            self._inode = os.stat(self.path).st_ino
        except OSError:
            self._inode = None
        self._sock.listen(8)
        global _writer
        self._writer = Writer()
        self._writer.start()
        _writer = self._writer
        self._running = True
        self._thread = threading.Thread(target=self._accept, daemon=True,
                                        name="xenia-broker")
        self._thread.start()
        self._stopping.clear()
        threading.Thread(target=self._sweep, daemon=True,
                         name="xenia-broker-held").start()
        threading.Thread(target=self._expire, daemon=True,
                         name="xenia-broker-kept").start()
        providers.start()
        return self.path

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
        try:
            if self._inode is not None and os.stat(self.path).st_ino == self._inode:
                os.unlink(self.path)
        except OSError:
            pass
        self._inode = None
        global _writer
        if self._writer is not None:
            if _writer is self._writer:
                _writer = None
            self._writer.stop()
            self._writer = None
        self._stopping.set()
        forget_held()
        _pool.clear()
        providers.stop()

    def _connection(self) -> sqlite3.Connection:
        from . import db
        conn = db.connect(self.db_path, migrated=self._migrated)
        self._migrated = True
        return conn

    def _sweep(self) -> None:
        while not self._stopping.wait(HELD_SWEEP_S):
            try:
                conn = self._connection()
            except Exception:
                continue
            try:
                sweep_held(conn)
                sweep_kept(conn)
            except Exception:
                pass
            finally:
                conn.close()

    def _expire(self) -> None:
        while not self._stopping.wait(KEPT_SWEEP_S):
            try:
                _egress_rule()
                _pool.expire()
            except Exception:
                pass

    def _accept(self) -> None:
        while self._running and self._sock is not None:
            try:
                client, _ = self._sock.accept()
            except OSError:
                break
            accepted = (time.monotonic(), time.time())
            if not self._slots.acquire(blocking=False):
                # Refusing is the answer, not queueing behind it: a caller
                # told the broker is busy can retry, and a caller waiting on a
                # thread that will never free is just another wedged client.
                _turn_away(client)
                continue
            threading.Thread(target=self._one, args=(client, accepted), daemon=True,
                             name="xenia-broker-call").start()

    def _one(self, client: socket.socket,
             accepted: tuple[float, float] | None = None) -> None:
        try:
            self._answer(client, accepted)
        finally:
            self._slots.release()

    def _answer(self, client: socket.socket,
                accepted: tuple[float, float] | None = None) -> None:
        with client:
            client.settimeout(CLIENT_READ_TIMEOUT)
            try:
                who = _peer(client)
                if who.get("uid") not in (None, os.getuid()):
                    client.sendall(json.dumps(
                        {"protocol": config.PROTOCOL_VERSION,
                         "error": "not your socket",
                         "code": "off-policy"}).encode() + b"\n")
                    return
                payload = _read_line(client)
                reply = self.handle(json.loads(payload), who, accepted)
            except Exception as exc:
                # PROTOCOL BELONGS ON THIS REPLY TOO. Without it a caller that
                # checks the version — which it must, since that is what the
                # number is for — reads every server-side crash as "your client
                # is out of date" and reports that instead of the actual error.
                reply = {"protocol": config.PROTOCOL_VERSION,
                         "error": f"{type(exc).__name__}: {exc}",
                         "code": "unknown"}
            try:
                client.sendall(json.dumps(reply, default=str).encode() + b"\n")
            except OSError:
                pass

    def handle(self, message: dict, who: dict | None = None,
               accepted: tuple[float, float] | None = None) -> dict:
        """One request, one reply, both JSON. See OPS for the contract.

        Every reply carries `protocol`. Something outside this repo parses
        these, so the shape is a promise rather than an implementation detail:
        a field changing meaning or leaving raises the number, an addition
        does not.
        """
        op = message.get("op")
        reply: dict[str, Any]

        if op == "ping":
            reply = {"ok": True, "pid": os.getpid(),
                     "action_keys": sorted(bodies.ACTION_KEYS)}
        elif op == "ops":
            reply = {"ops": OPS, "codes": CODES, "timing": TIMING,
                     "schemes": {name: signing.available(name)
                                 for name in sorted(signing.schemes())},
                     "providers": providers.status(),
                     "held": held_names()}
        elif op in ("fetch", "sign"):
            try:
                conn = self._connection()
            except sqlite3.OperationalError as exc:
                reply = {"refused": f"xenia's database could not be opened: "
                                    f"{exc}. Nothing was sent.",
                         "code": "unavailable"}
            else:
                try:
                    message = dict(message)
                    message.setdefault("client", _describe(who))
                    reply = (fetch(conn, message, accepted=accepted)
                             if op == "fetch"
                             else sign_only(conn, message, accepted=accepted))
                finally:
                    conn.close()
        else:
            reply = {"refused": f"unknown op: {op}. This socket speaks: "
                                f"{', '.join(sorted(OPS))}.",
                     "code": "malformed"}

        return {"protocol": config.PROTOCOL_VERSION, **reply}


def _turn_away(client: socket.socket) -> None:
    with client:
        try:
            client.settimeout(1.0)
            client.sendall(json.dumps({
                "protocol": config.PROTOCOL_VERSION,
                "refused": f"the broker is already handling {MAX_CLIENTS} "
                           f"calls. Retry.",
                "code": "unavailable"}).encode() + b"\n")
        except OSError:
            pass


def _peer(client: socket.socket) -> dict:
    try:
        raw = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", raw)
        return {"pid": pid, "uid": uid}
    except Exception:
        return {}


def _describe(who: dict | None) -> str | None:
    if not who or not who.get("pid"):
        return None
    name = vault._comm(who["pid"]) or "?"
    return f"{name} (pid {who['pid']})"


def _read_line(client: socket.socket, limit: int = 1_048_576) -> bytes:
    """One newline-terminated request, or an error.

    The socket carries a read timeout, so a caller that opens a connection and
    says nothing costs one slot for that long rather than a thread for ever.
    """
    buffer = b""
    while b"\n" not in buffer:
        chunk = client.recv(65536)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > limit:
            raise ValueError("request too large")
    return buffer.split(b"\n", 1)[0]


def request(payload: dict, *, path: str | None = None,
            timeout: float | None = None) -> dict:
    """Ask the service to make a call. Used by the MCP server."""
    path = path or socket_path()
    timeout = timeout or (config.FETCH_MAX_TIMEOUT + 10)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(path)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
        raise BrokerError(
            f"the xenia service is not listening at {path} ({exc.__class__.__name__}). "
            f"Credentials are held by the service, not by this MCP server, so "
            f"the user needs to start it — `xenia` — before this tool can do "
            f"anything.") from exc
    try:
        try:
            client.sendall(json.dumps(payload).encode() + b"\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
        reply = _read_line(client)
    finally:
        client.close()
    if not reply:
        raise BrokerError("the xenia service closed the connection without "
                          "answering")
    return json.loads(reply)
