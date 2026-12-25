from __future__ import annotations

import json
import os
import socket
import urllib.error

import pytest

from xenia import broker


SOURCE = "10.99.0.7"
LISTED = "api.shop.example.com"
OTHER = "api.infra.example.com"
ADDRESS = "192.0.2.10"


class FakeSocket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)


class Seen(list):
    pass


@pytest.fixture
def site(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setenv("XENIA_CONFIG", str(path))
    monkeypatch.setattr(broker, "_egress_cache", {"stamp": None, "rule": {}})

    def write(egress=None, **extra):
        body = dict(extra)
        if egress is not None:
            body["egress"] = egress
        path.write_text(json.dumps(body))
        stamp = path.stat().st_mtime_ns + write.bump
        write.bump += 1_000_000
        os.utime(path, ns=(stamp, stamp))

    write.bump = 1_000_000
    return write


@pytest.fixture
def calls(monkeypatch):
    seen = Seen()
    plan = {"fail_bound": False}

    def fake(address, timeout=None, source_address=None):
        seen.append({"address": address, "timeout": timeout,
                     "source": source_address})
        if source_address is not None and plan["fail_bound"]:
            raise TimeoutError("timed out")
        return FakeSocket()

    monkeypatch.setattr(broker.socket, "create_connection", fake)
    seen.plan = plan
    return seen


@pytest.fixture
def clock(monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr(broker.time, "monotonic", lambda: now["t"])
    return now


def test_a_listed_host_leaves_from_the_egress_source(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})

    sock = broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert calls[0]["source"] == (SOURCE, 0)
    assert calls[0]["timeout"] == 2
    assert sock.timeouts == [30]


def test_an_unlisted_host_keeps_the_normal_route(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})

    broker._connect(ADDRESS, 443, 30, None, OTHER)

    assert calls == [{"address": (ADDRESS, 443), "timeout": 30, "source": None}]


def test_host_matching_ignores_case_and_a_trailing_dot(site, calls):
    site({"source": SOURCE, "hosts": [LISTED.upper() + "."]})

    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert calls[0]["source"] == (SOURCE, 0)


def test_no_egress_setting_changes_nothing(site, calls):
    site(signing_providers={})

    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert calls[0]["source"] is None


def test_an_empty_list_of_hosts_changes_nothing(site, calls):
    site({"source": SOURCE, "hosts": []})

    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert calls[0]["source"] is None


def test_a_missing_config_file_changes_nothing(tmp_path, monkeypatch, calls):
    monkeypatch.setenv("XENIA_CONFIG", str(tmp_path / "absent.json"))
    monkeypatch.setattr(broker, "_egress_cache", {"stamp": None, "rule": {}})

    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert calls[0]["source"] is None


@pytest.mark.parametrize("egress", [
    {"source": "not-an-address", "hosts": [LISTED]},
    {"source": "2001:db8::7", "hosts": [LISTED]},
    {"source": "0.0.0.0", "hosts": [LISTED]},
    {"hosts": [LISTED]},
    {"source": SOURCE, "hosts": [LISTED], "connect_timeout": "soon"},
    {"source": SOURCE, "hosts": [LISTED], "connect_timeout": 0},
    {"source": SOURCE, "hosts": [LISTED], "connect_timeout": 31},
    {"source": SOURCE, "hosts": [LISTED], "connect_timeout": float("nan")},
    {"source": SOURCE, "hosts": [LISTED], "connect_timeout": [2]},
])
def test_a_mistake_in_the_setting_stops_the_hosts_it_lists(site, calls, egress):
    site(egress)

    with pytest.raises(broker.NoRoute, match="'egress' setting"):
        broker._connect(ADDRESS, 443, 30, None, LISTED)
    assert calls == []

    broker._connect(ADDRESS, 443, 30, None, OTHER)
    assert calls[0]["source"] is None


@pytest.mark.parametrize("egress", [
    {"source": SOURCE},
    {"source": SOURCE, "hosts": LISTED},
    {"source": SOURCE, "hosts": [LISTED, 7]},
    {"source": SOURCE, "hosts": [f"https://{LISTED}"]},
    {"source": SOURCE, "hosts": [f"{LISTED}:443"]},
    ["not", "a", "mapping"],
])
def test_a_list_that_cannot_be_used_stops_every_host(site, calls, egress):
    site(egress)

    for host in (LISTED, OTHER):
        with pytest.raises(broker.NoRoute, match="'hosts' has to be"):
            broker._connect(ADDRESS, 443, 30, None, host)

    broker._connect("127.0.0.1", 443, 30, None, "localhost")
    assert [c["address"][0] for c in calls] == ["127.0.0.1"]


def test_a_host_may_be_a_pattern(site, calls):
    site({"source": SOURCE, "hosts": ["*.shop.example.com"]})

    broker._connect(ADDRESS, 443, 30, None, LISTED)
    broker._connect(ADDRESS, 443, 30, None, OTHER)

    assert [c["source"] for c in calls] == [(SOURCE, 0), None]


def test_a_listed_host_is_never_reached_over_ipv6(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})

    with pytest.raises(broker.NoRoute, match="no IPv4 address"):
        broker._connect("2001:db8::10", 443, 30, None, LISTED)
    assert calls == []

    broker._connect("2001:db8::10", 443, 30, None, OTHER)
    assert calls[0]["source"] is None


def test_a_listed_host_is_pinned_to_its_ipv4_address(site, monkeypatch):
    site({"source": SOURCE, "hosts": [LISTED]})
    monkeypatch.setattr(broker, "_resolved_addresses", lambda host: [
        "2001:db8::10", "2001:db8::11", ADDRESS, "192.0.2.11"])

    assert broker.check_target(f"https://{LISTED}/v1/time")[2] == ADDRESS
    assert broker.check_target(f"https://{OTHER}/v1/time")[2] == "2001:db8::10"


@pytest.mark.parametrize("text", ["", "{", '{"egress": {"source"', "[]", None])
def test_a_file_that_cannot_be_read_does_not_lift_the_rule(
        site, calls, tmp_path, text):
    site({"source": SOURCE, "hosts": [LISTED]})
    broker._connect(ADDRESS, 443, 30, None, LISTED)

    path = tmp_path / "config.json"
    if text is None:
        path.unlink()
    else:
        path.write_text(text)
    for _ in range(2):
        broker._connect(ADDRESS, 443, 30, None, LISTED)
    assert [c["source"] for c in calls] == [(SOURCE, 0)] * 3

    site(signing_providers={})
    broker._connect(ADDRESS, 443, 30, None, LISTED)
    assert calls[-1]["source"] is None


def test_a_file_broken_from_the_start_stops_every_host(site, calls, tmp_path):
    (tmp_path / "config.json").write_text("{")

    with pytest.raises(broker.NoRoute, match="cannot be read as JSON"):
        broker._connect(ADDRESS, 443, 30, None, LISTED)

    site({"source": SOURCE, "hosts": [LISTED]})
    broker._connect(ADDRESS, 443, 30, None, LISTED)
    assert [c["source"] for c in calls] == [(SOURCE, 0)]


def test_a_file_broken_later_leaves_a_machine_without_a_rule_alone(
        site, calls, tmp_path):
    site(signing_providers={})
    broker._connect(ADDRESS, 443, 30, None, LISTED)
    (tmp_path / "config.json").write_text("{")

    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert [c["source"] for c in calls] == [None, None]


def test_a_star_sends_every_host_through_the_source(site, calls):
    site({"source": SOURCE, "hosts": ["*"]})

    broker._connect(ADDRESS, 443, 30, None, OTHER)

    assert calls[0]["source"] == (SOURCE, 0)


def test_an_explicit_source_address_is_left_alone(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})

    broker._connect(ADDRESS, 443, 30, ("10.99.0.8", 0), LISTED)

    assert calls == [{"address": (ADDRESS, 443), "timeout": 30,
                      "source": ("10.99.0.8", 0)}]


def test_a_shorter_request_timeout_caps_the_egress_connect(site, calls):
    site({"source": SOURCE, "hosts": [LISTED], "connect_timeout": 5})

    sock = broker._connect(ADDRESS, 443, 1.5, None, LISTED)

    assert calls[0]["timeout"] == 1.5
    assert sock.timeouts == [1.5]


def test_the_default_timeout_is_restored_after_an_egress_connect(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})

    sock = broker._connect(ADDRESS, 443, socket._GLOBAL_DEFAULT_TIMEOUT, None,
                           LISTED)

    assert calls[0]["timeout"] == 2
    assert sock.timeouts == [socket.getdefaulttimeout()]


def test_a_failed_egress_connect_is_retried_and_never_goes_direct(
        site, calls, clock, capsys):
    site({"source": SOURCE, "hosts": [LISTED]})
    calls.plan["fail_bound"] = True

    with pytest.raises(broker.NoRoute, match="in 3 tries"):
        broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert [c["source"] for c in calls] == [(SOURCE, 0)] * 3
    assert "no direct route" in capsys.readouterr().err

    calls.plan["fail_bound"] = False
    broker._connect(ADDRESS, 443, 30, None, LISTED)
    assert [c["source"] for c in calls[3:]] == [(SOURCE, 0)]


def test_a_failed_listed_host_leaves_other_hosts_alone(site, calls, clock):
    site({"source": SOURCE, "hosts": [LISTED]})
    calls.plan["fail_bound"] = True

    with pytest.raises(broker.NoRoute):
        broker._connect(ADDRESS, 443, 30, None, LISTED)
    broker._connect(ADDRESS, 443, 30, None, OTHER)

    assert calls[-1]["source"] is None


def test_an_old_cooldown_setting_does_not_bring_the_direct_route_back(
        site, calls, clock):
    site({"source": SOURCE, "hosts": [LISTED], "cooldown": 60})
    calls.plan["fail_bound"] = True

    for _ in range(2):
        with pytest.raises(broker.NoRoute):
            broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert {c["source"] for c in calls} == {(SOURCE, 0)}


def test_a_later_try_through_the_source_can_succeed(site, monkeypatch, clock):
    site({"source": SOURCE, "hosts": [LISTED]})
    seen = []

    def flaky(address, timeout=None, source_address=None):
        seen.append(source_address)
        if len(seen) < 3:
            raise TimeoutError("timed out")
        return FakeSocket()

    monkeypatch.setattr(broker.socket, "create_connection", flaky)

    sock = broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert seen == [(SOURCE, 0)] * 3
    assert sock.timeouts == [30]


def test_the_retries_stay_inside_the_request_timeout(site, monkeypatch, clock):
    site({"source": SOURCE, "hosts": [LISTED]})
    limits = []

    def slow(address, timeout=None, source_address=None):
        limits.append(timeout)
        clock["t"] += timeout
        raise TimeoutError("timed out")

    monkeypatch.setattr(broker.socket, "create_connection", slow)

    with pytest.raises(broker.NoRoute, match="in 2 tries"):
        broker._connect(ADDRESS, 443, 3, None, LISTED)

    assert limits == [2, 1]


def test_a_failed_direct_connect_still_raises(site, monkeypatch):
    site({"source": SOURCE, "hosts": [LISTED]})

    def refuse(address, timeout=None, source_address=None):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(broker.socket, "create_connection", refuse)

    with pytest.raises(ConnectionRefusedError):
        broker._connect(ADDRESS, 443, 30, None, OTHER)


def test_an_edited_config_applies_without_a_restart(site, calls):
    site({"source": SOURCE, "hosts": [LISTED]})
    broker._connect(ADDRESS, 443, 30, None, OTHER)

    site({"source": SOURCE, "hosts": [LISTED, OTHER]})
    broker._connect(ADDRESS, 443, 30, None, OTHER)

    site(signing_providers={})
    broker._connect(ADDRESS, 443, 30, None, LISTED)

    assert [c["source"] for c in calls] == [None, (SOURCE, 0), None]


def test_the_opener_hands_the_request_host_to_the_egress_choice(site,
                                                                 monkeypatch):
    site({"source": SOURCE, "hosts": [LISTED]})
    seen = []

    def record(address, timeout=None, source_address=None):
        seen.append((address, source_address))
        raise ConnectionRefusedError("stop here")

    monkeypatch.setattr(broker.socket, "create_connection", record)

    for host in (LISTED, OTHER):
        with pytest.raises(urllib.error.URLError):
            broker._opener(ADDRESS).open(f"https://{host}/v1/time", timeout=5)

    assert seen == [((ADDRESS, 443), (SOURCE, 0))] * 3 + [
        ((ADDRESS, 443), None)]


class Store:
    kind = "memory"

    def get(self, name):
        return f"invented-value-of-{name}"


@pytest.mark.parametrize("reuse", [[], [LISTED]])
@pytest.mark.parametrize("setting", ["down", "broken"])
def test_a_call_with_no_route_is_refused_unsent_and_uncharged(
        site, calls, conn, monkeypatch, reuse, setting):
    site({"source": SOURCE if setting == "down" else "10.99.0",
          "hosts": [LISTED]}, reuse={"hosts": reuse})
    calls.plan["fail_bound"] = True
    monkeypatch.setattr(broker, "_resolved_addresses", lambda host: [ADDRESS])
    broker.register(conn, "shop-key", backend="memory", hosts=[LISTED],
                    methods=["GET", "POST"])
    broker.grant(conn, "shop-key", LISTED, mutating=True, source="test")
    broker.set_quota(conn, "shop-key", max_requests=1, per_s=3600)

    for _ in range(2):
        answer = broker.fetch(conn, {
            "secret": "shop-key", "url": f"https://{LISTED}/v1/thing",
            "method": "POST", "headers": {"X-Key": broker.PLACEHOLDER},
            "body": {"count": 1}}, store=Store(), notify=False)
        assert answer["code"] == "unavailable"
        assert "This request was not sent" in answer["refused"]
        assert SOURCE not in answer["refused"]

    assert None not in [c["source"] for c in calls]
    assert broker.quota_left(conn, "shop-key")["used_requests"] == 0
    assert [tuple(row) for row in conn.execute(
        "SELECT decision, code FROM secret_use")] == [
            ("refused", "unavailable")] * 2
