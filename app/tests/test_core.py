"""Synthetic fixtures only; no production data."""
import sqlite3
import time

import pytest

from netmon.core import audit


def test_exposure_and_attribution(cfg):
    assert cfg.exposed("10.40.0.240", "tcp", 25)
    assert cfg.exposed("10.40.0.210", "tcp", 8200)          # range 8100-8443
    assert not cfg.exposed("10.40.0.240", "tcp", 22)
    ip, conf, _ = cfg.attribute_public("203.0.113.178", 8006, "tcp")
    assert (ip, conf) == ("10.40.0.254", "high")
    ip, conf, why = cfg.attribute_public("203.0.113.179", 51234, "tcp")
    assert ip is None and conf == "none" and "shared outbound NAT" in why
    # 198.51.100.231 forwards different ports to three hosts: only port-specific mapping is unique
    assert cfg.attribute_public("198.51.100.231", 8007, "tcp")[0] == "10.40.0.8"
    assert cfg.attribute_public("198.51.100.231", 9999, "tcp")[0] is None


def test_audit_append_only(conn):
    audit(conn, "u", "x", {"a": 1})
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit SET user='evil'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit")


def test_map_pairs_name_firewall_wan_aliases_nat_and_rdns(cfg, monkeypatch):
    from netmon.dash import Dash
    monkeypatch.setitem(cfg.raw, "fw_addrs", {"198.51.100.230": {"iface": "WAN", "descr": "app.example.com", "site": "site-a"}})
    monkeypatch.setitem(cfg.raw, "binat", [{"external": "198.51.100.230", "internal": "10.40.0.8", "site": "site-a"}])
    assert cfg.fw_label("203.0.113.179") == "WAN"            # the site's own WAN (outbound NAT) address
    assert cfg.fw_label("198.51.100.230") == "WAN alias app.example.com"
    assert cfg.fw_label("192.0.2.9") == ""
    d = Dash(cfg, None)
    d.rdns = type("R", (), {"get": staticmethod(lambda ip: {"45.83.64.9": "scan.example.net"}.get(ip, ""))})()
    p = d.pair("45.83.64.9", "203.0.113.179", 10, 1, "in")
    assert (p["src_rdns"], p["dst_fw"], p["dst"]) == ("scan.example.net", "WAN", "203.0.113.179")
    p = d.pair("45.83.64.9", "10.40.0.8", 10, 1, "in")         # LAN host with a 1:1 NAT: shown as the WAN alias it came in on
    assert (p["dst"], p["dst_fw"], p["dst_name"]) == ("198.51.100.230", "WAN alias app.example.com", "")
    p = d.pair("10.40.0.161", "45.83.64.9", 10, 1, "out")      # no 1:1 NAT: the site's WAN (outbound NAT) address
    assert (p["src"], p["src_fw"], p["dst_rdns"]) == ("203.0.113.179", "WAN", "scan.example.net")
    assert p["src_inner"] == ["monitor"] and p["dst_inner"] == []


def test_merged_pairs_keep_every_internal_name():
    from netmon.dash import merge_pairs
    a = {"src": "45.83.64.9", "dst": "203.0.113.179", "dir": "in", "b": 5, "flows": 1, "src_inner": [], "dst_inner": ["10.40.0.31"]}
    b = {**a, "b": 7, "dst_inner": ["monitor"]}
    (m,) = merge_pairs([a, b])
    assert m["b"] == 12 and m["dst_inner"] == ["10.40.0.31", "monitor"] and a["dst_inner"] == ["10.40.0.31"]


def test_clickhouse_queries_are_memory_bounded(monkeypatch):
    """v1.81: every query carries a per-query memory cap and spills large GROUP BYs, so one query cannot grow
    ClickHouse until the kernel kills it."""
    from netmon import core
    seen = {}

    class R:
        status_code, text = 200, ""

    def post(url, params=None, content=None):
        seen.update(params)
        return R()
    ch = core.ClickHouse("http://ch.invalid:8123")
    monkeypatch.setattr(ch.client, "post", post)
    ch.query("SELECT 1")
    assert int(seen["max_memory_usage"]) <= 8 * 2**30
    assert 0 < int(seen["max_bytes_before_external_group_by"]) < int(seen["max_memory_usage"])
    assert seen["readonly"] == "1"


def test_remote_partner_query_avoids_per_group_topk():
    """v1.81: topKWeighted over the address string per remote needed up to 14 GiB; the partner is now argMax."""
    import inspect
    from netmon import dash
    src = inspect.getsource(dash)
    assert "topKWeighted(1)({LOCAL_IP}" not in src and "argMax(" in dash.LOCAL_PEER


class _SlowCH:
    """Fake ClickHouse: each query blocks until released, so concurrent identical requests overlap."""
    def __init__(self, fail=False):
        import threading
        self.calls, self.go, self.started, self.fail = 0, threading.Event(), threading.Event(), fail

    def query(self, sql, params=None):
        self.calls += 1
        self.started.set()
        assert self.go.wait(5)
        if self.fail:
            raise RuntimeError("Code: 159. TIMEOUT_EXCEEDED")
        return [{"n": 1}]


def _overlap(d, sc, n=4):
    import threading
    out = []

    def run():
        try:
            out.append(d.q(sc, "SELECT count() AS n FROM flows WHERE x = 1"))
        except Exception as ex:   # noqa: BLE001 - the test inspects what each caller got
            out.append(ex)
    ts = [threading.Thread(target=run) for _ in range(n)]
    ts[0].start()
    assert d.ch.started.wait(5)
    for t in ts[1:]:
        t.start()
    import time
    time.sleep(0.2)            # the others are now waiting on the first run
    d.ch.go.set()
    for t in ts:
        t.join(5)
    return out


def test_identical_concurrent_queries_run_once(cfg):
    """Background cache refreshes of several pages asked ClickHouse for the same 40-second NAT attribution scan at the
    same moment (twice per window step); identical concurrent queries now share one run."""
    from netmon.dash import Dash
    d = Dash(cfg, _SlowCH())
    out = _overlap(d, d.scope(range_key="24h"))
    assert d.ch.calls == 1 and out == [[{"n": 1}]] * 4
    assert not d._flights                      # nothing left behind for the next window
    assert d.q(d.scope(range_key="24h"), "SELECT count() AS n FROM flows WHERE x = 1") == [{"n": 1}] and d.ch.calls == 1


def test_failed_shared_query_fails_every_waiter_and_is_not_cached(cfg):
    from netmon.dash import Dash
    d = Dash(cfg, _SlowCH(fail=True))
    out = _overlap(d, d.scope(range_key="24h"))
    assert d.ch.calls == 1 and len(out) == 4 and all(isinstance(x, RuntimeError) for x in out)
    assert not d._flights and not d._cache     # the next request runs the query again


class _CountCH:
    """Fake ClickHouse that records the window of each query and returns no rows."""
    def __init__(self):
        self.windows = []

    def query(self, sql, params=None):
        p = params or {}
        self.windows.append((p.get("t0"), p.get("t1")))
        return []


def test_seven_day_nat_attribution_steps_hourly_and_runs_once_per_hour(cfg):
    """The 7-day attribution scan (~500M flow records) ran every 5 minutes; its window now ends on the last full hour
    and is computed once for that hour, whatever the page's 5-minute step (v1.88)."""
    from netmon.dash import Dash, Scope
    d = Dash(cfg, _CountCH())
    d.quality_source = None
    assert d.nat_ips(cfg["sites"]), "fixture needs a shared NAT address"
    hour = (int(time.time()) // 3600 - 2) * 3600
    span = 7 * 86400
    for end in (hour, hour + 300, hour + 1800, hour + 3300):
        att = d.nat_attribution(Scope(cfg["sites"], end - span, end, "7d"))
        assert att["window"] == [hour - span, hour]
    assert d.ch.windows == [(hour - span, hour)]           # one scan for the whole hour
    d._cache.clear()                                       # the general cache is cleared when it grows past 500 entries
    d.nat_attribution(Scope(cfg["sites"], hour + 600 - span, hour + 600, "7d"))
    assert len(d.ch.windows) == 1                          # the hourly result lives in its own store
    for n in range(40):                                    # many other hour-long lookups (AS names, port names)
        d.q(Scope(cfg["sites"], hour - span, hour, "7d"), "SELECT {n:UInt32} AS n", {"n": n}, ttl=3600)
    d.nat_attribution(Scope(cfg["sites"], hour + 1200 - span, hour + 1200, "7d"))
    assert len([w for w in d.ch.windows if w == (hour - span, hour)]) == 41   # attribution still cached (v1.89)
    d.nat_attribution(Scope(cfg["sites"], hour + 3600 - span, hour + 3600, "7d"))
    assert d.ch.windows[-1] == (hour + 3600 - span, hour + 3600)


def test_shorter_windows_keep_their_own_nat_attribution_window(cfg):
    from netmon.dash import Dash, Scope
    d = Dash(cfg, _CountCH())
    d.quality_source = None
    hour = (int(time.time()) // 3600 - 2) * 3600
    for rk, span in (("24h", 86400), ("1h", 3600), ("15m", 900)):
        att = d.nat_attribution(Scope(cfg["sites"], hour + 120 - span, hour + 120, rk))
        assert att["window"] == [hour + 120 - span, hour + 120]
