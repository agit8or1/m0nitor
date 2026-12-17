"""Abuse list (netmon/abuse.py, abuse_views.py): what qualifies, what is held back, overrides, expiry, the feed token,
roles, CSRF and output escaping. Synthetic data only: documentation and private addresses."""
import ipaddress
import json
import logging
import time

import pytest
from fastapi.testclient import TestClient

from netmon import abuse as A
from netmon import auth, web
from netmon import abuse_views as V

DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SCANNER, TWO_WAY, FINDING, LOCAL, OUR_DEST = "198.51.100.7", "198.51.100.8", "203.0.113.9", "10.40.0.20", "203.0.113.50"
EVIL = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'


class FakeCH:
    def __init__(self, scans, two_way=()):
        self.scans, self.tw, self.sql = scans, set(two_way), []

    def query(self, sql, params=None):
        self.sql.append((sql, params))
        assert "netmon.fw_events" in sql and "FROM flows" in sql            # one query: scans and two-way traffic together
        return [{**r, "two_way": int(r["s"] in self.tw)} for r in self.scans]


def scan(addr, attempts=40, ports=5, last=None):
    t = int(last or time.time())
    return {"s": addr, "attempts": attempts, "ports": ports, "sample_ports": [22, 23, 445], "first": t - 600, "last": t}


@pytest.fixture
def doc_global(monkeypatch):
    """Documentation ranges are not globally routable; treat them as Internet addresses for these tests."""
    real = A.eligible

    def eligible(cfg, addr, own=None):
        ip = ipaddress.ip_address(addr)
        return any(ip in n for n in DOC) or real(cfg, addr, own)
    monkeypatch.setattr(A, "eligible", eligible)


def add_alert(conn, rule, evidence, site="site-a", when=None):
    now = when or time.time()
    cur = conn.execute("INSERT INTO alerts(key,rule,severity,confidence,asset,subject,title,first_seen,last_seen,evidence,site) "
                       "VALUES (?,?,?,?,?,?,?,?,?,?,?)", (f"k{rule}{now}{json.dumps(evidence)}", rule, "low", "high", "", "", "t",
                                                         now, now, json.dumps(evidence), site))
    conn.commit()
    return cur.lastrowid


def states(conn):
    return {r["address"]: r["state"] for r in A.entries(conn)}


# ---- eligibility and collection ------------------------------------------------------------------------------------
def test_eligible_rejects_private_documentation_and_own_addresses(cfg):
    for addr in (LOCAL, "192.168.1.5", "192.0.2.1", "127.0.0.1", "fe80::1", "not-an-ip", ""):
        assert not A.eligible(cfg, addr)


def test_collect_lists_scanners_holds_back_two_way_and_skips_internal(conn, cfg, doc_global):
    ch = FakeCH([scan(SCANNER), scan(TWO_WAY), scan(LOCAL)], two_way=[TWO_WAY])
    res = A.collect(conn, ch, cfg)
    assert states(conn) == {SCANNER: "listed", TWO_WAY: "held_back"}
    assert res["scans"] == 2 and res["held_back"] == 1 and res["listed"] == 1   # listed count feeds the Security tile
    sql, p = ch.sql[0]
    assert "action IN ('block', 'reject')" in sql and "dir = 'in'" in sql and "iface = {wan:String}" in sql
    assert "position(tcpflags, 'A') = 0" in sql                  # SYN without ACK: new connections, not late replies
    assert p["wan"] == "ix0" and p["m"] == 20 and p["p"] == 3 and p["site"] == "site-a"
    assert A.listed_addresses(conn) == [SCANNER]


def test_scan_thresholds_come_from_settings(conn, cfg, doc_global):
    A.save_settings(conn, {"min_attempts": 5, "min_ports": "1", "window_hours": 500, "scans": True}, "t")
    s = A.settings(conn)
    assert s["min_attempts"] == 5 and s["min_ports"] == 2 and s["window_hours"] == 168   # clamped to the limits
    ch = FakeCH([])
    A.collect(conn, ch, cfg)
    assert ch.sql[0][1]["m"] == 5 and ch.sql[0][1]["we"] - ch.sql[0][1]["ws"] == 168 * 3600


def test_findings_name_attackers_but_not_our_destinations_or_false_positives(conn, cfg, doc_global):
    ok = add_alert(conn, "fw_blocked_scan", [{"peer": FINDING}])
    add_alert(conn, "ids_alert", [{"peer": OUR_DEST, "initiator": LOCAL}])          # our host started it
    fp = add_alert(conn, "device_auth_failures", [{"peer": "203.0.113.77"}])
    add_alert(conn, "beaconing", [{"peer": "203.0.113.78"}])                        # not an attacker rule
    now = time.time()
    iid = conn.execute("INSERT INTO incidents(title,severity,resolution,first_seen,last_seen,created_at,created_by,updated_at) "
                       "VALUES ('x','low','false_positive',?,?,?,'t',?)", (now, now, now, now)).lastrowid
    conn.execute("INSERT INTO incident_alerts(incident_id, alert_id, added_at, added_by) VALUES (?,?,?,?)", (iid, fp, now, "t"))
    conn.commit()
    A.collect(conn, FakeCH([]), cfg)
    rows = A.entries(conn)
    assert [r["address"] for r in rows] == [FINDING]
    assert rows[0]["state"] == "listed" and json.loads(rows[0]["findings"]) == [ok]


def test_independent_finding_lists_two_way_address_but_scan_finding_does_not(conn, cfg, doc_global):
    add_alert(conn, "fw_blocked_scan", [{"peer": TWO_WAY}])          # same firewall blocks: no new evidence
    A.collect(conn, FakeCH([scan(TWO_WAY)], two_way=[TWO_WAY]), cfg)
    assert states(conn) == {TWO_WAY: "held_back"}
    add_alert(conn, "ids_alert", [{"peer": TWO_WAY, "initiator": TWO_WAY}])
    A.collect(conn, FakeCH([scan(TWO_WAY)], two_way=[TWO_WAY]), cfg)
    assert states(conn) == {TWO_WAY: "listed"}


def test_reason_wording_singular():
    e = A.scan_entry({"s": SCANNER, "attempts": 1, "ports": 1, "sample_ports": [22], "first": 1, "last": 2}, A.DEFAULTS, 0, 86400)
    assert "1 inbound connection attempt to 1 port (e.g. 22) in 24 h" in e["why"]


def test_expiry_and_peak_kept_across_passes(conn, cfg, doc_global):
    old = int(time.time() - 10 * 86400)
    A.collect(conn, FakeCH([scan(SCANNER, attempts=90, last=old)]), cfg)
    A.collect(conn, FakeCH([scan(SCANNER, attempts=30)]), cfg)
    r = A.entries(conn)[0]
    assert r["attempts"] == 30 and r["peak_attempts"] == 90 and r["first_seen"] == old - 600
    res = A.collect(conn, FakeCH([]), cfg, now=time.time() + 31 * 86400)
    assert res["expired"] == 1 and A.entries(conn) == []


def test_overrides_exclude_range_and_include_held_back(conn, cfg, doc_global):
    A.collect(conn, FakeCH([scan(SCANNER), scan(TWO_WAY)], two_way=[TWO_WAY]), cfg)
    now = time.time()
    conn.execute("INSERT INTO abuse_overrides(target, action, created_by, created_at) VALUES (?,?,?,?)", ("198.51.100.0/30", "exclude", "t", now))
    conn.execute("INSERT INTO abuse_overrides(target, action, created_by, created_at) VALUES (?,?,?,?)", (TWO_WAY, "include", "t", now))
    assert states(conn) == {SCANNER: "listed", TWO_WAY: "listed"}            # .7 is outside /30 (.0-.3)
    conn.execute("UPDATE abuse_overrides SET target='198.51.100.0/24' WHERE action='exclude'")
    assert states(conn) == {SCANNER: "excluded", TWO_WAY: "excluded"}         # exclude wins over include
    assert A.normalize_target(" 198.51.100.9/24 ") == "198.51.100.0/24"
    with pytest.raises(ValueError):
        A.normalize_target("example.org")


def test_collect_failure_is_reported_not_raised_by_loop(conn, cfg, monkeypatch):
    class Boom:
        def query(self, *a):
            raise RuntimeError("clickhouse down")
    monkeypatch.setattr(A.time, "sleep", lambda s: (_ for _ in ()).throw(StopIteration))
    with pytest.raises(StopIteration):
        A.loop(cfg, lambda: conn, Boom())
    st = A.status(conn)
    assert st["ok"] is False and "clickhouse down" in st["error"]


def test_every_record_has_added_time_and_dated_reasons(conn, cfg, doc_global):
    t0 = time.time()
    aid = add_alert(conn, "fw_blocked_scan", [{"peer": SCANNER}])
    A.collect(conn, FakeCH([scan(SCANNER, attempts=40, ports=5)]), cfg, now=t0)
    r = A.entries(conn)[0]
    assert r["added_at"] == t0 and set(json.loads(r["reasons"])) == {"scan", "finding"}
    ev = json.loads(r["evidence"])
    assert len(ev) == 2
    s_ev = next(x for x in ev if x["kind"] == "scan")
    f_ev = next(x for x in ev if x["kind"] == "finding")
    assert s_ev["ts"] > 0 and "40 inbound connection attempts to 5 ports (e.g. 22, 23, 445)" in s_ev["why"] and "threshold 20 attempts" in s_ev["why"]
    assert s_ev["window_end"] - s_ev["window_start"] == 24 * 3600 and s_ev["sample_ports"] == [22, 23, 445]
    assert f_ev["id"] == aid and f"finding #{aid} (fw_blocked_scan)" in f_ev["why"]
    # a later pass the same day replaces that day's scan entry (keeping its first sighting and peak); added_at stays
    A.collect(conn, FakeCH([scan(SCANNER, attempts=25, ports=4)]), cfg, now=t0 + 900)
    r2 = A.entries(conn)[0]
    ev2 = json.loads(r2["evidence"])
    assert r2["added_at"] == t0 and len(ev2) == 2
    s2 = next(x for x in ev2 if x["kind"] == "scan")
    assert s2["attempts"] == 25 and s2["peak_window"]["attempts"] == 40 and s2["first"] == s_ev["first"]


def test_evidence_one_scan_entry_per_day_and_bounded():
    ev = []
    for d in range(A.MAX_EVIDENCE + 5):
        ts = 1_700_000_000 + d * 86400
        ev = A.merge_evidence(ev, {"kind": "scan", "ts": ts, "day": A._day(ts), "first": ts, "last": ts, "attempts": 30, "why": "x"})
        ev = A.merge_evidence(ev, {"kind": "scan", "ts": ts + 60, "day": A._day(ts), "first": ts + 60, "last": ts + 60, "attempts": 31, "why": "x"})
    assert len(ev) == A.MAX_EVIDENCE and len({x["day"] for x in ev}) == A.MAX_EVIDENCE and ev[-1]["ts"] > ev[0]["ts"]


def test_concurrent_passes_do_not_interleave(conn, cfg, doc_global):
    import threading
    inside, overlap = [0], []

    class SlowCH(FakeCH):
        def query(self, sql, params=None):
            inside[0] += 1
            overlap.append(inside[0])
            time.sleep(0.05)
            inside[0] -= 1
            return super().query(sql, params)
    ts = [threading.Thread(target=A.collect, args=(conn, SlowCH([scan(SCANNER)]), cfg)) for _ in range(3)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert max(overlap) == 1 and states(conn) == {SCANNER: "listed"}


# ---- feed token ----------------------------------------------------------------------------------------------------
def test_feed_token_hashed_constant_time_and_revocable(conn):
    assert not A.feed_ok(conn, "")
    tok = A.new_feed_token(conn, "admin")
    stored = json.dumps(A.feed_info(conn))
    assert tok not in stored and A._hash(tok) in stored
    assert A.feed_ok(conn, tok) and not A.feed_ok(conn, tok + "x")
    A.revoke_feed(conn, "admin")
    assert not A.feed_ok(conn, tok)


def test_access_log_redacts_feed_token():
    rec = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("1.2.3.4", "GET", "/netmon/feed/abuse/SECRETtok?x=1", "1.1", 200), None)
    V._RedactFeedToken().filter(rec)
    assert "SECRETtok" not in rec.getMessage() and "/netmon/feed/abuse/<redacted>?x=1" in rec.getMessage()


# ---- web: roles, CSRF, escaping, export, feed -------------------------------------------------------------------------
PW = "abuse test password 1"
for _u, _r in (("ab_admin", "admin"), ("ab_analyst", "analyst"), ("ab_viewer", "viewer")):
    web.conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,?)", (_u, auth.hash_pw(PW), _r, time.time()))
web.conn.commit()


def login(user):
    c = TestClient(web.app, base_url="https://testserver")
    r = c.post("/login", data={"username": user, "password": PW, "next": "/netmon/abuse"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c, web.csrf_token(auth._th(c.cookies.get(auth.SESSION_COOKIE)))


@pytest.fixture
def seeded():
    now = time.time()
    web.conn.execute("DELETE FROM abuse_ips")
    web.conn.execute("DELETE FROM abuse_overrides")
    for addr, tw in ((SCANNER, 0), (TWO_WAY, 1), ("=1+2", 0)):   # a non-address can only come from tampering: never shown
        ev = json.dumps([{"kind": "scan", "ts": now, "why": "firewall blocked 40 inbound connection attempts"}])
        web.conn.execute("INSERT INTO abuse_ips(address, site, first_seen, last_seen, reasons, attempts, ports, sample_ports, two_way, "
                         "added_at, evidence, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (addr, "site-a", now - 60, now, '["scan"]', 40, 5, "[22, 445]", tw, now - 30, ev, now))
    web.conn.commit()
    V._feed_cache["t"] = 0
    yield
    web.conn.execute("DELETE FROM abuse_ips")
    web.conn.execute("DELETE FROM abuse_overrides")
    A.revoke_feed(web.conn, "t")
    web.conn.commit()


def test_page_requires_login_and_viewer_sees_list_without_controls(seeded):
    assert TestClient(web.app, base_url="https://testserver").get("/netmon/abuse", follow_redirects=False).status_code == 303
    v, _ = login("ab_viewer")
    r = v.get("/netmon/abuse")
    assert r.status_code == 200 and SCANNER in r.text and TWO_WAY not in r.text       # held back is its own view
    assert "firewall blocked 40 inbound connection attempts" in r.text and "Added" in r.text
    assert "/netmon/abuse/override" not in r.text and "Feeds for firewalls" not in r.text
    assert TWO_WAY in v.get("/netmon/abuse?state=held_back").text


def test_viewer_cannot_change_and_csrf_enforced(seeded):
    v, vtok = login("ab_viewer")
    assert v.post("/netmon/abuse/override", data={"target": SCANNER, "action": "exclude", "csrf": vtok}).status_code == 403
    assert v.post("/netmon/abuse/feed", data={"csrf": vtok}).status_code == 403
    a, _ = login("ab_analyst")
    assert a.post("/netmon/abuse/override", data={"target": SCANNER, "action": "exclude", "csrf": "bad"}).status_code == 403
    assert a.post("/netmon/abuse/settings", data={"csrf": "bad"}).status_code == 403


def test_analyst_override_is_audited_and_escaped(seeded):
    a, tok = login("ab_analyst")
    r = a.post("/netmon/abuse/override", data={"target": "198.51.100.0/24", "action": "exclude", "note": EVIL, "csrf": tok}, follow_redirects=False)
    assert r.status_code == 303
    assert web.conn.execute("SELECT 1 FROM audit WHERE action='abuse_override' AND detail LIKE '%198.51.100.0/24%'").fetchone()
    page = a.get("/netmon/abuse?state=excluded").text
    assert SCANNER in page and EVIL not in page and "&lt;script&gt;" in page
    bad = a.post("/netmon/abuse/override", data={"target": "not an ip", "action": "exclude", "csrf": tok}, follow_redirects=False)
    assert bad.headers["location"] == "/netmon/abuse?msg=bad_target"
    assert "Not an address or range." in a.get(bad.headers["location"]).text
    assert EVIL not in a.get("/netmon/abuse?msg=" + EVIL).text                 # only fixed messages are shown
    page = a.get("/netmon/abuse", params={"q": "198.51.100." + EVIL, "state": EVIL}).text
    kept = "".join(c for c in ("198.51.100." + EVIL).lower() if c in "0123456789abcdef:.")
    assert "<script>alert" not in page and f"value='{kept}'" in page          # search keeps address characters only


def test_exports_escape_formulas_and_list_only_listed(seeded):
    v, _ = login("ab_viewer")
    csv_text = v.get("/netmon/abuse/export.csv").text
    assert SCANNER in csv_text and "=1+2" not in csv_text
    head, row = csv_text.splitlines()[:2]
    assert "added_at" in head and ",why," in head and "Z firewall blocked 40 inbound connection attempts" in row
    assert V._csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and V._csv_cell("-5") == "'-5" and V._csv_cell(SCANNER) == SCANNER
    txt = v.get("/netmon/abuse/export.txt").text
    assert SCANNER in txt and TWO_WAY not in txt


def test_feed_token_shown_once_and_required(seeded):
    anon = TestClient(web.app, base_url="https://testserver")
    assert anon.get("/netmon/feed/abuse/guess").status_code == 404                 # no feed configured
    adm, tok = login("ab_admin")
    r = adm.post("/netmon/abuse/feed", data={"csrf": tok})
    assert r.status_code == 200 and "shown only once" in r.text
    feed_tok = r.text.split("/netmon/feed/abuse/")[1].split("<")[0].split("/")[0]
    assert anon.get("/netmon/feed/abuse/wrong").status_code == 404
    body = anon.get(f"/netmon/feed/abuse/{feed_tok}")
    assert body.status_code == 200 and body.text.splitlines() == [SCANNER] and body.headers["cache-control"] == "no-store"
    assert feed_tok not in adm.get("/netmon/abuse").text                             # not shown again
    adm.post("/netmon/abuse/feed/revoke", data={"csrf": tok})
    V._feed_cache["t"] = 0
    assert anon.get(f"/netmon/feed/abuse/{feed_tok}").status_code == 404


def test_restricted_user_cannot_change_shared_list(seeded):
    web.conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,?)", ("ab_limited", auth.hash_pw(PW), "analyst", time.time()))
    from netmon import access
    access.store_sites(web.conn, "ab_limited", ["site-a"])     # limited to some firewalls, even if that is all of them today
    c, tok = login("ab_limited")
    assert c.post("/netmon/abuse/override", data={"target": SCANNER, "action": "exclude", "csrf": tok}).status_code == 403


def test_security_page_links_the_abuse_list_and_feed_sits_above_the_table(seeded):
    """v1.82: the list was only a sub-tab and its feed card sat below thousands of rows."""
    from netmon import core
    core.set_state(web.conn, A.STATUS, {"ok": True, "at": time.time(), "seconds": 1.0, "scans": 2, "held_back": 1,
                                         "findings": 0, "expired": 0, "listed": 1234})
    adm, _ = login("ab_admin")
    sec = adm.get("/netmon/security").text
    assert "href='/netmon/abuse'><div class='k'>Abuse list</div>" in sec and "1,234 listed" in sec and "firewall feed off" in sec
    page = adm.get("/netmon/abuse").text
    assert page.index("Feeds for firewalls") < page.index("Find an address")
    web.conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,?)", ("ab_lim_v", auth.hash_pw(PW), "viewer", time.time()))
    from netmon import access
    access.store_sites(web.conn, "ab_lim_v", ["site-a"])
    c, _ = login("ab_lim_v")
    sec = c.get("/netmon/security").text
    assert "Abuse list" in sec and "1,234" not in sec                  # the count spans every firewall


def test_abuse_list_is_in_the_settings_menu(seeded):
    """v1.83: the user looked for the list under Settings."""
    adm, _ = login("ab_admin")
    assert "<a href='/netmon/abuse' class=''>Abuse list &amp; feed</a>" in adm.get("/netmon/about").text   # any page with the Settings menu


def test_every_entry_says_who_added_it(seeded):
    """v1.84: entries from this app's own detection say so; a hand-listed address names the user who listed it."""
    a, tok = login("ab_analyst")
    a.post("/netmon/abuse/override", data={"target": TWO_WAY, "action": "include", "note": "seen attacking", "csrf": tok})
    page = a.get("/netmon/abuse").text
    assert f"by {web.BRAND} (automatic)" in page and "by ab_analyst (manual)" in page
    rows = {r["address"]: r for r in A.entries(web.conn)}
    assert rows[SCANNER]["added_by"] == "" and rows[TWO_WAY]["added_by"] == "ab_analyst"
    csv_text = a.get("/netmon/abuse/export.csv").text
    head = csv_text.splitlines()[0].split(",")
    assert head[3:5] == ["added_at", "added_by"]
    assert f",{web.BRAND} (automatic)," in csv_text and ",ab_analyst (manual)," in csv_text


def high_alert(addr, severity="high", rule="ids_alert", initiator=None, when=None):
    when = when or time.time()
    ev = [{"peer": addr, "initiator": initiator or addr, "signature": "ET EXPLOIT test"}]
    cur = web.conn.execute("INSERT INTO alerts(key,rule,severity,confidence,asset,subject,title,first_seen,last_seen,evidence,site) "
                           "VALUES (?,?,?,?,?,?,?,?,?,?,?)", (f"k{addr}{severity}{when}", rule, severity, "high", "", addr, f"IDS: test {addr}",
                                                                when, when, json.dumps(ev), "site-a"))
    web.conn.commit()
    return cur.lastrowid


def test_high_threat_feed_lists_only_high_inbound_attackers_at_once(seeded, monkeypatch):
    """v1.85: a small fast feed for real-time blocking; read from the findings, not the 15-minute collection pass."""
    monkeypatch.setattr(A, "eligible", lambda cfg, a, own=None: not a.startswith("10."))
    web.conn.execute("DELETE FROM alerts")
    hi, lo, ours, old = "203.0.113.50", "203.0.113.51", "203.0.113.52", "203.0.113.53"
    high_alert(hi)
    high_alert(lo, severity="low")
    high_alert(ours, initiator="10.0.0.5")                              # our host started it: a destination, not an attacker
    high_alert(old, when=time.time() - 40 * 86400)                      # older than the expiry window
    assert A.high_threats(web.conn, web.cfg) == [hi]
    adm, tok = login("ab_admin")
    r = adm.post("/netmon/abuse/feed", data={"csrf": tok})
    feed_tok = r.text.split("/netmon/feed/abuse/")[1].split("<")[0].split("/")[0]
    assert f"/netmon/feed/abuse/{feed_tok}/high" in r.text and "Set up OPNsense" in r.text
    anon = TestClient(web.app, base_url="https://testserver")
    V._high_cache["t"] = 0
    body = anon.get(f"/netmon/feed/abuse/{feed_tok}/high")
    assert body.status_code == 200 and body.text.splitlines() == [hi] and body.headers["cache-control"] == "no-store"
    assert anon.get("/netmon/feed/abuse/wrong/high").status_code == 404
    assert A.get_state(web.conn, "abuse:feed:last:high", {})[0]
    # never-list override wins; medium threshold widens it
    adm.post("/netmon/abuse/override", data={"target": hi, "action": "exclude", "csrf": tok})
    assert A.high_threats(web.conn, web.cfg) == []
    adm.post("/netmon/abuse/settings", data={"csrf": tok, "enabled": "1", "scans": "1", "findings": "1", "high_min_severity": "medium"})
    assert A.settings(web.conn)["high_min_severity"] == "medium"
    adm.post("/netmon/abuse/settings", data={"csrf": tok, "enabled": "1", "scans": "1", "findings": "1", "high_min_severity": "bogus"})
    assert A.settings(web.conn)["high_min_severity"] == "medium"        # only the fixed choices
    A.save_settings(web.conn, {"high_min_severity": "high"}, "t")
    web.conn.execute("DELETE FROM alerts")
    web.conn.commit()


def test_access_log_keeps_high_suffix_but_redacts_token():
    rec = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                            ("1.2.3.4", "GET", "/netmon/feed/abuse/SECRETTOKEN/high", "1.1", 200), None)
    V._RedactFeedToken().filter(rec)
    assert "SECRETTOKEN" not in str(rec.args) and "/netmon/feed/abuse/<redacted>/high" in rec.args


def test_ca_certificate_shown_only_when_it_is_a_certificate(seeded, tmp_path, monkeypatch):
    import base64
    der = b"not really der but fine for a fingerprint"
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode() + "\n-----END CERTIFICATE-----\n"
    f = tmp_path / "ca.crt"
    f.write_text(pem)
    monkeypatch.setattr(V, "cfg", {"feed_ca_file": str(f)})      # _ca_pem reads only this key
    got, fp = V._ca_pem()
    assert got.startswith("-----BEGIN CERTIFICATE-----") and len(fp.split(":")) == 32
    adm, _ = login("ab_admin")
    assert adm.get("/netmon/abuse/ca.crt").text.startswith("-----BEGIN CERTIFICATE-----")
    f.write_text(pem + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")   # a key copied by mistake
    assert V._ca_pem() == ("", "") and adm.get("/netmon/abuse/ca.crt").status_code == 404
