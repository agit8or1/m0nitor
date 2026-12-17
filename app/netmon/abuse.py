"""Abuse IP list: external addresses that repeatedly probed or attacked the monitored networks, kept for review and
export and optionally published to firewalls as a plain-text feed.

What puts an address on the list (both evidence sources can be switched off):

- **Repeated blocked scans:** inbound new-connection attempts (TCP SYN without ACK, and other protocols) that the
  firewall dropped on the WAN interface, at least `min_attempts` attempts or `min_ports` distinct ports in the last
  `window_hours`. An address that also exchanges normal traffic with the network in the same window (a flow towards
  it) is *held back*, not listed: blocked on one port while it uses a service you publish on another, or a server you
  talk to sending stray packets. About 7 % of blocked sources looked like that on a reference installation.
- **Security findings:** the external address named in a blocked-scanning, IDS (inbound, the remote side started the
  connection) or failed-login finding, unless the finding's incident was resolved as a false positive or expected.
  IDS and failed-login findings list an address even when it also has two-way traffic; a blocked-scanning finding
  does not, because it is built from the same firewall blocks.

Every record keeps when it was added and a dated evidence list: one entry per day of blocked scanning (attempts, ports,
window, threshold) and one per finding (id, rule, title), each with a plain-language reason.

Only globally routable addresses outside the monitored networks are considered. An address expires `expiry_days`
after its last bad activity. Overrides: *exclude* (an address or range, never listed) and *include* (list a held-back
address anyway). Nothing here changes a firewall; the feed is read by firewalls an admin configures to pull it.
"""
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time

from .core import get_setting, get_state, put_setting, set_state

SETTING = "abuse"
FEED_SETTING = "abuse:feed"
STATUS = "abuse:status"
DEFAULTS = {"enabled": True, "scans": True, "findings": True, "min_attempts": 20, "min_ports": 3, "window_hours": 24,
            "expiry_days": 30, "interval_minutes": 15, "high_min_severity": "high"}
LIMITS = {"min_attempts": (2, 100000), "min_ports": (2, 65535), "window_hours": (1, 168), "expiry_days": (1, 365),
          "interval_minutes": (5, 1440)}
FINDING_RULES = ("fw_blocked_scan", "ids_alert", "device_auth_failures")
INDEPENDENT_RULES = ("ids_alert", "device_auth_failures")
# The high-threat feed: inbound IDS and failed-login findings at or above this severity (settings: high_min_severity)
SEVERITIES = ("info", "low", "medium", "high", "critical")
HIGH_CHOICES = ("medium", "high", "critical")
MAX_SCAN_ROWS = 50000
_PASS = threading.Lock()   # the background loop and "Run a pass now" never merge at the same time
# One query per firewall: sources whose blocked new-connection attempts reach the thresholds, and whether the
# monitored networks also sent traffic to them in the same window (two-way: held back, not listed).
SCAN_SQL = """
SELECT replaceOne(IPv6NumToString(src), '::ffff:', '') AS s, count() AS attempts, uniq(dport) AS ports,
       groupUniqArray(10)(dport) AS sample_ports, toUInt32(min(ts)) AS first, toUInt32(max(ts)) AS last,
       src IN (SELECT DstAddr FROM flows WHERE TimeReceived >= toDateTime({ws:UInt32}) AND TimeReceived < toDateTime({we:UInt32})) AS two_way
FROM netmon.fw_events
WHERE ts >= toDateTime({ws:UInt32}) AND ts < toDateTime({we:UInt32}) AND site = {site:String} AND device IN ('', {site:String})
  AND action IN ('block', 'reject') AND dir = 'in' AND iface = {wan:String}
  AND (proto != 'tcp' OR (position(tcpflags, 'S') > 0 AND position(tcpflags, 'A') = 0))
GROUP BY src HAVING attempts >= {m:UInt32} OR ports >= {p:UInt32}
ORDER BY attempts DESC LIMIT {lim:UInt32}"""


def settings(conn) -> dict:
    return {**DEFAULTS, **(get_setting(conn, SETTING, {}) or {})}


def save_settings(conn, values: dict, user: str) -> dict:
    s = settings(conn)
    for k in ("enabled", "scans", "findings"):
        if k in values:
            s[k] = bool(values[k])
    for k, (lo, hi) in LIMITS.items():
        if k in values and values[k] not in (None, ""):
            s[k] = max(lo, min(int(values[k]), hi))
    if values.get("high_min_severity") in HIGH_CHOICES:
        s["high_min_severity"] = values["high_min_severity"]
    put_setting(conn, SETTING, s, user)
    return s


# ---- eligibility ---------------------------------------------------------------------------------------------------
def _own_nets(cfg) -> list:
    nets = []
    for s in cfg.all_sites:
        for n in cfg.site_ours(s):
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                continue
    return nets


def eligible(cfg, addr: str, own=None) -> bool:
    """Globally routable and not one of the monitored networks' own addresses."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if not ip.is_global or cfg.is_internal(addr):
        return False
    return not any(ip.version == n.version and ip in n for n in (own if own is not None else _own_nets(cfg)))


def normalize_target(text: str) -> str:
    """An address or a range (CIDR) for an override; ValueError when it is neither."""
    t = (text or "").strip()
    return str(ipaddress.ip_network(t, strict=False)) if "/" in t else str(ipaddress.ip_address(t))


def overrides(conn) -> dict:
    return {r["target"]: dict(r) for r in conn.execute("SELECT * FROM abuse_overrides ORDER BY created_at DESC")}


def _excluded(addr: str, ov: dict) -> bool:
    ip = ipaddress.ip_address(addr)
    for t, o in ov.items():
        if o["action"] != "exclude":
            continue
        n = ipaddress.ip_network(t, strict=False)
        if ip.version == n.version and ip in n:
            return True
    return False


def _independent(row) -> bool:
    """Evidence beyond the firewall's own blocks (IDS alert, failed logins). A blocked-scanning finding is built from
    the same blocks, so it does not outweigh two-way traffic."""
    try:
        return any(x.get("kind") == "finding" and x.get("rule") in INDEPENDENT_RULES for x in json.loads(row["evidence"] or "[]"))
    except (ValueError, TypeError):
        return False


def state_of(row, ov: dict) -> str:
    """listed | held_back (scan-only with two-way traffic) | excluded."""
    if _excluded(row["address"], ov):
        return "excluded"
    if (ov.get(row["address"]) or {}).get("action") == "include" or _independent(row):
        return "listed"
    return "held_back" if row["two_way"] else "listed"


def added_by(row, ov: dict) -> str:
    """Who put the address on the list: '' = this app's own collection (blocked scans, its own findings), else the user
    whose "list anyway" override keeps it there."""
    o = ov.get(row["address"]) or {}
    return o.get("created_by") or "" if o.get("action") == "include" else ""


# ---- collection ----------------------------------------------------------------------------------------------------
def scan_candidates(ch, site: dict, s: dict, ws: int, we: int) -> list:
    if not site.get("wan_if"):
        return []
    p = {"ws": ws, "we": we, "site": site["id"], "wan": site["wan_if"], "m": s["min_attempts"], "p": s["min_ports"],
         "lim": MAX_SCAN_ROWS}
    return ch.query(SCAN_SQL, p)


def finding_candidates(conn, since: float, rules=FINDING_RULES, severities=None) -> list:
    """Findings that name an external attacker: dicts with the address, firewall, alert id, rule, title and times.
    severities: None (any) or the severities to keep."""
    rows = conn.execute(
        "SELECT a.id, a.rule, a.title, a.site, a.evidence, a.first_seen, a.last_seen FROM alerts a WHERE a.test = 0 AND a.last_seen >= ? "
        "AND a.rule IN (SELECT value FROM json_each(?)) AND (? IS NULL OR a.severity IN (SELECT value FROM json_each(?))) "
        "AND NOT EXISTS (SELECT 1 FROM incident_alerts ia "
        "JOIN incidents i ON i.id = ia.incident_id WHERE ia.alert_id = a.id AND ia.removed = 0 "
        "AND i.resolution IN ('false_positive', 'expected'))",
        (since, json.dumps(list(rules)), None if severities is None else 1, json.dumps(list(severities or [])))).fetchall()
    out = []
    for r in rows:
        try:
            ev = (json.loads(r["evidence"] or "[]") or [{}])[0]
        except (ValueError, TypeError):
            continue
        peer = str(ev.get("peer") or "")
        if r["rule"] == "ids_alert" and ev.get("initiator") and ev["initiator"] != peer:
            continue        # our host started the connection: the remote is a destination, not an attacker
        out.append({"address": peer, "site": r["site"] or "", "id": r["id"], "rule": r["rule"], "title": r["title"],
                    "first": r["first_seen"], "last": r["last_seen"]})
    return out


def _day(ts) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _n(v, word: str) -> str:
    return f"{int(v):,} {word}{'' if int(v) == 1 else 's'}"


def scan_entry(r, s, ws, we) -> dict:
    """Evidence entry for one collection window: what the firewall blocked, and when."""
    return {"kind": "scan", "ts": float(r["last"]), "day": _day(r["last"]), "first": float(r["first"]), "last": float(r["last"]),
            "attempts": int(r["attempts"]), "ports": int(r["ports"]), "sample_ports": sorted(int(p) for p in r["sample_ports"]),
            "window_start": ws, "window_end": we,
            "why": f"firewall blocked {_n(r['attempts'], 'inbound connection attempt')} to {_n(r['ports'], 'port')} "
                   f"(e.g. {', '.join(str(p) for p in sorted(r['sample_ports'])[:6])}) in {(we - ws) // 3600} h; "
                   f"threshold {s['min_attempts']} attempts or {s['min_ports']} ports"}


def finding_entry(f) -> dict:
    return {"kind": "finding", "ts": float(f["last"]), "first": float(f["first"]), "last": float(f["last"]), "id": int(f["id"]),
            "rule": f["rule"], "why": f"security finding #{int(f['id'])} ({f['rule']}): {str(f['title'])[:200]}"}


MAX_EVIDENCE = 40


def merge_evidence(old: list, entry: dict) -> list:
    """Timestamped reasons, newest last. One scan entry per UTC day (the latest window of that day replaces earlier
    ones, keeping the day's first sighting and peak), one entry per finding; the oldest drop off past MAX_EVIDENCE."""
    out = list(old)
    if entry["kind"] == "scan":
        same = next((i for i, x in enumerate(out) if x.get("kind") == "scan" and x.get("day") == entry["day"]), None)
    else:
        same = next((i for i, x in enumerate(out) if x.get("kind") == "finding" and x.get("id") == entry["id"]), None)
    if same is not None:
        prev = out.pop(same)
        entry = {**entry, "first": min(prev.get("first", entry["first"]), entry["first"])}
        if entry["kind"] == "scan" and prev.get("attempts", 0) > entry["attempts"]:
            entry["peak_window"] = {k: prev[k] for k in ("attempts", "ports", "window_start", "window_end") if k in prev}
    out.append(entry)
    return sorted(out, key=lambda x: x["ts"])[-MAX_EVIDENCE:]


UPSERT_SQL = """
INSERT INTO abuse_ips(address, site, first_seen, last_seen, reasons, findings, evidence, two_way, attempts, ports, sample_ports,
                      peak_attempts, added_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(address, site) DO UPDATE SET first_seen = excluded.first_seen, last_seen = excluded.last_seen,
  reasons = excluded.reasons, findings = excluded.findings, evidence = excluded.evidence, two_way = excluded.two_way,
  attempts = excluded.attempts, ports = excluded.ports, sample_ports = excluded.sample_ports,
  peak_attempts = excluded.peak_attempts, updated_at = excluded.updated_at"""   # added_at keeps its first value


def _merge(old, addr, site, now, entry, scan=None, tw=False) -> dict:
    """The record after adding one evidence entry (old: the current record or None). Pure: no database access."""
    reasons = set(json.loads(old["reasons"])) if old else set()
    reasons.add(entry["kind"])
    findings = json.loads(old["findings"]) if old else []
    if entry["kind"] == "finding" and entry["id"] not in findings:
        findings = (findings + [entry["id"]])[-20:]
    rec = {"address": addr, "site": site, "first_seen": min(entry["first"], old["first_seen"]) if old else entry["first"],
           "last_seen": max(entry["last"], old["last_seen"]) if old else entry["last"], "reasons": json.dumps(sorted(reasons)),
           "findings": json.dumps(findings), "evidence": json.dumps(merge_evidence(json.loads(old["evidence"]) if old else [], entry)),
           "added_at": old["added_at"] if old else now, "updated_at": now}
    if scan is not None:
        rec.update(attempts=int(scan["attempts"]), ports=int(scan["ports"]), sample_ports=json.dumps(sorted(scan["sample_ports"])),
                   peak_attempts=max(int(scan["attempts"]), old["peak_attempts"] if old else 0), two_way=int(tw))
    else:
        for k, d in (("attempts", 0), ("ports", 0), ("sample_ports", "[]"), ("peak_attempts", 0), ("two_way", 0)):
            rec[k] = old[k] if old else d
    return rec


def collect(conn, ch, cfg, now=None) -> dict:
    """One pass: scans per firewall, findings, expiry. The slow part (ClickHouse, merging) runs before the write, which
    is one short transaction, so the web UI and the detector are not kept waiting for the database. Returns counts."""
    with _PASS:
        return _collect(conn, ch, cfg, now)


def _collect(conn, ch, cfg, now=None) -> dict:
    s, now = settings(conn), now or time.time()
    we = int(now - 30)
    ws = we - s["window_hours"] * 3600
    own, seen = _own_nets(cfg), {"scans": 0, "findings": 0, "held_back": 0}
    recs = {(r["address"], r["site"]): dict(r) for r in conn.execute("SELECT * FROM abuse_ips")}
    changed = set()

    def add(addr, site, entry, scan=None, tw=False):
        k = (addr, site)
        recs[k] = _merge(recs.get(k), addr, site, now, entry, scan, tw)
        changed.add(k)

    if s["scans"]:
        for site in cfg.all_sites:
            rows = [r for r in scan_candidates(ch, site, s, ws, we) if eligible(cfg, r["s"], own)]
            for r in rows:
                add(r["s"], site["id"], scan_entry(r, s, ws, we), scan=r, tw=bool(int(r["two_way"])))
            seen["scans"] += len(rows)
            seen["held_back"] += sum(1 for r in rows if int(r["two_way"]))
    if s["findings"]:
        for f in finding_candidates(conn, now - s["expiry_days"] * 86400):
            if eligible(cfg, f["address"], own):
                add(f["address"], f["site"], finding_entry(f))
                seen["findings"] += 1
    cols = ("address", "site", "first_seen", "last_seen", "reasons", "findings", "evidence", "two_way", "attempts", "ports",
            "sample_ports", "peak_attempts", "added_at", "updated_at")
    with conn:                                     # one short write transaction
        conn.executemany(UPSERT_SQL, [tuple(recs[k][c] for c in cols) for k in changed])
        expired = conn.execute("DELETE FROM abuse_ips WHERE last_seen < ?", (now - s["expiry_days"] * 86400,)).rowcount
    return {**seen, "expired": expired, "listed": len(listed_addresses(conn))}   # shown on the Security page


def loop(cfg, db_connect, ch):
    """Background collector (supervised): one pass every interval while enabled."""
    conn = db_connect()   # tables: core.SCHEMA v14
    while True:
        s = settings(conn)
        if s["enabled"]:
            t0 = time.time()
            try:
                res = collect(conn, ch, cfg)
                set_state(conn, STATUS, {"ok": True, "at": t0, "seconds": round(time.time() - t0, 1), **res})
            except Exception as ex:  # reported on the page; the next pass retries
                conn.rollback()
                set_state(conn, STATUS, {"ok": False, "at": t0, "error": str(ex)[:300]})
        time.sleep(s["interval_minutes"] * 60)


def status(conn) -> dict:
    v, _ = get_state(conn, STATUS, {})
    return v or {}


# ---- the list ------------------------------------------------------------------------------------------------------
def entries(conn, sites=None) -> list:
    """Rows with their state, newest activity first. sites: None (all) or the allowed site ids."""
    ov = overrides(conn)
    rows = conn.execute("SELECT * FROM abuse_ips WHERE ? IS NULL OR site IN (SELECT value FROM json_each(?)) ORDER BY last_seen DESC",
                        (None if sites is None else 1, json.dumps(list(sites or []))))
    return [{**dict(r), "state": state_of(r, ov), "added_by": added_by(r, ov)} for r in rows if _valid(r["address"])]


def _valid(addr: str) -> bool:
    """Rows are written only by collect(); anything that is not an address (a tampered database) is never shown or served."""
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return False


def listed_addresses(conn, sites=None) -> list:
    """Distinct listed addresses (an address seen at two firewalls is listed once), IPv4 first, sorted."""
    addrs = {r["address"] for r in entries(conn, sites) if r["state"] == "listed"}
    return sorted(addrs, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


def high_threats(conn, cfg, now=None) -> list:
    """The high-threat feed: external attackers named by inbound IDS or failed-login findings at or above the configured
    severity within the expiry window, read from the findings directly (no wait for the next collection pass), minus
    "never list" overrides and findings resolved as false positive or expected. Sorted, IPv4 first."""
    s, now = settings(conn), now or time.time()
    keep = SEVERITIES[SEVERITIES.index(s["high_min_severity"]):]
    ov, own = overrides(conn), _own_nets(cfg)
    addrs = {f["address"] for f in finding_candidates(conn, now - s["expiry_days"] * 86400, INDEPENDENT_RULES, keep)
             if eligible(cfg, f["address"], own) and not _excluded(f["address"], ov)}
    return sorted(addrs, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


# ---- feed token ----------------------------------------------------------------------------------------------------
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_feed_token(conn, user: str) -> str:
    """Creates (or replaces) the feed token; only its hash is stored, the token is shown once."""
    token = secrets.token_urlsafe(32)
    put_setting(conn, FEED_SETTING, {"hash": _hash(token), "created_at": time.time(), "created_by": user}, user)
    return token


def revoke_feed(conn, user: str):
    put_setting(conn, FEED_SETTING, {}, user)


def feed_info(conn) -> dict:
    return get_setting(conn, FEED_SETTING, {}) or {}


def feed_ok(conn, token: str) -> bool:
    h = str(feed_info(conn).get("hash") or "")
    return bool(h and token) and hmac.compare_digest(h, _hash(token))
