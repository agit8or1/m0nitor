"""Config, ClickHouse access (read-only, parameterized), SQLite state."""
import contextvars
import ipaddress
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field

import httpx
import yaml

CONFIG_PATH = os.environ.get("NETMON_CONFIG", "/app/config.yaml")
DB_PATH = os.environ.get("NETMON_DB", "/data/netmon.db")
DATA_DIR = os.path.dirname(DB_PATH)


@dataclass
class Exposure:
    ip: str
    proto: str
    lo: int
    hi: int
    public_ip: str

    def matches(self, ip: str, proto: str, port: int) -> bool:
        return self.ip == ip and self.proto == proto and self.lo <= port <= self.hi


@dataclass
class Config:
    raw: dict
    internal_nets: list = field(default_factory=list)
    public_nets: list = field(default_factory=list)
    exposures: list = field(default_factory=list)

    # Firewalls are limited to the signed-in user's allowed set while a request has one (netmon.access); code that
    # must see every firewall regardless (admin editing, background workers) reads self.raw["sites"] or runs outside
    # a request.
    def __getitem__(self, k):
        if k == "sites":
            return self.sites
        if k == "assets":
            return self._assets()
        return self.raw[k]

    def get(self, k, d=None):
        if k == "sites":
            return self.sites if "sites" in self.raw else d
        if k == "assets":
            return self._assets() if "assets" in self.raw else d
        return self.raw.get(k, d)

    def ip_visible(self, ip) -> bool:
        """Internal device names are shared settings: for a user limited to some firewalls, hide a device that only
        other firewalls' own internal networks contain. Addresses no firewall claims on its own stay visible."""
        from .access import can_site, restricted
        if not restricted():
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return True
        claims = [x["id"] for x in self.raw["sites"]
                  if any(a in ipaddress.ip_network(str(n), strict=False) for n in x.get("internal_nets", []))]
        return not claims or any(can_site(c) for c in claims)

    def _assets(self) -> dict:
        from .access import allowed_key, restricted
        allv = self.raw.get("assets", {})
        if not restricted():
            return allv
        key = (allowed_key(), id(allv), len(allv))
        hit = self.__dict__.get("_assets_cache")
        if hit and hit[0] == key:
            return hit[1]
        out = {ip: v for ip, v in allv.items() if self.ip_visible(ip)}
        self.__dict__["_assets_cache"] = (key, out)
        return out

    @property
    def sites(self) -> list:
        from .access import filter_sites
        return filter_sites(self.raw["sites"])

    @property
    def all_sites(self) -> list:
        return self.raw["sites"]

    def site(self, sid: str):
        return next((x for x in self.sites if x["id"] == sid), None)

    def site_ours(self, s: dict) -> list:
        """CIDRs that are 'ours' for an address-based (capture) site."""
        return [str(n) for n in s.get("internal_nets", []) + s.get("public_nets", [])] or \
            [str(n) for n in self.internal_nets + self.public_nets]

    def is_internal(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.internal_nets)

    def is_ours(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.internal_nets + self.public_nets)

    def asset(self, ip: str) -> dict:
        a = self._assets().get(ip)
        return a or {"name": ip, "role": "unknown", "sensitive": False}

    def asset_label(self, ip: str) -> str:
        if ip in self.raw.get("outbound_nat_ips", []):
            return f"Shared NAT {ip} (many LAN hosts; see the LAN host attribution)"
        a = self._assets().get(ip) or self.raw.get("labels", {}).get(ip)
        if not a and ip in self.binat:     # 1:1 NAT public address: name it after the one internal server behind it
            inner = self._assets().get(self.binat[ip])
            return f"{inner['name'] if inner else self.binat[ip]} via 1:1 NAT ({ip})"
        return f"{a['name']} ({ip})" if a else ip

    def public_of(self, ip: str) -> str:
        """The public address an internal host is reached on at the WAN: its 1:1 NAT address, else its site's
        outbound NAT (WAN) address. External addresses (and internal ones with no known NAT) are returned unchanged."""
        try:
            if not self.is_internal(ip):
                return ip
        except ValueError:
            return ip
        ext = next((x["external"] for x in self.raw.get("binat", []) if x.get("internal") == ip), None)
        if ext:
            return ext
        a = ipaddress.ip_address(ip)
        for s in self.sites:
            nets = [ipaddress.ip_network(str(n), strict=False) for n in s.get("internal_nets", [])]
            if (not nets or any(a in n for n in nets)) and s.get("outbound_nat_ips"):
                return s["outbound_nat_ips"][0]
        nat = self.raw.get("outbound_nat_ips", [])
        return nat[0] if nat else ip

    def fw_label(self, ip: str) -> str:
        """The firewall's own public addresses: its WAN address ('WAN') or an interface virtual IP ('WAN alias <descr>')."""
        multi = len(self.sites) > 1
        for s in self.sites:
            if ip in (s.get("outbound_nat_ips") or []):
                return f"{s['name']} WAN" if multi else "WAN"
        v = self.raw.get("fw_addrs", {}).get(ip)
        if v:
            iface = f"{self.site(v['site'])['name']} {v['iface']}" if multi and self.site(v.get("site", "")) else v["iface"]
            return f"{iface} alias {v['descr']}".strip() if v.get("descr") else f"{iface} alias"
        return ""

    def label(self, ip: str) -> str:
        """Operator-given name for any address (internal servers first, then external labels)."""
        a = self._assets().get(ip) or self.raw.get("labels", {}).get(ip)
        return a["name"] if a else ""

    @property
    def binat(self) -> dict:
        """1:1 NAT (OPNsense binat) public address -> internal address, from the firewall (setting nat11:db)."""
        return {x["external"]: x["internal"] for x in self.raw.get("binat", [])}

    def binat_ext(self, internal: str) -> list:
        return [x["external"] for x in self.raw.get("binat", []) if x["internal"] == internal]

    def exposed(self, ip, proto, port) -> bool:
        return any(e.matches(ip, proto, port) for e in self.exposures)

    def attribute_public(self, ip: str, port: int, proto: str):
        """Map a post-NAT public source (ip, port) back to an internal host.

        Only deterministic for replies from port-forwarded services. Returns
        (internal_ip or None, confidence, explanation)."""
        if ip in self.raw.get("outbound_nat_ips", []):
            return None, "none", f"{ip} is the shared outbound NAT address (any LAN host)"
        if ip in self.binat:
            return self.binat[ip], "high", f"{ip} is 1:1 NAT for {self.binat[ip]} (every port, both directions)"
        hits = {e.ip for e in self.exposures
                if e.public_ip == ip and e.proto == proto and e.lo <= port <= e.hi}
        if len(hits) == 1:
            h = hits.pop()
            return h, "high", f"{ip}:{port}/{proto} is a port forward to {h}"
        return None, "low", f"no unique port-forward mapping for {ip}:{port}/{proto}"


def parse_exposure(s: str) -> Exposure:
    ip, proto, ports, pub = s.split()
    lo, _, hi = ports.partition("-")
    return Exposure(ip, proto, int(lo), int(hi or lo), pub)


# How each vendor's NetFlow exporter reports interfaces.
#   routed : OPNsense ng_netflow — real input/output ifindex per flow; WAN/LAN split by interface.
#   capture: pfSense softflowd — pcap on one interface, input = output = that ifindex (softflowd
#            compat/netflow9.c), so direction comes from addresses; capture on WAN only.
from .vendors import PROFILES as _PROFILES  # noqa: E402
VENDORS = {k: {"label": p["name"], "flow_mode": p["flow_mode"]} for k, p in _PROFILES.items()}   # site firewall profiles
SITE_ID = r"^[a-z0-9][a-z0-9-]{0,23}$"
IFNAME = r"^[A-Za-z0-9_.-]{1,15}$"


def lan_ifs(site: dict) -> list:
    """The firewall's internal (LAN-side) interfaces, primary first. `lan_if` alone is the pre-1.68 single-LAN form."""
    names = site.get("lan_ifs")
    if not names:
        names = [site["lan_if"]] if site.get("lan_if") else []
    out = []
    for n in names:
        n = str(n or "").strip()
        if n and n not in out:
            out.append(n)
    return out


def normalize_site(s: dict, raw: dict, first: bool) -> dict:
    """Fill per-site defaults. The first site inherits the legacy top-level settings."""
    s = dict(s)
    s.setdefault("vendor", "opnsense")
    s.setdefault("flow_mode", VENDORS.get(s["vendor"], VENDORS["opnsense"])["flow_mode"])
    s["lan_ifs"] = lan_ifs(s)                          # every internal interface (routed exporters)
    s["lan_if"] = s["lan_ifs"][0] if s["lan_ifs"] else ""   # primary: legacy single-LAN key, kept in step
    s.setdefault("exporter_ip", s.get("syslog_source", ""))
    s.setdefault("syslog_source", s.get("exporter_ip", ""))
    s.setdefault("active_timeout", raw.get("exporter_active_timeout", 1800) if first else 1800)
    for k in ("internal_nets", "public_nets", "outbound_nat_ips"):
        s.setdefault(k, list(raw.get(k, [])) if first else [])
    if first and "block" not in s and raw.get("opnsense"):
        oc = raw["opnsense"]
        s["block"] = {k: oc[k] for k in ("base_url", "tls_server_name", "block_alias", "key_file") if k in oc}
    s.setdefault("block", {})
    cap = s.get("wan_capacity_mbps")
    s.setdefault("wan_down_mbps", cap)
    s.setdefault("wan_up_mbps", cap)
    s.setdefault("location", {})
    s.setdefault("tz", raw.get("timezone") or "UTC")   # IANA zone for schedules, baselines and local times (DST-aware)
    s.setdefault("monitor", {})                        # per-firewall monitoring choices (ux.MONITOR_OPTIONS), default all on
    return s


def rebuild_sites(cfg, sites: list) -> None:
    """Install a normalized site list and recompute the address sets that span all sites."""
    raw = cfg.raw
    cfg.raw["sites"] = [normalize_site(x, raw, i == 0) for i, x in enumerate(sites)]
    def nets(k):
        out = {ipaddress.ip_network(n) for n in raw.get(k, [])}
        for x in cfg.raw["sites"]:
            out |= {ipaddress.ip_network(n) for n in x.get(k, [])}
        return sorted(out, key=lambda n: (n.version, n))
    cfg.internal_nets, cfg.public_nets = nets("internal_nets"), nets("public_nets")
    nat = list(raw.get("outbound_nat_ips", []))
    for x in cfg.raw["sites"]:
        nat += [n for n in x.get("outbound_nat_ips", []) if n not in nat]
    cfg.raw["outbound_nat_ips"] = nat
    # legacy single-site keys keep pointing at the first site
    if cfg.raw["sites"]:
        f = cfg.raw["sites"][0]
        cfg.raw.update(exporter=f["exporter"], wan_if=f["wan_if"], lan_if=f["lan_if"], lan_ifs=list(f["lan_ifs"]),
                       exporter_active_timeout=f["active_timeout"])


# Rules over normalized device events (netmon.events / auth_events). Seeded when config.yaml has no entry, so existing
# configurations get them without editing the file; tune or disable under Settings -> Alert rules.
EVENT_RULE_DEFAULTS = {
    "device_auth_failures": {"enabled": True, "window_minutes": 10, "min_events": 10},
    "vpn_tunnel_down": {"enabled": True, "window_minutes": 10},
    "interface_down": {"enabled": True, "window_minutes": 10},
    "routing_neighbor_down": {"enabled": True, "window_minutes": 10},
    "ha_failover": {"enabled": True, "window_minutes": 10},
    "config_change": {"enabled": True, "window_minutes": 10},
    "device_silence": {"enabled": True, "minutes": 30},
}


def load_config(path: str = CONFIG_PATH) -> Config:
    with open(path) as f:
        raw = yaml.safe_load(f)
    raw.setdefault("rules", {})
    for k, v in EVENT_RULE_DEFAULTS.items():
        raw["rules"].setdefault(k, dict(v))
    if not raw.get("sites"):
        raw["sites"] = [{"id": "site1", "name": raw.get("exporter", "firewall"), "exporter": raw.get("exporter", ""),
                         "wan_if": raw.get("wan_if", ""), "lan_if": raw.get("lan_if", ""), "lan_ifs": list(raw.get("lan_ifs") or [])}]
    cfg = Config(raw=raw, exposures=[parse_exposure(s) for s in raw.get("exposures", [])])
    cfg._sites_yaml = [dict(x) for x in raw["sites"]]
    cfg._assets_yaml = {str(k): dict(v) for k, v in (raw.get("assets") or {}).items()}
    raw.setdefault("assets", {})
    raw.setdefault("labels", {})
    rebuild_sites(cfg, raw["sites"])
    return cfg


def apply_sites(cfg, conn) -> None:
    """Firewalls live in the app DB (setting sites:db). config.yaml `sites:` only seeds a fresh DB; earlier UI
    edits (override:sites) and UI-added sites (sites:added) are folded in once at that migration."""
    import copy
    sites = get_setting(conn, "sites:db", None)
    if sites is None:
        ov = get_setting(conn, "override:sites", {}) or {}
        sites = copy.deepcopy(cfg._sites_yaml)
        for x in sites:
            x.update({k: v for k, v in (ov.get(x["id"]) or {}).items() if k != "wan_capacity_mbps" or "wan_down_mbps" not in ov.get(x["id"], {})})
        ids = {x["id"] for x in sites}
        sites += [x for x in (get_setting(conn, "sites:added", []) or []) if x.get("id") not in ids]
        sites = [{k: v for k, v in normalize_site(x, cfg.raw, i == 0).items() if k != "source"} for i, x in enumerate(sites)]
        put_setting(conn, "sites:db", sites, "migration")
    rebuild_sites(cfg, copy.deepcopy(sites))


def apply_assets(cfg, conn) -> None:
    """Server names/roles (assets:db) and external address labels (labels:db) live in the app DB;
    config.yaml `assets:` only seeds a fresh DB."""
    import copy
    assets = get_setting(conn, "assets:db", None)
    if assets is None:
        assets = {ip: {"name": str(a.get("name") or ip), "role": str(a.get("role") or ""), "sensitive": bool(a.get("sensitive")),
                       "notes": str(a.get("notes") or "")} for ip, a in getattr(cfg, "_assets_yaml", {}).items()}
        put_setting(conn, "assets:db", assets, "migration")
    cfg.raw["assets"] = copy.deepcopy(assets)
    cfg.raw["labels"] = copy.deepcopy(get_setting(conn, "labels:db", {}) or {})
    cfg.raw["binat"] = [x for rules in (get_setting(conn, "nat11:db", {}) or {}).values() for x in rules]
    cfg.raw["fw_addrs"] = {ip: v for addrs in (get_setting(conn, "fwaddr:db", {}) or {}).values() for ip, v in addrs.items()}


PROTO = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}

_IPSTR = "replaceOne(IPv6NumToString({c}), '::ffff:', '')"


def flow_predicates(cfg, sites) -> tuple[dict, dict]:
    """SQL macros for the WAN accounting boundary of `sites`, plus their query parameters.

    INB   Internet -> us        OUTB  us -> Internet        TOLAN  inbound and delivered to a LAN host
    FWORIG flow originated by the firewall itself (routed exporters only)
    Routed exporters are split by interface; capture exporters (one WAN interface) by address."""
    routed = [x for x in sites if x["flow_mode"] == "routed"]
    cap = [x for x in sites if x["flow_mode"] == "capture"]
    p = {"fd_wan": [(x["exporter"], x["wan_if"]) for x in routed],
         "fd_lan": [(x["exporter"], n) for x in routed for n in lan_ifs(x)],
         "fd_rexp": [x["exporter"] for x in routed]}
    # Plain equalities per site: ClickHouse evaluates them on the LowCardinality dictionaries. The equivalent
    # has([(exporter, if), ...], (ExporterName, InIfName)) builds a tuple per row and was ~30x slower.
    inb, outb, tolan = [], [], []
    for i, x in enumerate(routed):
        p[f"fd_re{i}"], p[f"fd_rw{i}"] = x["exporter"], x["wan_if"]
        inb.append(f"(ExporterName = {{fd_re{i}:String}} AND InIfName = {{fd_rw{i}:String}})")
        outb.append(f"(ExporterName = {{fd_re{i}:String}} AND OutIfName = {{fd_rw{i}:String}})")
        lans = lan_ifs(x)
        if lans:
            # every internal interface (physical, VLAN, bridge) counts as "delivered to a LAN host"; INB already fixes the
            # WAN boundary, so a flow is counted once whichever LAN interface it leaves on (no double counting)
            keys = [f"fd_rl{i}"] + [f"fd_rl{i}_{j}" for j in range(1, len(lans))]
            p.update(zip(keys, lans))
            out_if = (f"OutIfName = {{{keys[0]}:String}}" if len(keys) == 1
                      else "OutIfName IN (" + ", ".join(f"{{{k}:String}}" for k in keys) + ")")
            tolan.append(f"(ExporterName = {{fd_re{i}:String}} AND {out_if})")
    for i, x in enumerate(cap):
        p[f"fd_c{i}"], p[f"fd_ci{i}"], p[f"fd_cn{i}"] = x["exporter"], x["wan_if"], cfg.site_ours(x)
        ours = lambda c: f"arrayExists(n -> isIPAddressInRange({_IPSTR.format(c=c)}, n), {{fd_cn{i}:Array(String)}})"  # noqa: E731
        base = f"ExporterName = {{fd_c{i}:String}} AND InIfName = {{fd_ci{i}:String}}"
        inb.append(f"({base} AND {ours('DstAddr')} AND NOT {ours('SrcAddr')})")
        outb.append(f"({base} AND {ours('SrcAddr')} AND NOT {ours('DstAddr')})")
        tolan.append(inb[-1])  # the local side is visible only as the address on the WAN
    any_of = lambda xs: "(" + (" OR ".join(xs) or "0") + ")"  # noqa: E731  (no matching site: matches nothing)
    m = {"INB": any_of(inb), "OUTB": any_of(outb), "TOLAN": any_of(tolan),
         "FWORIG": "(InIfName = '' AND ExporterName IN {fd_rexp:Array(String)})"}
    return m, p


def expand_flow_sql(sql: str, macros: dict) -> str:
    for k in ("FWORIG", "TOLAN", "OUTB", "INB"):
        sql = sql.replace(k, macros[k])
    return sql


def ch_literal(v) -> str:
    """Serialize a query-parameter value in ClickHouse text format (strings single-quoted inside arrays)."""
    if isinstance(v, (list, tuple)):
        inner = ",".join(ch_literal(x) if not isinstance(x, str) else "'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'"
                         for x in v)
        return f"[{inner}]" if isinstance(v, list) else f"({inner})"
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v)


# ClickHouse query priority (1 = highest). Page and API requests run at 1 (set per request in web.py), everything
# else (detector, warm-up, health, resolvers) at 2. ClickHouse pauses lower-priority queries while higher-priority ones
# run, so scans over days of flows no longer take every query thread from the overview (2-5 s -> ~0.4 s under load).
CH_PRIORITY = contextvars.ContextVar("netmon_ch_priority", default=2)
INTERACTIVE, BACKGROUND = 1, 2


# Per-query memory bounds: a large GROUP BY spills to disk past 3 GB and no single query may take more than 8 GB, so one
# heavy query fails on its own instead of growing ClickHouse until the kernel kills it (v1.81). The busiest queries
# need under 1 GB; the 7-day NAT attribution peaks near 7 GB.
CH_MEMORY = {"max_memory_usage": str(8 * 2**30), "max_bytes_before_external_group_by": str(3 * 2**30)}


class ClickHouse:
    """Read-only access. Values are always passed as typed query parameters."""

    def __init__(self, url: str):
        self.url = url
        self.client = httpx.Client(timeout=60)

    def query(self, sql: str, params: dict | None = None) -> list[dict]:
        q = {"default_format": "JSONEachRow", "readonly": "1",
             "max_execution_time": "45", "max_result_rows": "200000",
             "result_overflow_mode": "throw", "priority": str(CH_PRIORITY.get()), **CH_MEMORY}
        for k, v in (params or {}).items():
            q[f"param_{k}"] = v if isinstance(v, str) else ch_literal(v)
        r = self.client.post(self.url, params=q, content=sql.encode())
        if r.status_code != 200:
            raise RuntimeError(f"ClickHouse {r.status_code}: {r.text[:500]}")
        return [json.loads(line) for line in r.text.splitlines() if line.strip()]


SCHEMA = [
    # v1
    """
    CREATE TABLE alerts (
      id INTEGER PRIMARY KEY, key TEXT NOT NULL, rule TEXT NOT NULL,
      severity TEXT NOT NULL, confidence TEXT NOT NULL, asset TEXT, subject TEXT,
      title TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
      window_start REAL, window_end REAL, count INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'open', evidence TEXT, query TEXT, baseline TEXT,
      alternatives TEXT, next_steps TEXT, akvorado_filter TEXT,
      acked_by TEXT, acked_at REAL, notify_status TEXT, test INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX alerts_key ON alerts(key, status);
    CREATE TABLE exceptions (
      id INTEGER PRIMARY KEY, rule TEXT NOT NULL, asset TEXT NOT NULL, subject TEXT NOT NULL,
      owner TEXT NOT NULL, reason TEXT NOT NULL, created_by TEXT NOT NULL,
      created_at REAL NOT NULL, expires_at REAL, enabled INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE blocks (
      id INTEGER PRIMARY KEY, address TEXT NOT NULL, alias TEXT NOT NULL, reason TEXT NOT NULL,
      alert_id INTEGER, requested_by TEXT NOT NULL, requested_at REAL NOT NULL,
      status TEXT NOT NULL, approved_by TEXT, applied_at REAL, result TEXT,
      removed_by TEXT, removed_at REAL, impact TEXT);
    CREATE TABLE audit (
      id INTEGER PRIMARY KEY, ts REAL NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL,
      detail TEXT);
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
      BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
      BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    CREATE TABLE state (k TEXT PRIMARY KEY, v TEXT, ts REAL);
    """,
    # v2: UI-managed settings, notification channels, deliveries, maintenance windows
    """
    CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_by TEXT, ts REAL);
    CREATE TABLE channels (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, config TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
      min_severity TEXT NOT NULL DEFAULT 'medium', categories TEXT NOT NULL DEFAULT '["security","health"]',
      quiet_start INTEGER, quiet_end INTEGER, quiet_allow_high INTEGER NOT NULL DEFAULT 1, summary_daily INTEGER NOT NULL DEFAULT 0,
      max_per_hour INTEGER NOT NULL DEFAULT 20, created_by TEXT, created_at REAL);
    CREATE TABLE deliveries (
      id INTEGER PRIMARY KEY, ts REAL NOT NULL, channel_id INTEGER, channel TEXT, alert_id INTEGER, kind TEXT NOT NULL,
      status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, detail TEXT);
    CREATE INDEX deliveries_ts ON deliveries(ts);
    CREATE TABLE maintenance (
      id INTEGER PRIMARY KEY, start_ts REAL NOT NULL, end_ts REAL NOT NULL, asset TEXT NOT NULL DEFAULT '*',
      rule TEXT NOT NULL DEFAULT '*', reason TEXT NOT NULL, created_by TEXT, created_at REAL, enabled INTEGER NOT NULL DEFAULT 1);
    ALTER TABLE alerts ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0;
    """,
    # v-next: who opened the connection, and the evidence for it
    """
    ALTER TABLE alerts ADD COLUMN direction TEXT;
    ALTER TABLE alerts ADD COLUMN direction_verified INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE alerts ADD COLUMN direction_basis TEXT;
    """,
    # multiple firewalls: alerts and block requests belong to a site
    """
    ALTER TABLE alerts ADD COLUMN site TEXT;
    ALTER TABLE blocks ADD COLUMN site TEXT;
    """,
    # auto-response: automatic blocks expire; every decision (block, dry run, skip) is logged with its evidence
    """
    ALTER TABLE blocks ADD COLUMN auto INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE blocks ADD COLUMN trigger TEXT;
    ALTER TABLE blocks ADD COLUMN expires_at REAL;
    CREATE TABLE response_log (
      id INTEGER PRIMARY KEY, ts REAL NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL, trigger TEXT NOT NULL,
      decision TEXT NOT NULL, reason TEXT NOT NULL, evidence TEXT, block_id INTEGER, alert_id INTEGER);
    CREATE INDEX response_log_ts ON response_log(ts);
    CREATE INDEX response_log_addr ON response_log(address, trigger);
    """,
    # v6 (1.40): persistent device identity. Address ownership is time-stamped evidence per site (IP, MAC, hostname,
    # DHCP lease); devices survive IP changes; merges/splits are reversible and audited (identity.py)
    """
    CREATE TABLE identities (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, name TEXT, basis TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
      merged_into INTEGER, created_at REAL NOT NULL, updated_at REAL NOT NULL, note TEXT);
    CREATE TABLE identity_evidence (
      id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
      first_seen REAL NOT NULL, last_seen REAL NOT NULL, source TEXT NOT NULL, inferred INTEGER NOT NULL DEFAULT 0,
      original_identity INTEGER, detail TEXT);
    CREATE INDEX identity_ev_lookup ON identity_evidence(site, kind, value, first_seen);
    CREATE INDEX identity_ev_owner ON identity_evidence(identity_id);
    CREATE TABLE identity_suggestions (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, kind TEXT NOT NULL, a INTEGER NOT NULL, b INTEGER, detail TEXT,
      status TEXT NOT NULL DEFAULT 'open', created_at REAL NOT NULL, decided_by TEXT, decided_at REAL);
    CREATE UNIQUE INDEX identity_sugg_once ON identity_suggestions(site, kind, a, b);
    CREATE TABLE identity_events (
      id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, ts REAL NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
    CREATE INDEX identity_events_id ON identity_events(identity_id, ts);
    ALTER TABLE alerts ADD COLUMN identity_id INTEGER;
    """,
    # v7 (1.43): incidents group related findings (with the reason for each link); findings stay as they are
    """
    CREATE TABLE incidents (
      id INTEGER PRIMARY KEY, site TEXT, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', severity TEXT NOT NULL,
      assignee TEXT, resolution TEXT, resolution_note TEXT, identity_id INTEGER, asset TEXT,
      anchor TEXT NOT NULL DEFAULT 'manual', peer TEXT, started_at REAL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, created_at REAL NOT NULL, created_by TEXT NOT NULL,
      updated_at REAL NOT NULL, resolved_at REAL);
    CREATE INDEX incidents_status ON incidents(status, last_seen);
    CREATE TABLE incident_alerts (
      incident_id INTEGER NOT NULL, alert_id INTEGER NOT NULL, added_at REAL NOT NULL, added_by TEXT NOT NULL,
      reason TEXT, removed INTEGER NOT NULL DEFAULT 0);
    CREATE UNIQUE INDEX incident_alerts_one ON incident_alerts(alert_id, incident_id);
    CREATE INDEX incident_alerts_inc ON incident_alerts(incident_id);
    CREATE TABLE incident_events (
      id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, ts REAL NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
    CREATE INDEX incident_events_id ON incident_events(incident_id, ts);
    """,
    # v8 (1.44): precise exceptions (destination, service, schedule, firewall) with hit counts (baselines.py)
    """
    ALTER TABLE exceptions ADD COLUMN peer TEXT NOT NULL DEFAULT '*';
    ALTER TABLE exceptions ADD COLUMN service TEXT NOT NULL DEFAULT '*';
    ALTER TABLE exceptions ADD COLUMN schedule TEXT;
    ALTER TABLE exceptions ADD COLUMN site TEXT;
    ALTER TABLE exceptions ADD COLUMN hits INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE exceptions ADD COLUMN last_hit REAL;
    """,
    # v9 (1.45): historical threat hunting: indicator lists (manual or HTTPS feed), hunt runs, matches (hunt.py)
    """
    CREATE TABLE indicator_lists (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, url TEXT, source TEXT NOT NULL, confidence TEXT NOT NULL,
      refresh_hours INTEGER NOT NULL DEFAULT 24, enabled INTEGER NOT NULL DEFAULT 1, last_fetch REAL, last_status TEXT,
      created_by TEXT NOT NULL, created_at REAL NOT NULL);
    CREATE TABLE indicators (
      id INTEGER PRIMARY KEY, list_id INTEGER NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, confidence TEXT,
      published REAL, known_since REAL NOT NULL, valid_until REAL, note TEXT, active INTEGER NOT NULL DEFAULT 1);
    CREATE UNIQUE INDEX indicators_once ON indicators(list_id, type, value);
    CREATE INDEX indicators_value ON indicators(type, value);
    CREATE TABLE hunt_runs (
      id INTEGER PRIMARY KEY, created_by TEXT NOT NULL, created_at REAL NOT NULL, status TEXT NOT NULL, spec TEXT NOT NULL,
      progress TEXT, summary TEXT, error TEXT, finished_at REAL);
    CREATE TABLE hunt_matches (
      id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, ind_type TEXT NOT NULL, ind_value TEXT NOT NULL, matched TEXT NOT NULL,
      source TEXT NOT NULL, site TEXT, device TEXT, identity_id INTEGER, first REAL, last REAL, events INTEGER, bytes INTEGER,
      direction TEXT, detail TEXT);
    CREATE INDEX hunt_matches_run ON hunt_matches(run_id);
    """,
    # v10 (1.46): segmentation monitoring: address groups and expected communication between them (segments.py)
    """
    CREATE TABLE seg_groups (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, name TEXT NOT NULL, cidrs TEXT NOT NULL, sensitivity TEXT NOT NULL DEFAULT 'normal',
      note TEXT, created_by TEXT NOT NULL, created_at REAL NOT NULL);
    CREATE UNIQUE INDEX seg_groups_name ON seg_groups(site, name);
    CREATE TABLE seg_policies (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, src INTEGER NOT NULL, dst INTEGER NOT NULL, expect TEXT NOT NULL, services TEXT NOT NULL DEFAULT '*',
      schedule TEXT, note TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at REAL NOT NULL);
    """,
    # v11 (1.47): applications (groups of devices) and their dependencies, observed vs confirmed by people (apps.py)
    """
    CREATE TABLE apps (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, name TEXT NOT NULL, note TEXT, owner TEXT, critical INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL, created_at REAL NOT NULL);
    CREATE UNIQUE INDEX apps_name ON apps(site, name);
    CREATE TABLE app_members (
      app_id INTEGER NOT NULL, ip TEXT NOT NULL, identity_id INTEGER, role TEXT, added_by TEXT NOT NULL, added_at REAL NOT NULL);
    CREATE UNIQUE INDEX app_members_once ON app_members(app_id, ip);
    CREATE TABLE app_deps (
      id INTEGER PRIMARY KEY, app_id INTEGER NOT NULL, dkey TEXT NOT NULL, status TEXT NOT NULL, note TEXT, by TEXT NOT NULL, ts REAL NOT NULL,
      first_seen REAL, last_seen REAL);
    CREATE UNIQUE INDEX app_deps_once ON app_deps(app_id, dkey);
    """,
    # v12 (1.48): WAN / VPN quality probes run from the netmon server, and their results (quality.py)
    """
    CREATE TABLE probes (
      id INTEGER PRIMARY KEY, site TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
      interval_s INTEGER NOT NULL DEFAULT 60, count INTEGER NOT NULL DEFAULT 5, timeout_s REAL NOT NULL DEFAULT 2, query TEXT,
      enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at REAL NOT NULL);
    CREATE TABLE probe_results (
      probe_id INTEGER NOT NULL, ts REAL NOT NULL, ok INTEGER NOT NULL, rtt_ms REAL, loss REAL, jitter_ms REAL, detail TEXT);
    CREATE INDEX probe_results_t ON probe_results(probe_id, ts);
    """,
    # v13 (1.49): saved searches, optionally proposed as scheduled detections and reviewed by an admin (nlsearch.py)
    """
    CREATE TABLE saved_searches (
      id INTEGER PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, question TEXT, spec TEXT NOT NULL, shared INTEGER NOT NULL DEFAULT 0,
      created_at REAL NOT NULL, last_run REAL,
      detect TEXT NOT NULL DEFAULT 'none', detect_interval_s INTEGER, detect_threshold INTEGER, detect_severity TEXT,
      proposed_by TEXT, proposed_at REAL, reviewed_by TEXT, reviewed_at REAL, review_note TEXT, last_detect REAL);
    """,
    # v14 (1.80): abuse list: external addresses that repeatedly probed or attacked, and admin overrides (abuse.py)
    """
    CREATE TABLE abuse_ips (
      address TEXT NOT NULL, site TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, reasons TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0, ports INTEGER NOT NULL DEFAULT 0, sample_ports TEXT NOT NULL DEFAULT '[]',
      peak_attempts INTEGER NOT NULL DEFAULT 0, findings TEXT NOT NULL DEFAULT '[]', two_way INTEGER NOT NULL DEFAULT 0,
      added_at REAL NOT NULL, evidence TEXT NOT NULL DEFAULT '[]', updated_at REAL NOT NULL, PRIMARY KEY (address, site));
    CREATE INDEX abuse_ips_last ON abuse_ips(last_seen);
    CREATE TABLE abuse_overrides (
      target TEXT PRIMARY KEY, action TEXT NOT NULL CHECK (action IN ('exclude', 'include')), note TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL, created_at REAL NOT NULL);
    """,
]


def SITE_FIRST() -> str:
    try:
        with open(CONFIG_PATH) as f:
            return (yaml.safe_load(f).get("sites") or [{"id": "site1"}])[0]["id"]
    except OSError:
        return "site1"


def db_connect(path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # site_ok(site): is this firewall visible to the current request's user (netmon.access)? Always true outside
    # requests and for unrestricted users; NULL sites only for unrestricted users.
    from .access import can_site, restricted
    conn.create_function("site_ok", 1, lambda sid: 1 if (not restricted() if sid is None else can_site(sid)) else 0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    ver = conn.execute("PRAGMA user_version").fetchone()[0]
    for i, ddl in enumerate(SCHEMA[ver:], start=ver + 1):
        conn.executescript(ddl)
        conn.execute(f"PRAGMA user_version={i}")
        if "ADD COLUMN site" in ddl:  # existing rows came from the only (first) site
            first = SITE_FIRST()
            conn.execute("UPDATE alerts SET site=?, key=?||'|'||key WHERE site IS NULL", (first, first))
            conn.execute("UPDATE blocks SET site=? WHERE site IS NULL", (first,))
    conn.commit()
    return conn


class ThreadLocalDB:
    """One SQLite connection per thread (sqlite3 connections must not be used concurrently)."""

    def __init__(self, path: str = DB_PATH):
        self._path, self._local = path, threading.local()
        db_connect(path).close()  # run migrations once

    def _c(self):
        c = getattr(self._local, "c", None)
        if c is None:
            c = self._local.c = db_connect(self._path)
        return c

    def __getattr__(self, name):
        return getattr(self._c(), name)


def audit(conn, user: str, action: str, detail) -> None:
    conn.execute("INSERT INTO audit(ts,user,action,detail) VALUES (?,?,?,?)",
                 (time.time(), user, action, json.dumps(detail, default=str)))
    conn.commit()


def set_state(conn, k: str, v) -> None:
    conn.execute("INSERT INTO state(k,v,ts) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, ts=excluded.ts",
                 (k, json.dumps(v, default=str), time.time()))
    conn.commit()


def safe_set_state(conn, k: str, v) -> bool:
    """set_state for error paths: never raises. When the database itself is the problem ("database is locked" during a
    storage stall), the error report must not be what kills the loop that is reporting it."""
    try:
        set_state(conn, k, v)
        return True
    except Exception as ex:
        print(f"state {k} not saved: {str(ex)[:200]}", flush=True)
        return False


LOOPS: dict = {}   # name -> {"started", "restarts", "last_error", "last_error_ts"} for every supervise()d thread


def supervise(name: str, target, *args, backoff=(5, 300), healthy_after=600, **kw) -> threading.Thread:
    """Run target(*args, **kw) in a daemon thread and start it again whenever it raises or returns.

    Background loops (detector, ingest, health, ...) catch their own errors, but anything that escapes (for example a
    failing error-state write while the disk stalls) used to end the thread for good. The wait before a restart
    doubles from backoff[0] up to backoff[1] seconds, and drops back to backoff[0] once a run lasted healthy_after
    seconds. Restarts are logged and counted in LOOPS (shown by /netmon/healthz)."""
    info = LOOPS.setdefault(name, {"started": time.time(), "restarts": 0, "last_error": None, "last_error_ts": None})

    def run():
        delay = backoff[0]
        while True:
            t0 = time.time()
            try:
                target(*args, **kw)
                err = "returned"
            except Exception as ex:
                err = f"{type(ex).__name__}: {str(ex)[:200]}"
            if time.time() - t0 >= healthy_after:
                delay = backoff[0]
            info.update(restarts=info["restarts"] + 1, last_error=err, last_error_ts=time.time())
            print(f"background loop {name} stopped ({err}); restarting in {delay:g} s", flush=True)
            time.sleep(delay)
            delay = min(delay * 2, backoff[1])

    t = threading.Thread(target=run, daemon=True, name=name)
    t.start()
    return t


def get_setting(conn, k: str, default=None):
    r = conn.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return json.loads(r["v"]) if r else default


EXPECTED_KEY = "expected:db"


def expected_devices(conn, now=None):
    """Devices whose traffic is known and legitimate (e.g. crawlers): {target: {reason, owner, by, ts, expires_at}}.
    Expired entries are left out. Targets are IPs or CIDRs, internal or external."""
    now = now or time.time()
    return {k: v for k, v in (get_setting(conn, EXPECTED_KEY, {}) or {}).items() if not v.get("expires_at") or v["expires_at"] > now}


def expected_match(entries, ip):
    """The expected-device target covering ip, or None."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    for t in entries:
        try:
            if a in ipaddress.ip_network(t, strict=False):
                return t
        except ValueError:
            continue
    return None


def put_setting(conn, k: str, v, user: str):
    conn.execute("INSERT INTO settings(k,v,updated_by,ts) VALUES(?,?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, "
                 "updated_by=excluded.updated_by, ts=excluded.ts", (k, json.dumps(v), user, time.time()))
    conn.commit()


def apply_overrides(cfg, conn):
    """Merge UI overrides into cfg.raw in place (keeps the config.yaml baseline in cfg._base)."""
    import copy
    if hasattr(cfg, "_sites_yaml"):
        apply_sites(cfg, conn)
        apply_assets(cfg, conn)
    if not hasattr(cfg, "_base"):
        cfg._base = copy.deepcopy({k: cfg.raw[k] for k in ("detector", "rules")})
    for sect in ("detector", "rules"):
        merged = copy.deepcopy(cfg._base[sect])
        for k, v in (get_setting(conn, f"override:{sect}", {}) or {}).items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k].update(v)
            else:
                merged[k] = v
        cfg.raw[sect] = merged


def effective(cfg, conn):
    """config.yaml merged with UI overrides for detector/rules (overrides win)."""
    import copy
    raw = copy.deepcopy(cfg.raw)
    for sect in ("detector", "rules"):
        ov = get_setting(conn, f"override:{sect}", {}) or {}
        for k, v in ov.items():
            if isinstance(v, dict) and isinstance(raw[sect].get(k), dict):
                raw[sect][k].update(v)
            else:
                raw[sect][k] = v
    return raw


def get_state(conn, k: str, default=None):
    r = conn.execute("SELECT v, ts FROM state WHERE k=?", (k,)).fetchone()
    return (json.loads(r["v"]), r["ts"]) if r else (default, None)
