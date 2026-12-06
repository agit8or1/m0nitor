"""Several LAN interfaces per firewall (physical, VLAN, bridge): config model, flow predicates, settings form,
firewall-log rules and the explanations shown when traffic leaves on an interface that is not listed (synthetic data)."""
import re

import pytest

from netmon.core import apply_sites, expand_flow_sql, flow_predicates, lan_ifs, normalize_site, put_setting


def test_lan_ifs_legacy_and_list():
    assert lan_ifs({"lan_if": "igb1"}) == ["igb1"]
    assert lan_ifs({"lan_if": ""}) == []
    assert lan_ifs({"lan_if": "igb1", "lan_ifs": ["vmx5", " vmx8 ", "vmx5", ""]}) == ["vmx5", "vmx8"]


def test_normalize_keeps_primary_in_step(cfg):
    s = normalize_site({"id": "a", "exporter": "e", "wan_if": "vmx3", "lan_if": "vmx5"}, cfg.raw, False)
    assert s["lan_ifs"] == ["vmx5"] and s["lan_if"] == "vmx5"     # existing single-LAN sites need no change
    s = normalize_site({"id": "a", "exporter": "e", "wan_if": "vmx3", "lan_ifs": ["vmx8", "vmx1_vlan5"]}, cfg.raw, False)
    assert s["lan_if"] == "vmx8"


def test_single_lan_predicate_unchanged(cfg):
    m, p = flow_predicates(cfg, cfg.sites)
    assert "OutIfName = {fd_rl0:String}" in m["TOLAN"] and "IN (" not in m["TOLAN"]


def test_tolan_covers_every_lan_interface(cfg, conn):
    site = {**cfg.sites[0], "lan_ifs": ["vmx5", "vmx8", "vmx1_vlan5"]}
    put_setting(conn, "sites:db", [site], "t")
    apply_sites(cfg, conn)
    m, p = flow_predicates(cfg, cfg.sites)
    assert "OutIfName IN ({fd_rl0:String}, {fd_rl0_1:String}, {fd_rl0_2:String})" in m["TOLAN"]
    assert (p["fd_rl0"], p["fd_rl0_1"], p["fd_rl0_2"]) == ("vmx5", "vmx8", "vmx1_vlan5")
    assert p["fd_lan"] == [(site["exporter"], n) for n in ("vmx5", "vmx8", "vmx1_vlan5")]
    # INB (the WAN accounting boundary) does not depend on the LAN list: each flow is counted once
    assert "OutIfName" not in m["INB"] and not any("has(" in v for v in m.values())
    # every placeholder in the expanded SQL has a parameter
    sql = expand_flow_sql("SELECT 1 FROM flows WHERE INB AND TOLAN", m)
    assert set(re.findall(r"\{(\w+):", sql)) <= set(p)


def _form(**kw):
    return {"vendor": "opnsense", "sid": "dc3", "name": "DC3", "exporter_ip": "10.31.0.1", "wan_if": "vmx3", "wan_idx": "4",
            "lan_ifs": "vmx5 7 Main LAN\nvmx8 10 Home automation\n\nvmx1_vlan5 17\nvmx1_vlan6", **kw}


def test_form_saves_several_lan_interfaces():
    from netmon import admin
    s = admin.build_site(_form())
    assert s["lan_ifs"] == ["vmx5", "vmx8", "vmx1_vlan5", "vmx1_vlan6"] and s["lan_if"] == "vmx5"
    assert s["ifindexes"]["4"]["name"] == "vmx3" and s["ifindexes"]["7"]["description"] == "Main LAN"
    assert s["ifindexes"]["10"] == {"name": "vmx8", "description": "Home automation", "speed": 0}
    assert s["ifindexes"]["17"]["name"] == "vmx1_vlan5" and "vmx1_vlan6" not in {v["name"] for v in s["ifindexes"].values()}
    # the form shows the list back the way it was entered
    assert admin.lan_lines(s).splitlines() == ["vmx5 7 Main LAN", "vmx8 10 Home automation", "vmx1_vlan5 17 vmx1_vlan5", "vmx1_vlan6"]


def test_edit_drops_removed_lan_ifindexes():
    from netmon import admin
    prev = admin.build_site(_form())
    s = admin.build_site(_form(lan_ifs="vmx5 7\nvmx1_vlan5 17"), prev)
    assert {v["name"] for v in s["ifindexes"].values()} == {"vmx3", "vmx5", "vmx1_vlan5"}


def test_pre_168_single_lan_form_still_accepted():
    from netmon import admin
    s = admin.build_site({k: v for k, v in _form(lan_if="igb1", lan_idx="2").items() if k != "lan_ifs"})
    assert s["lan_ifs"] == ["igb1"] and s["ifindexes"]["2"]["description"] == "LAN"


@pytest.mark.parametrize("lans, msg", [
    ("", "LAN interface name"),
    ("vmx5", "ifIndex"),                       # the main LAN still needs its ifindex on OPNsense
    ("vmx5 7\nvmx3 9", "WAN interface"),
    ("vmx5 7\nvmx5 8", "twice"),
    ("vmx5 7\nvmx8 7", "used twice"),
    ("vmx5 7\nvmx8; rm 9", "line 2"),
    ("vmx5 99999", "1-65535"),
])
def test_lan_list_validation(lans, msg):
    from netmon import admin
    with pytest.raises(ValueError, match=msg):
        admin.build_site(_form(lan_ifs=lans))


def test_capture_vendor_ignores_lan_list():
    from netmon import admin
    s = admin.build_site(_form(vendor="pfsense", internal_nets="10.31.0.0/24", wan_idx=""))
    assert s["lan_ifs"] == [] and s["lan_if"] == ""


class CH:
    def __init__(self, rows):
        self.rows, self.sql, self.params = rows, [], []

    def query(self, sql, params=None):
        self.sql.append(sql)
        self.params.append(params or {})
        return self.rows


def test_lan_candidates_mark_configured():
    from netmon import admin
    site = {"flow_mode": "routed", "exporter": "fw-a", "wan_if": "vmx3", "lan_ifs": ["vmx5"]}
    ch = CH([{"name": "vmx8", "flows": 73512, "hosts": 3}, {"name": "vmx5", "flows": 10, "hosts": 1},
             {"name": "bad name;", "flows": 1, "hosts": 1}])
    got = admin.lan_candidates(ch, site)
    assert [(x["name"], x["configured"]) for x in got] == [("vmx8", False), ("vmx5", True)]
    assert "InIfName = {wan:String}" in ch.sql[0] and ch.params[0]["wan"] == "vmx3"
    assert admin.lan_candidates(ch, {**site, "flow_mode": "capture"}) == []


def test_lan_side_firewall_blocks_use_every_lan(cfg, conn):
    from netmon.detect import Detector
    site = {**cfg.sites[0], "lan_ifs": ["vmx5", "vmx8"]}
    put_setting(conn, "sites:db", [site], "t")
    apply_sites(cfg, conn)
    ch = CH([])
    det = Detector(cfg, ch, conn)
    det.site = cfg.sites[0]
    det.rule_fw_blocks(10_000)
    blk = [(s, p) for s, p in zip(ch.sql, ch.params) if "has({lans:Array(String)}, iface)" in s]
    assert blk and blk[0][1]["lans"] == ["vmx5", "vmx8"]


def test_firewall_params_list_every_lan(cfg, conn):
    from netmon import admin
    site = {**cfg.sites[0], "lan_ifs": ["vmx5", "vmx8"]}
    put_setting(conn, "sites:db", [site], "t")
    apply_sites(cfg, conn)

    class Sc:
        sites, start, end = cfg.sites, 0, 1
    assert admin.fw_params(Sc)["flan"] == [(site["id"], "vmx5"), (site["id"], "vmx8")]


def test_empty_connections_explain_unlisted_interface(cfg):
    from netmon.dash import Dash
    ch = CH([{"exp": cfg.sites[0]["exporter"], "i": "vmx8", "n": 73512}])
    d = Dash(cfg, ch)
    sc = d.scope(host="10.40.0.100", range_key="24h")
    why = d.lan_gap(sc)
    assert "vmx8" in why and "73,512 flows" in why and "LAN interfaces" in why
    assert "NOT (" in ch.sql[0] and ch.params[0]["host"] == "10.40.0.100"
    assert Dash(cfg, CH([])).lan_gap(sc) == ""
