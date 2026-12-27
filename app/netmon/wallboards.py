"""Wallboards: selectable, editable dashboards for NOC screens (kiosk mode, auto-refresh, rotation)."""
import json
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .core import audit, get_state, set_state
from .dash import PRESETS
from . import access
from .web import need_all_sites, ASSET_V, ROLES, app, cfg, check_csrf, conn, csrf_token, e, page, user_of, SECURITY_HEADERS

# Per-type options. kind: select (choices: [(value, label)]), bool, int (lo, hi), text (max), textarea (max).
LIMIT = {"k": "limit", "label": "Rows", "kind": "int", "lo": 3, "hi": 25, "default": 8}
DIR = {"k": "dir", "label": "Direction", "kind": "select", "default": "both",
       "choices": [("both", "Both"), ("in", "Inbound only"), ("out", "Outbound only")]}
SHADE = {"k": "shade", "label": "Country shading", "kind": "select", "default": "bytes",
         "choices": [("bytes", "Volume"), ("flows", "Flow records"), ("alerts", "Security findings")]}
FLOW_OPTS = [
    DIR, SHADE,
    {"k": "arcs", "label": "Countries with arcs", "kind": "int", "lo": 3, "hi": 60, "default": 24},
    {"k": "particles", "label": "Animated traffic particles", "kind": "bool", "default": True},
    {"k": "labels", "label": "Country labels with volume", "kind": "bool", "default": True},
    {"k": "regions", "label": "Regions of the site's own country", "kind": "bool", "default": True},
    {"k": "blocks", "label": "Firewall-blocked sources (needs firewall logs)", "kind": "bool", "default": True},
    {"k": "stats", "label": "Totals panel", "kind": "bool", "default": True},
    {"k": "leaders", "label": "Top countries panel", "kind": "bool", "default": True},
    {"k": "legend", "label": "Legend", "kind": "bool", "default": True},
]

# type -> (label, category, default w (of 12), default h (rows), description, options)
WIDGETS = {
    "kpi_in": ("Inbound bandwidth", "Numbers", 3, 1, "Current WAN inbound (counters) with window average", []),
    "kpi_out": ("Outbound bandwidth", "Numbers", 3, 1, "Current WAN outbound (counters) with window average", []),
    "kpi_volume": ("Transferred", "Numbers", 3, 1, "Downloaded / uploaded volume in the window", []),
    "kpi_servers": ("Internal devices observed", "Numbers", 3, 1, "Internal devices receiving Internet traffic", []),
    "kpi_peers": ("Remote addresses", "Numbers", 3, 1, "Distinct Internet addresses in the window", []),
    "kpi_countries": ("Countries", "Numbers", 3, 1, "Countries with traffic in the window", []),
    "kpi_flows": ("Flow records", "Numbers", 3, 1, "Flow records received in the window", []),
    "kpi_capacity": ("WAN capacity peak use", "Numbers", 3, 1, "Busiest firewall's current share of contracted capacity", []),
    "kpi_alerts": ("Open security alerts", "Numbers", 3, 1, "By severity", []),
    "kpi_health": ("Collection health", "Numbers", 3, 1, "Flow freshness, counters, logs, IDS", []),
    "kpi_fw": ("Firewall blocks", "Numbers", 3, 1, "Blocked events (needs firewall logs)", []),
    "kpi_ids": ("IDS alerts", "Numbers", 3, 1, "Suricata alerts (needs IDS)", []),
    "flowmap": ("World traffic flow map (large)", "Maps", 12, 6,
                "Wall-sized map: animated flows to every busy country, labels, totals and top countries", FLOW_OPTS),
    "map": ("World traffic map", "Maps", 8, 3, "The overview map: arcs and shading by country", [DIR, SHADE]),
    "bandwidth": ("WAN bandwidth chart", "Charts", 12, 2, "Inbound/outbound over the window", []),
    "fw_timeline": ("Firewall decisions over time", "Charts", 6, 2, "Blocked and logged-pass events (needs firewall logs)", []),
    "capacity": ("WAN capacity in use", "Charts", 4, 2, "Download/upload meters against contracted capacity, per firewall", []),
    "security": ("Security activity", "Security", 4, 3, "Prioritized open findings", [LIMIT]),
    "fw_sources": ("Top blocked sources", "Security", 4, 2, "From firewall logs", [LIMIT]),
    "fw_ports": ("Top blocked ports", "Security", 4, 2, "From firewall logs", [LIMIT]),
    "fw_lan": ("Internal hosts blocked", "Security", 4, 2, "Internal devices whose outbound traffic was blocked", [LIMIT]),
    "blocked_countries": ("Blocked countries", "Security", 4, 2, "Logged firewall blocks by source country", [LIMIT]),
    "ids_sigs": ("IDS signatures", "Security", 4, 2, "From Suricata alerts", [LIMIT]),
    "ids_recent": ("Recent IDS alerts", "Security", 6, 2, "Latest Suricata alerts", [LIMIT]),
    "top_servers": ("Top servers", "Traffic", 3, 2, "By transfer", [LIMIT]),
    "top_orgs": ("Top organizations", "Traffic", 3, 2, "Remote networks (ASN)", [LIMIT]),
    "top_countries": ("Top countries", "Traffic", 3, 2, "By volume", [LIMIT]),
    "top_services": ("Top services", "Traffic", 3, 2, "Exposed (inventory) and used (port guess)", [LIMIT]),
    "top_used": ("Services used", "Traffic", 3, 2, "Internet services internal devices use (port guess)", [LIMIT]),
    "recent": ("Recent connections", "Traffic", 12, 2, "Latest observed conversations", [LIMIT]),
    "clock": ("Clock & site", "Other", 3, 1, "Local time, time zone and site", [
        {"k": "zone", "label": "Time zone (IANA name, blank = this screen's)", "kind": "text", "max": 40, "default": ""},
        {"k": "seconds", "label": "Show seconds", "kind": "bool", "default": False}]),
    "text": ("Text / note", "Other", 3, 1, "Your own heading, note or instructions", [
        {"k": "text", "label": "Text", "kind": "textarea", "max": 1000, "default": ""},
        {"k": "size", "label": "Size", "kind": "select", "default": "m", "choices": [("s", "Small"), ("m", "Medium"), ("l", "Large"), ("xl", "Huge")]},
        {"k": "align", "label": "Alignment", "kind": "select", "default": "left", "choices": [("left", "Left"), ("center", "Centre")]}]),
}
CATEGORIES = ("Numbers", "Maps", "Charts", "Security", "Traffic", "Other")
MAX_W, MAX_H, MAX_TILES = 12, 8, 40
ASPECTS = ("16/9", "21/9", "16/10", "4/3", "9/16")   # the screen shape a board is designed on (editor preview only)

TEMPLATES = {
    "NOC overview": {"range": "15m", "refresh": 30, "widgets": [
        {"type": t} for t in ("kpi_in", "kpi_out", "kpi_alerts", "kpi_health", "map", "security", "bandwidth",
                              "top_servers", "top_orgs", "top_countries", "top_services")]},
    "Security operations": {"range": "1h", "refresh": 60, "widgets": [
        {"type": t} for t in ("kpi_alerts", "kpi_fw", "kpi_ids", "clock", "security", "fw_sources", "ids_sigs", "map", "recent")]},
    "World traffic flows": {"range": "15m", "refresh": 30, "theme": "dark", "widgets": [
        {"type": "flowmap", "w": 12, "h": 7, "bare": True},
        {"type": "kpi_in"}, {"type": "kpi_out"}, {"type": "kpi_countries"}, {"type": "kpi_alerts"}]},
    "Firewall activity": {"range": "1h", "refresh": 60, "widgets": [
        {"type": "kpi_fw"}, {"type": "kpi_ids"}, {"type": "kpi_alerts"}, {"type": "clock"},
        {"type": "fw_timeline", "w": 8}, {"type": "blocked_countries"}, {"type": "fw_sources"}, {"type": "fw_ports"},
        {"type": "fw_lan"}, {"type": "ids_recent", "w": 12}]},
}
# Templates installed as boards: all of them on a fresh install; ones added in later versions once (a deleted board
# stays deleted).
SEEDED_KEY = "wallboards:seeded"


def _seed():
    conn.executescript("""CREATE TABLE IF NOT EXISTS wallboards (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, layout TEXT NOT NULL, created_by TEXT, updated_by TEXT, updated_at REAL)""")
    seeded, _ = get_state(conn, SEEDED_KEY, None)
    if seeded is None:   # before v1.71 every existing install got the first two templates
        seeded = [] if not conn.execute("SELECT count(*) FROM wallboards").fetchone()[0] else ["NOC overview", "Security operations"]
    todo = [n for n in TEMPLATES if n not in seeded]
    for n in todo:
        conn.execute("INSERT INTO wallboards(name,layout,created_by,updated_at) VALUES (?,?,?,?)",
                     (n, json.dumps(clean_layout(TEMPLATES[n])), "system", time.time()))
    conn.commit()
    if todo or not get_state(conn, SEEDED_KEY, None)[0]:
        set_state(conn, SEEDED_KEY, sorted(set(seeded) | set(todo)))


def _int(v, lo, hi, d):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return d


def clean_opts(t, raw):
    """Only the options the tile type defines, each coerced to its kind and bounds."""
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for o in WIDGETS[t][5]:
        k, v = o["k"], raw.get(o["k"], o["default"])
        if o["kind"] == "select":
            out[k] = v if v in {c[0] for c in o["choices"]} else o["default"]
        elif o["kind"] == "bool":
            out[k] = bool(v) if isinstance(v, (bool, int)) else str(v).lower() in ("1", "true", "on", "yes")
        elif o["kind"] == "int":
            out[k] = _int(v, o["lo"], o["hi"], o["default"])
        else:
            out[k] = str(v if v is not None else "")[:o["max"]]
    return out


def clean_layout(raw, boards=None):
    """Validate a layout from the editor or an import: known widget types, bounded sizes, whitelisted range/site/theme,
    per-type options only. `boards` = ids a rotation may point to (None: not checked here)."""
    if not isinstance(raw, dict):
        raise HTTPException(400, "bad layout")
    sites = {s["id"] for s in cfg["sites"]}
    out = {"range": raw.get("range") if raw.get("range") in PRESETS else "15m",
           "site": raw.get("site") if raw.get("site") in sites | {"all"} else "all",
           "refresh": _int(raw.get("refresh") or 30, 10, 600, 30),
           "theme": raw.get("theme") if raw.get("theme") in ("auto", "light", "dark") else "auto",
           "scale": _int(raw.get("scale") or 100, 70, 200, 100),
           "dense": bool(raw.get("dense")),
           "aspect": raw.get("aspect") if raw.get("aspect") in ASPECTS else "16/9",
           "next": 0, "next_after": _int(raw.get("next_after") or 60, 10, 3600, 60), "widgets": []}
    nxt = _int(raw.get("next") or 0, 0, 2 ** 31, 0)
    if nxt and (boards is None or nxt in boards):
        out["next"] = nxt
    for w in (raw.get("widgets") or [])[:MAX_TILES]:
        t = w.get("type") if isinstance(w, dict) else None
        if t not in WIDGETS:
            continue
        _, _, dw, dh, _, _ = WIDGETS[t]
        out["widgets"].append({"type": t, "w": _int(w.get("w") or dw, 1, MAX_W, dw), "h": _int(w.get("h") or dh, 1, MAX_H, dh),
                               "title": str(w.get("title") or "")[:60],
                               "range": w.get("range") if w.get("range") in PRESETS else "",
                               "site": w.get("site") if w.get("site") in sites else "",
                               "bare": bool(w.get("bare")), "opts": clean_opts(t, w.get("opts"))})
    return out


def _board_ok(layout_json):
    """A board pinned to a firewall is only for users who can see that firewall; 'all' boards show each viewer's own
    firewalls (their data comes from the scoped APIs)."""
    try:
        site = json.loads(layout_json or "{}").get("site", "all")
    except ValueError:
        return False
    return site in (None, "", "all") or access.can_site(site)


def _board_ids():
    return {x["id"] for x in conn.execute("SELECT id FROM wallboards")}


def board(bid):
    b = conn.execute("SELECT * FROM wallboards WHERE id=?", (bid,)).fetchone()
    if not b or not _board_ok(b["layout"]):
        raise HTTPException(404)
    return b, clean_layout(json.loads(b["layout"]))   # older layouts gain the newer fields' defaults


def catalog():
    return {k: {"label": v[0], "cat": v[1], "w": v[2], "h": v[3], "desc": v[4],
                "opts": [{**o, "choices": [list(c) for c in o.get("choices", [])]} for o in v[5]]} for k, v in WIDGETS.items()}


def _insert(name, lay, u):
    cur = conn.execute("INSERT INTO wallboards(name,layout,created_by,updated_by,updated_at) VALUES (?,?,?,?,?)",
                       (str(name or "Wallboard")[:60], json.dumps(lay), u, u, time.time()))
    conn.commit()
    return cur.lastrowid


_seed()


@app.get("/netmon/wallboards", response_class=HTMLResponse)
def wallboards_list(req: Request):
    u, r = user_of(req)
    rows = [x for x in conn.execute("SELECT * FROM wallboards ORDER BY name").fetchall() if _board_ok(x["layout"])]
    names = {x["id"]: x["name"] for x in rows}
    editor = ROLES[r] >= 1 and not access.restricted()
    tok = csrf_token(req) if editor else ""
    cards = ""
    for b in rows:
        lay = clean_layout(json.loads(b["layout"]))
        types = ", ".join(WIDGETS[w["type"]][0] for w in lay["widgets"][:6])
        rot = f" · then {e(names.get(lay['next'], 'another board'))} after {lay['next_after']} s" if lay["next"] else ""
        acts = (f"<a class='btn' href='/netmon/wallboards/{b['id']}/edit'>Edit</a> "
                f"<form method=post action='/netmon/wallboards/{b['id']}/copy' class=inline><input type=hidden name=csrf value='{tok}'><button>Duplicate</button></form> "
                f"<a class='btn' href='/netmon/api/wallboards/{b['id']}/export' download>Export</a> "
                + (f"<form method=post action='/netmon/wallboards/{b['id']}/delete' class='inline confirm'><input type=hidden name=csrf value='{tok}'><button>Delete</button></form>"
                   if r == "admin" or b["created_by"] == u else "")) if editor else ""
        cards += f"""<div class="card wbcard"><a class="wbopen" href="/netmon/wallboards/{b['id']}"><h2>{e(b['name'])}</h2>
<p class="muted small">{len(lay['widgets'])} tiles · {e(lay['range'])} · refresh {lay['refresh']} s{rot} · updated {e(time.strftime('%Y-%m-%d %H:%M', time.localtime(b['updated_at'] or 0)))} by {e(b['updated_by'] or b['created_by'])}</p>
<div class="wbthumb" aria-hidden="true">{_thumb(lay)}</div>
<p class="small">{e(types)}{'…' if len(lay['widgets']) > 6 else ''}</p></a>
<div class="row"><a class="btn primary" href="/netmon/wallboards/{b['id']}">Open</a> <a class="btn" href="/netmon/wallboards/{b['id']}?kiosk=1">Kiosk mode</a> {acts}</div></div>"""
    new = (f"""<section class="card"><div class="card-h"><h2>New wallboard</h2></div>
<form method=post action="/netmon/wallboards" class="row"><input type=hidden name=csrf value="{tok}">
<input name=name placeholder="Wallboard name" required maxlength=60> <select name=template><option value="">Empty</option>
{''.join(f'<option>{e(t)}</option>' for t in TEMPLATES)}</select> <button class="primary">Create</button></form></section>
<section class="card"><div class="card-h"><h2>Import a wallboard</h2></div>
<form method=post action="/netmon/wallboards/import" class="stackform" enctype="multipart/form-data"><input type=hidden name=csrf value="{tok}">
<label>Name (blank = the name in the file)<input name=name maxlength=60></label>
<label>Exported wallboard file (.json)<input type=file name=file accept="application/json,.json"></label>
<label>…or paste its JSON<textarea name=json rows=4 maxlength=200000></textarea></label>
<div><button>Import</button></div></form></section>""" if editor else "")
    body = f"""<section class="wbgrid">{cards or '<p class="state empty">No wallboards</p>'}</section>{new}
<p class="note">Kiosk mode hides navigation for wall displays; the session still needs a login (use a viewer account for screens).
A board can hand over to another one after a while (Edit → Rotation), so several boards can cycle on one screen in kiosk mode.</p>"""
    return page(req, "Wallboards", body, "/netmon/wallboards", ("settings.js",), scoped=False)


def _thumb(lay):
    """Miniature of the grid (pure CSS) so boards can be told apart in the list."""
    return "".join(f'<i class="c-{e(WIDGETS[w["type"]][1].lower())}" style="grid-column: span {w["w"]}; grid-row: span {w["h"]}"></i>'
                   for w in lay["widgets"])


@app.post("/netmon/wallboards")
async def wallboard_create(req: Request):
    u = need_all_sites(req, "analyst", "Editing wallboards")
    form = await req.form()
    check_csrf(req, form.get("csrf", ""))
    tpl = TEMPLATES.get(form.get("template", ""), {"range": "15m", "refresh": 30, "widgets": [{"type": "kpi_in"}, {"type": "kpi_out"}]})
    bid = _insert(form.get("name", "Wallboard"), clean_layout(tpl), u)
    audit(conn, u, "wallboard_created", {"id": bid})
    return RedirectResponse(f"/netmon/wallboards/{bid}/edit", 303)


@app.post("/netmon/wallboards/import")
async def wallboard_import(req: Request):
    u = need_all_sites(req, "analyst", "Editing wallboards")
    form = await req.form()
    check_csrf(req, form.get("csrf", ""))
    raw = form.get("json") or ""
    f = form.get("file")
    if f is not None and hasattr(f, "read"):
        data = await f.read(200001)
        if data:
            raw = data.decode("utf-8", "replace")
    if not raw.strip() or len(raw) > 200000:
        raise HTTPException(400, "Choose an exported wallboard file or paste its JSON.")
    try:
        doc = json.loads(raw)
    except ValueError:
        raise HTTPException(400, "That is not valid JSON.")
    if not isinstance(doc, dict):
        raise HTTPException(400, "bad layout")
    lay = clean_layout(doc.get("layout", doc), _board_ids())
    if not lay["widgets"]:
        raise HTTPException(400, "The file has no tiles this version knows.")
    bid = _insert(form.get("name") or doc.get("name") or "Imported wallboard", lay, u)
    audit(conn, u, "wallboard_imported", {"id": bid, "tiles": len(lay["widgets"])})
    return RedirectResponse(f"/netmon/wallboards/{bid}/edit", 303)


@app.post("/netmon/wallboards/{bid}/{action}")
async def wallboard_action(req: Request, bid: int, action: str):
    u = need_all_sites(req, "analyst", "Editing wallboards")
    form = await req.form()
    check_csrf(req, form.get("csrf", ""))
    b, lay = board(bid)
    if action == "copy":
        nid = _insert(f"{b['name']} (copy)", lay, u)
        audit(conn, u, "wallboard_copied", {"from": bid, "id": nid})
        return RedirectResponse(f"/netmon/wallboards/{nid}/edit", 303)
    if action == "delete":
        _, r = user_of(req)
        if r != "admin" and b["created_by"] != u:
            raise HTTPException(403)
        conn.execute("DELETE FROM wallboards WHERE id=?", (bid,))
        conn.commit()
        audit(conn, u, "wallboard_deleted", {"id": bid, "name": b["name"]})
        return RedirectResponse("/netmon/wallboards", 303)
    raise HTTPException(404)


@app.get("/netmon/api/wallboards/{bid}")
def wallboard_get(req: Request, bid: int):
    user_of(req)
    b, lay = board(bid)
    return {"ok": True, "id": bid, "name": b["name"], "layout": lay, "catalog": catalog(), "categories": CATEGORIES,
            "ranges": list(PRESETS), "max": {"w": MAX_W, "h": MAX_H, "tiles": MAX_TILES},
            "boards": [{"id": x["id"], "name": x["name"]} for x in conn.execute("SELECT id, name, layout FROM wallboards ORDER BY name")
                       if _board_ok(x["layout"])],
            "sites": [{"id": s["id"], "name": s["name"]} for s in cfg["sites"] if access.can_site(s["id"])]}


@app.get("/netmon/api/wallboards/{bid}/export")
def wallboard_export(req: Request, bid: int):
    user_of(req)
    b, lay = board(bid)
    fn = "".join(c if c.isalnum() else "-" for c in b["name"]).strip("-").lower() or "wallboard"
    body = json.dumps({"m0nitor_wallboard": 1, "name": b["name"], "layout": lay}, indent=2)
    return Response(body, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{fn}.json"'})


@app.post("/netmon/api/wallboards/{bid}")
async def wallboard_save(req: Request, bid: int):
    u = need_all_sites(req, "analyst", "Editing wallboards")
    check_csrf(req, req.headers.get("x-csrf", ""))
    board(bid)
    body = await req.json()
    lay = clean_layout(body.get("layout"), _board_ids() - {bid})
    name = str(body.get("name") or "Wallboard")[:60]
    conn.execute("UPDATE wallboards SET name=?, layout=?, updated_by=?, updated_at=? WHERE id=?", (name, json.dumps(lay), u, time.time(), bid))
    conn.commit()
    audit(conn, u, "wallboard_saved", {"id": bid, "tiles": len(lay["widgets"])})
    return JSONResponse({"ok": True, "layout": lay})


SCRIPTS = ("d3.min.js", "topojson-client.min.js", "map.js", "flowmap.js", "wallboard.js")


def _theme_attr(lay):
    return f' data-theme="{lay["theme"]}"' if lay["theme"] in ("light", "dark") else ""


@app.get("/netmon/wallboards/{bid}", response_class=HTMLResponse)
def wallboard_view(req: Request, bid: int, kiosk: str = ""):
    u, r = user_of(req)
    b, lay = board(bid)
    bid = int(b["id"])
    data = f'data-id="{bid}" data-theme-force="{lay["theme"]}" style="--wbscale:{lay["scale"] / 100}"'
    if kiosk:
        scr = "".join(f'<script src="/netmon/static/{s}?v={ASSET_V}"></script>' for s in ("common.js",) + SCRIPTS)
        return HTMLResponse(f"""<!doctype html><html lang="en"{_theme_attr(lay)}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(b['name'])} · netmon</title><link rel="stylesheet" href="/netmon/static/app.css?v={ASSET_V}"><script src="/netmon/static/theme.js?v={ASSET_V}"></script></head><body class="kiosk">
<header class="kbar"><span class="brand"><span class="logo">◎</span> {e(b['name'])}</span><span id="fresh" class="pill">…</span><span id="wbclock" class="muted"></span><span id="wbnext" class="muted small"></span>{'' if lay['theme'] != 'auto' else '<select class="themebtn" data-theme-toggle aria-label="Color theme" title="Color theme"><option value="auto">◐ System</option><option value="light">☀ Light</option><option value="dark">☾ Dark</option></select>'}
<a class="small" href="/netmon/wallboards/{bid}">exit kiosk</a></header>
<main class="wbmain"><div id="wb" class="wb{' dense' if lay['dense'] else ''}" {data} data-kiosk="1"></div></main>{scr}</body></html>""", headers=SECURITY_HEADERS)
    edit = f"<a class='btn' href='/netmon/wallboards/{bid}/edit'>Edit</a>" if ROLES[r] >= 1 and not access.restricted() else ""
    body = f"""<div class="toolbar"><select id="wbsel" aria-label="Wallboard"></select>
<a class="btn" href="/netmon/wallboards/{bid}?kiosk=1">Kiosk mode</a> <button id="wbfull">Fullscreen</button> {edit}
<span class="muted small" id="wbinfo"></span></div><div id="wb" class="wb{' dense' if lay['dense'] else ''}" {data}></div>"""
    return page(req, b["name"], body, "/netmon/wallboards", SCRIPTS, scoped=False)


@app.get("/netmon/wallboards/{bid}/edit", response_class=HTMLResponse)
def wallboard_edit(req: Request, bid: int):
    need_all_sites(req, "analyst", "Editing wallboards")
    b, _ = board(bid)
    bid = int(b["id"])
    body = f"""<div class="wbe" id="wbedit" data-id="{bid}">
<div class="wbe-bar"><input id="wbname" maxlength=60 aria-label="Wallboard name" class="wbe-name">
<span class="seg" id="wbaspect" title="Shape of the screen the board is designed for">
<button data-v="16/9">16:9</button><button data-v="21/9">21:9</button><button data-v="16/10">16:10</button><button data-v="4/3">4:3</button><button data-v="9/16">Portrait</button></span>
<button id="wbundo" title="Undo (Ctrl+Z)">↶ Undo</button><button id="wbredo" title="Redo (Ctrl+Shift+Z)">↷ Redo</button>
<span id="wbmsg" class="muted small"></span><span class="grow"></span>
<a class="btn" href="/netmon/api/wallboards/{bid}/export" download>Export</a>
<a class="btn" href="/netmon/wallboards/{bid}" id="wbcancel">Close</a> <button class="primary" id="wbsave">Save</button></div>
<div class="wbe-main">
<aside class="wbe-pal card" aria-label="Tiles you can add"><input id="wbsearch" type=search placeholder="Find a tile…" aria-label="Find a tile"><div id="wbpal"></div>
<p class="muted small">Click a tile to add it, or drag it onto the board.</p></aside>
<section class="wbe-stage"><div class="wbe-frame" id="wbframe"><div class="wbe-virt" id="wbvirt"><div class="kbar wbe-kbar"><span class="brand"><span class="logo">◎</span> <span id="wbvname"></span></span><span class="pill">● Live</span></div>
<div class="wbe-area"><div id="wb" class="wb preview" data-id="{bid}" data-preview="1"></div></div></div></div>
<p class="muted small">Drag a tile to move it, drag its corner to resize. Select a tile to change it; arrow keys move it, Shift+arrows resize it, Delete removes it.</p></section>
<aside class="wbe-insp card" id="wbinsp" aria-label="Settings"></aside></div>
<input type="hidden" id="csrf" value="{e(csrf_token(req))}"></div>"""
    return page(req, f"Edit · {b['name']}", body, "/netmon/wallboards", SCRIPTS + ("wallboard-edit.js",), scoped=False)
