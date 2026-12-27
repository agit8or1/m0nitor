"""Wallboards: layout validation, per-tile options, seeded boards, editor API, import/export, rotation."""
import json

import pytest
from fastapi import HTTPException

from test_web import ADMINPW, VIEWPW, client, sid, web

from netmon import wallboards as W
from netmon.core import get_state


def test_clean_layout_bounds_types_and_options():
    raw = {"range": "1h", "site": "nope", "refresh": 5, "theme": "neon", "scale": 999, "dense": 1, "aspect": "3/1", "next": 99999,
           "widgets": [
               {"type": "kpi_in", "w": 0, "h": 99, "title": "x" * 200, "range": "6h", "site": "site-a", "bare": True},
               {"type": "evil<script>"},
               {"type": "flowmap", "opts": {"arcs": 500, "dir": "sideways", "particles": "false", "labels": 0, "extra": "dropped"}},
               {"type": "text", "opts": {"text": "y" * 5000, "size": "xl"}},
               {"type": "top_countries", "range": "forever", "site": "site-zzz", "opts": {"limit": 1}},
           ]}
    lay = W.clean_layout(raw, boards={1, 2})
    assert lay["range"] == "1h" and lay["site"] == "all" and lay["refresh"] == 10 and lay["theme"] == "auto"
    assert lay["scale"] == 200 and lay["dense"] is True and lay["aspect"] == "16/9" and lay["next"] == 0
    a, fm, tx, tc = lay["widgets"]
    assert len(lay["widgets"]) == 4                                    # unknown type dropped
    assert (a["w"], a["h"], len(a["title"]), a["range"], a["site"], a["bare"]) == (3, W.MAX_H, 60, "6h", "site-a", True)
    assert fm["opts"]["arcs"] == 60 and fm["opts"]["dir"] == "both" and fm["opts"]["particles"] is False and fm["opts"]["labels"] is False
    assert "extra" not in fm["opts"] and fm["opts"]["blocks"] is True   # defaults filled in
    assert len(tx["opts"]["text"]) == 1000 and tx["opts"]["size"] == "xl"
    assert tc["range"] == "" and tc["site"] == "" and tc["opts"]["limit"] == 3
    with pytest.raises(HTTPException):
        W.clean_layout(["not", "a", "dict"])
    assert W.clean_layout({"widgets": [{"type": "kpi_in"}] * 100})["widgets"].__len__() == W.MAX_TILES
    assert W.clean_layout({"next": 2, "next_after": 1}, boards={2})["next"] == 2
    assert W.clean_layout({"next": 2, "next_after": 1}, boards={2})["next_after"] == 10


def test_every_widget_has_a_valid_definition():
    for k, (label, cat, w, h, desc, opts) in W.WIDGETS.items():
        assert label and desc and cat in W.CATEGORIES and 1 <= w <= 12 and 1 <= h <= W.MAX_H, k
        for o in opts:
            assert o["kind"] in ("select", "bool", "int", "text", "textarea"), (k, o)
    for name, t in W.TEMPLATES.items():
        assert W.clean_layout(t)["widgets"], name


def test_world_flow_board_is_seeded_once():
    rows = {r["name"]: r for r in web.conn.execute("SELECT * FROM wallboards")}
    assert "World traffic flows" in rows
    lay = json.loads(rows["World traffic flows"]["layout"])
    big = lay["widgets"][0]
    assert big["type"] == "flowmap" and big["w"] == 12 and big["h"] >= 6 and lay["theme"] == "dark"
    assert "World traffic flows" in get_state(web.conn, W.SEEDED_KEY)[0]
    web.conn.execute("DELETE FROM wallboards WHERE name='World traffic flows'")
    web.conn.commit()
    W._seed()   # a board the user deleted is not re-created
    assert not web.conn.execute("SELECT 1 FROM wallboards WHERE name='World traffic flows'").fetchone()
    bid = W._insert("World traffic flows", W.clean_layout(W.TEMPLATES["World traffic flows"]), "test")
    assert bid


def _bid(name):
    return web.conn.execute("SELECT id FROM wallboards WHERE name=?", (name,)).fetchone()[0]


def test_pages_api_save_export_import():
    a = client("admin", ADMINPW)
    bid = _bid("World traffic flows")
    d = a.get(f"/netmon/api/wallboards/{bid}").json()
    assert d["catalog"]["flowmap"]["opts"] and d["catalog"]["flowmap"]["cat"] == "Maps" and "15m" in d["ranges"]
    assert d["layout"]["widgets"][0]["opts"]["particles"] is True
    page = a.get(f"/netmon/wallboards/{bid}").text
    assert "flowmap.js" in page and 'data-theme-force="dark"' in page
    kiosk = a.get(f"/netmon/wallboards/{bid}?kiosk=1").text
    assert '<html lang="en" data-theme="dark">' in kiosk and "data-theme-toggle" not in kiosk
    edit = a.get(f"/netmon/wallboards/{bid}/edit").text
    assert "wallboard-edit.js" in edit and 'id="wbpal"' in edit and 'id="wbvirt"' in edit

    tok = web.csrf_token(sid(a))
    other = _bid("NOC overview")
    lay = {**d["layout"], "next": other, "next_after": 45, "widgets": d["layout"]["widgets"] + [{"type": "text", "w": 4, "h": 1, "opts": {"text": "Hello NOC"}}]}
    assert a.post(f"/netmon/api/wallboards/{bid}", json={"name": "World traffic flows", "layout": lay}, headers={"x-csrf": "bad"}).status_code == 403
    r = a.post(f"/netmon/api/wallboards/{bid}", json={"name": "World traffic flows", "layout": lay}, headers={"x-csrf": tok})
    assert r.status_code == 200 and r.json()["layout"]["next"] == other
    # a board cannot rotate to itself
    self_lay = {**lay, "next": bid}
    assert a.post(f"/netmon/api/wallboards/{bid}", json={"name": "World traffic flows", "layout": self_lay}, headers={"x-csrf": tok}).json()["layout"]["next"] == 0
    a.post(f"/netmon/api/wallboards/{bid}", json={"name": "World traffic flows", "layout": lay}, headers={"x-csrf": tok})
    assert "then NOC overview after 45 s" in a.get("/netmon/wallboards").text

    ex = a.get(f"/netmon/api/wallboards/{bid}/export")
    assert ex.status_code == 200 and "attachment" in ex.headers["content-disposition"]
    doc = ex.json()
    assert doc["name"] == "World traffic flows" and doc["layout"]["widgets"][-1]["opts"]["text"] == "Hello NOC"

    r = a.post("/netmon/wallboards/import", data={"csrf": tok, "name": "Imported flows", "json": json.dumps(doc)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/edit")
    new = _bid("Imported flows")
    got = a.get(f"/netmon/api/wallboards/{new}").json()["layout"]
    assert [w["type"] for w in got["widgets"]] == [w["type"] for w in doc["layout"]["widgets"]]
    r = a.post("/netmon/wallboards/import", files={"file": ("b.json", json.dumps({"name": "From file", "layout": doc["layout"]}), "application/json")},
               data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and _bid("From file")
    assert a.post("/netmon/wallboards/import", data={"csrf": tok, "json": "{nope"}).status_code == 400
    assert a.post("/netmon/wallboards/import", data={"csrf": tok, "json": json.dumps({"widgets": [{"type": "bogus"}]})}).status_code == 400
    assert a.post("/netmon/wallboards/import", data={"csrf": "bad", "json": json.dumps(doc)}).status_code == 403


def test_viewers_can_watch_but_not_edit():
    v = client("viewer1", VIEWPW)
    bid = _bid("NOC overview")
    assert v.get(f"/netmon/wallboards/{bid}").status_code == 200
    assert v.get(f"/netmon/api/wallboards/{bid}/export").status_code == 200
    assert "Import a wallboard" not in v.get("/netmon/wallboards").text
    tok = web.csrf_token(sid(v))
    assert v.post("/netmon/wallboards/import", data={"csrf": tok, "json": "{}"}).status_code == 403
    assert v.post(f"/netmon/api/wallboards/{bid}", json={"layout": {}}, headers={"x-csrf": tok}).status_code == 403
    assert v.get(f"/netmon/wallboards/{bid}/edit").status_code == 403


def test_legacy_layouts_gain_new_fields():
    web.conn.execute("INSERT INTO wallboards(name, layout, created_by, updated_at) VALUES (?,?,?,?)",
                     ("Legacy", json.dumps({"range": "1h", "site": "all", "refresh": 30, "widgets": [{"type": "map", "w": 8, "h": 3, "title": ""}]}), "admin", 0))
    web.conn.commit()
    _, lay = W.board(_bid("Legacy"))
    assert lay["theme"] == "auto" and lay["scale"] == 100 and lay["widgets"][0]["opts"] == {"dir": "both", "shade": "bytes"}


def test_kiosk_uses_the_resolved_board_id(monkeypatch):
    monkeypatch.setattr(W, "user_of", lambda req: ("test", "viewer"))
    layout = W.clean_layout({})
    monkeypatch.setattr(W, "board", lambda bid: ({"id": 7, "name": "A & B"}, layout))
    html = W.wallboard_view(None, "untrusted-route-value", kiosk="1").body.decode()
    assert 'data-id="7"' in html and 'href="/netmon/wallboards/7"' in html
    assert "untrusted-route-value" not in html and "A &amp; B" in html
