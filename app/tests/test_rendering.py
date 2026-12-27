"""Exercise HTML boundaries with inert query text and synthetic records."""
from types import SimpleNamespace
from urllib.parse import quote

from test_web import VIEWPW, client, sid, web


def test_quality_uses_only_supported_period_labels(monkeypatch):
    from netmon import quality
    from netmon import quality_views

    viewer = client("viewer1", VIEWPW)
    probe = quality.add(web.conn, "site-a", "icmp", "192.0.2.77", "Period fixture", "internet", "admin")
    try:
        episode = dict(start=1800000000, end=1800000060, ongoing=False, probe_name="Example", summary="test",
                       facts=[], suspect=None, why="no match")
        for rows in ([], [episode]):
            monkeypatch.setattr(quality_views.Q, "episode_report", lambda *args, result=rows: result)
            for period, label in (("24h", "24h"), ("7d", "7d"), ("<b>example</b>", "24h"), ("", "24h")):
                response = viewer.get("/netmon/quality", params={"period": period, "site": "site-a"})
                assert response.status_code == 200
                assert "<b>example</b>" not in response.text
                assert f"Degraded periods ({label})" in response.text
                assert f"<option selected>{label}</option>" in response.text
    finally:
        web.conn.execute("DELETE FROM probes WHERE id=?", (probe,))
        web.conn.commit()


def test_incident_status_and_preview_return_links(monkeypatch):
    from netmon import search_views

    viewer = client("viewer1", VIEWPW)
    question = """A 'quoted' "question" & <b>example</b>"""
    incidents = viewer.get("/netmon/incidents", params={"status": question})
    assert incidents.status_code == 200 and question not in incidents.text
    assert "status=active&amp;mine=1" in incidents.text
    mine = viewer.get("/netmon/incidents", params={"status": "resolved", "mine": 1})
    assert "status=resolved'>Everyone" in mine.text
    monkeypatch.setattr(search_views, "_ai", lambda: SimpleNamespace(enabled=True))
    monkeypatch.setattr(search_views.N, "ai_preview", lambda ai, q: dict(
        limit=2, used_today=0, text=q, mapping={}, model="fixture", digest="example"))
    preview = viewer.post("/netmon/search/ai/preview", data={"csrf": web.csrf_token(sid(viewer)), "q": question})
    assert preview.status_code == 200 and "<b>example</b>" not in preview.text
    assert f'href="{search_views.PATH}?q={quote(question)}">Cancel' in preview.text


def test_search_link_round_trips_query_components():
    from urllib.parse import parse_qs, urlsplit

    text = """site/a & b="test" + #café"""
    response = client("viewer1", VIEWPW).get("/netmon/search", params={"q": text})
    assert response.status_code == 200
    href = response.text.split('href="/netmon/search/flows?q=', 1)[1].split('"', 1)[0]
    assert href == quote(text, safe="")
    assert parse_qs(urlsplit("?q=" + href).query) == {"q": [text]}


def test_rendered_ids_come_from_selected_records(monkeypatch):
    from netmon import access, auth, search_views, wallboards
    from test_web import ADMINPW, make_alert

    class PaddedId(int):
        """Select the real SQLite row but give the route argument a distinct spelling."""
        def __format__(self, spec):
            return "00" + str(int(self))

    admin = client("admin", ADMINPW)
    req = SimpleNamespace(cookies=admin.cookies, headers={}, url=SimpleNamespace(path="/netmon/"))
    token = access.set_allowed(access.allowed())
    try:
        assert web.current(req)[1] == "admin" and req.cookies.get(auth.SESSION_COOKIE)
        aid = make_alert()
        bid = web.conn.execute("SELECT id FROM wallboards ORDER BY id LIMIT 1").fetchone()[0]
        spec = dict(source="traffic", range="24h", country="RU", group="device")
        saved = search_views.N.save(web.conn, "admin", "Review fixture", "", spec)
        try:
            search_views.N.propose(web.conn, saved, "admin", 3600, 1, "medium")
            monkeypatch.setattr(search_views.N, "review_preview", lambda *args: dict(sampled=1, fires=0, per_day=0))
            review = search_views.search_saved_review(req, PaddedId(saved)).body.decode()

            monkeypatch.setattr(search_views.N, "review_preview", lambda *args: dict(sampled="<b>1</b>", fires="<b>0</b>", per_day=0))
            counts = search_views.search_saved_review(req, saved).body.decode()
            assert "&lt;b&gt;1&lt;/b&gt;" in counts and "&lt;b&gt;0&lt;/b&gt;" in counts

            def unavailable(*args):
                raise RuntimeError("private fixture detail")

            monkeypatch.setattr(search_views.N, "review_preview", unavailable)
            error = search_views.search_saved_review(req, saved).body.decode()
            assert "Could not preview" in error and "RuntimeError" not in error and "private fixture detail" not in error
            edit = wallboards.wallboard_edit(req, PaddedId(bid)).body.decode()
            finding = web.alert_view(req, PaddedId(aid)).body.decode()
            for action in ("approve", "reject"):
                assert f'action="/netmon/search/saved/{saved}/{action}"' in review
            assert f'data-id="{bid}"' in edit and f'href="/netmon/api/wallboards/{bid}/export"' in edit
            assert f'data-aid="{aid}"' in finding and f'action="/netmon/alert/{aid}/status"' in finding
        finally:
            web.conn.execute("DELETE FROM saved_searches WHERE id=?", (saved,))
            web.conn.execute("DELETE FROM alerts WHERE id=?", (aid,))
            web.conn.commit()
    finally:
        access.reset(token)


def test_block_actions_use_selected_id_and_hide_site_errors():
    from netmon import access
    from test_web import ADMINPW

    class PaddedId(int):
        def __format__(self, spec):
            return "00" + str(int(self))

    admin = client("admin", ADMINPW)
    req = SimpleNamespace(cookies=admin.cookies, headers={}, url=SimpleNamespace(path="/netmon/"))
    token = access.set_allowed(access.allowed())
    try:
        block = web.conn.execute(
            "INSERT INTO blocks(address,alias,reason,requested_by,requested_at,status,impact,site) VALUES (?,?,?,?,?,?,?,?)",
            ("192.0.2.2", "fixture", "test", "admin", 1700000000, "pending", "[]", "site-a"),
        ).lastrowid
        try:
            for status in ("pending", "applied"):
                web.conn.execute("UPDATE blocks SET status=? WHERE id=?", (status, block))
                body = web.block_view(req, PaddedId(block)).body.decode()
                assert f'action="/netmon/block/{block}/remove"' in body
                assert (f'action="/netmon/block/{block}/apply"' in body) == (status == "pending")
                assert 'name="csrf"' in body
            web.conn.execute("UPDATE blocks SET site=? WHERE id=?", ("missing-fixture", block))
            error = web.block_view(req, PaddedId(block)).body.decode()
            assert "no longer configured" in error and "missing-fixture" not in error
        finally:
            web.conn.execute("DELETE FROM blocks WHERE id=?", (block,))
            web.conn.commit()
    finally:
        access.reset(token)
