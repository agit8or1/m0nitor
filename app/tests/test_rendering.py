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
