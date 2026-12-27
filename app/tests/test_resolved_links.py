"""Exercise HTML construction with deliberately distinct route and stored IDs."""
from unittest.mock import Mock, patch

from netmon import web


def _render(view):
    return patch.multiple(view, user_of=lambda req: ("tester", "admin"),
                          csrf_field=lambda req: "", page=lambda req, title, body, *args, **kwargs: body)


def test_member_form_uses_scoped_application():
    view = web.apps_views
    row = dict(id=7, site="", name="Test", critical=False, note="", owner="")
    with _render(view), patch.object(view.A, "get", return_value=row), patch.object(view.A, "members", return_value=[]):
        html = view.app_detail(None, 9001)
    assert "/netmon/apps/7/members" in html and "9001" not in html


def test_cancel_link_uses_authorized_hunt():
    view = web.hunt_views
    row = dict(id=7, spec='{"t0":1,"t1":2,"sites":[]}', created_by="tester", status="queued", progress=None)
    with _render(view), patch.object(view, "_run", return_value=row):
        html = view.hunt_result(None, 9001)
    assert "/netmon/hunt/7/cancel" in html and "9001" not in html


def test_unmerge_form_uses_resolved_identity():
    view = web.identity_views
    db = Mock()
    db.execute.return_value.fetchone.return_value = dict(id=7, status="merged")
    with _render(view), patch.object(view, "conn", db), patch.object(view.idn, "resolve", return_value=8), \
            patch.object(view.idn, "name_of", return_value="Device"):
        html = view.identity_page(None, 9001)
    assert "/netmon/identities/7/unmerge" in html and "9001" not in html


def test_change_report_uses_same_site_for_query_and_link():
    view = web.changes_views
    site = dict(id="firewall-a", name="Test")
    row = dict(l="192.0.2.1", proto=6, port=80, clients=1, first=10)
    label = dict(ip=row["l"], site=site["id"])
    with patch.object(view, "user_of"), patch.object(view, "page"), patch.object(view, "cfg") as cfg, \
            patch.object(view, "ch") as ch, patch.object(view.ENGINE, "answered", return_value=[row]), \
            patch.object(view, "_lab", return_value=label) as resolve, patch.object(view, "fmt_local", return_value="time"):
        cfg.site.return_value = site
        ch.query.return_value = []
        view.config_change_page(None, "route-name", 10)
        assert ch.query.call_args.args[1]["s"] == "firewall-a"
        resolve.assert_called_once_with(row["l"], "firewall-a")
