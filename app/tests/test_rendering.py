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


def test_auto_response_distinguishes_unreadable_from_missing(monkeypatch):
    from netmon import autoresp as view

    class Firewall:
        enabled, vendor = True, "OPNsense"

        def plan(self, state):
            return [dict(kind="rule", key="auto_in", name="fixture", detail="automatic", exists=True)]

        def rule(self, uuid):
            raise RuntimeError("private upstream detail")

    fw = Firewall()
    monkeypatch.setattr(view.blk, "OPNsense", Firewall)
    monkeypatch.setattr(view.blk, "enforcer", lambda site: fw)
    monkeypatch.setattr(view.respond, "fw_state", lambda *args: {"rules": {"auto_in": "fixture-id"}})
    monkeypatch.setattr(view, "csrf_field", lambda req: "fixture-csrf")
    site = {"id": "fixture", "name": "Synthetic"}
    for admin in (False, True):
        card = view.fw_card(None, site, admin)
        assert "private upstream detail" not in card and "Could not read" in card
        assert "missing or renamed" not in card and "/setup/" not in card
    monkeypatch.setattr(fw, "rule", lambda uuid: None)
    card = view.fw_card(None, site, True)
    assert "missing or renamed" in card and "/setup/fixture" in card and "fixture-csrf" in card
    monkeypatch.setattr(fw, "rule", lambda uuid: {"enabled": True})
    assert "/rule/fixture/auto_in" in view.fw_card(None, site, True)
    assert "/rule/" not in view.fw_card(None, site, False)


def test_auto_response_errors_keep_progress_private(monkeypatch):
    import asyncio
    from netmon import autoresp as view

    class Firewall:
        def setup(self, state):
            error = view.blk.BlockError("private upstream detail")
            error.state, error.done = {"category": "stored-id"}, ["created category"]
            raise error

        def toggle(self, state, key, on):
            raise RuntimeError("private upstream detail")

    async def form():
        return {"csrf": "fixture", "confirm": "1", "enabled": "1"}

    site = {"id": "fixture", "name": "Synthetic"}
    saved, events, checks = [], [], []
    monkeypatch.setattr(view, "cfg", SimpleNamespace(site=lambda sid: site))
    monkeypatch.setattr(view, "need_all_sites", lambda req, role, where: "admin")
    monkeypatch.setattr(view, "check_csrf", lambda req, token: checks.append(token))
    monkeypatch.setattr(view, "put_setting", lambda db, key, data, user: saved.append(data))
    monkeypatch.setattr(view, "audit", lambda db, user, event, data: events.append((event, data)))
    monkeypatch.setattr(view.blk, "OPNsense", Firewall)
    monkeypatch.setattr(view.blk, "enforcer", lambda s: Firewall())
    monkeypatch.setattr(view.respond, "fw_state", lambda *args: {})
    req = SimpleNamespace(form=form)
    setup = asyncio.run(view.response_setup(req, "fixture"))
    toggle = asyncio.run(view.response_rule(req, "fixture", "auto_in"))
    assert checks == ["fixture", "fixture"] and saved[0]["category"] == "stored-id"
    assert events[0][0] == "response_setup_failed" and events[0][1]["done"] == ["created category"]
    assert "private upstream detail" not in str(events)
    for response in (setup, toggle):
        assert response.status_code == 303 and "private" not in response.headers["location"]
        assert response.headers["location"].endswith("#fw-fixture")


def test_response_summary_omits_trigger_exceptions(monkeypatch):
    from netmon import respond

    def unavailable(*args):
        raise RuntimeError("private query detail")

    responder = respond.Responder(SimpleNamespace(sites=[{"id": "fixture"}]), web.conn, None)
    monkeypatch.setattr(respond, "settings", lambda conn: respond.DEFAULTS)
    for name in ("t_bruteforce", "t_ids", "t_flood"):
        monkeypatch.setattr(responder, name, unavailable)
    result = responder.run_once(force_dry=True)
    assert result["errors"] and "fixture/" in str(result["errors"])
    assert "private query detail" not in str(result) and result["candidates"] == 0


def test_search_errors_hide_backend_details():
    from unittest.mock import patch
    from netmon import search_views as view

    viewer = client("viewer1", VIEWPW)
    marker = "synthetic-private-search-detail"
    params = {"f": "1", "source": "traffic", "range": "24h", "country": "RU", "group": "device"}
    for method in ("validate", "run"):
        with patch.object(view.N, method, side_effect=view.N.SpecError(marker)) as operation:
            response = viewer.get(view.PATH, params=params)
        assert operation.called and response.status_code == 200
        assert marker not in response.text and "Check the filters" in response.text
        assert 'action="/netmon/search/save"' not in response.text
    with patch.object(view.N, "run", side_effect=RuntimeError(marker)):
        body = viewer.get(view.PATH, params=params).text
    assert "could not be read" in body and "RuntimeError" not in body and marker not in body
    body = viewer.get(view.PATH, params={**params, "port": "70000"}).text
    assert "port out of range" in body


def test_search_mutations_keep_errors_private():
    from unittest.mock import patch
    from netmon import search_views as view

    viewer = client("viewer1", VIEWPW)
    data = {"csrf": web.csrf_token(sid(viewer)), "q": "example"}
    marker = "synthetic-private-service-detail"
    with patch.object(view.N, "ai_interpret", side_effect=view.N.SpecError(marker)):
        result = viewer.post("/netmon/search/ai/run", data=data, follow_redirects=False)
    assert result.status_code == 303 and result.headers["location"].startswith(view.PATH + "?")
    assert marker not in result.headers["location"] and data["q"] not in result.headers["location"]
    with patch.object(view.N, "validate", side_effect=view.N.SpecError(marker)):
        result = viewer.post("/netmon/search/save", data=data)
    assert result.status_code == 400 and marker not in result.text
    with patch.object(view.N, "delete", side_effect=PermissionError(marker)):
        result = viewer.post("/netmon/search/saved/1/delete", data=data)
    assert result.status_code == 403 and marker not in result.text
    from test_web import ADMINPW
    admin = client("admin", ADMINPW)
    data = {"csrf": web.csrf_token(sid(admin))}
    with (patch.object(view.N, "get", return_value={"owner": "admin"}), patch.object(view.N, "can_see", return_value=True),
          patch.object(view.N, "propose", side_effect=view.N.SpecError(marker)) as propose,
          patch.object(view.N, "approve", side_effect=view.N.SpecError(marker)) as approve):
        for action, operation in [("propose", propose), ("approve", approve)]:
            response = admin.post("/netmon/search/saved/1/" + action, data=data)
            operation.assert_called_once()
            assert response.status_code == 400 and marker not in response.text
    assert viewer.post("/netmon/search/saved/1/approve", data={"csrf": web.csrf_token(sid(viewer))}).status_code == 403


def test_firewall_failures_keep_private_responses_out_of_html():
    from unittest.mock import patch
    from test_web import ADMINPW

    admin = client("admin", ADMINPW)
    address = "192.0.2.40"
    marker = "synthetic-private-firewall-detail"
    data = {"csrf": web.csrf_token(sid(admin)), "address": address, "confirm": address, "reason": "test", "sites": "site-a"}
    block = web.conn.execute(
        "INSERT INTO blocks(address,alias,reason,requested_by,requested_at,status,impact,site,result) VALUES (?,?,?,?,?,?,?,?,?)",
        (address, "fixture", "test", "admin", 1700000000, "failed", "[]", "site-a", marker),
    ).lastrowid
    web.conn.commit()
    try:
        url = f"/netmon/block/{block}"
        for method, target, title in (("request_block", "/netmon/blocks", "Block refused"),
                                      ("apply_block", url + "/apply", "Block failed"),
                                      ("remove_block", url + "/remove", "Remove failed")):
            with patch.object(web.blk, method, side_effect=web.blk.BlockError(marker)) as operation:
                response = admin.post(target, data=data, follow_redirects=False)
            operation.assert_called_once()
            assert title in response.text and marker not in response.text
        detail = admin.get(url)
        assert detail.status_code == 200 and "failed" in detail.text and marker not in detail.text
    finally:
        web.conn.execute("DELETE FROM blocks WHERE id=?", (block,))
        web.conn.commit()


def test_incident_returns_only_to_known_filters():
    from netmon.incident_views import _safe_back

    for status in ("all", "open", "resolved", "active", "investigating"):
        for suffix in ("", "&mine=1"):
            back = "/netmon/incidents?status=" + status + suffix
            assert _safe_back(back, 42) == back
    for back in ("//example.invalid", "/netmon/incidents?status=all&msg=Saved", "/netmon/incidents?mine=2",
                 "/netmon/incidents?status=open&status=resolved", "/netmon/incidents?status=unknown"):
        assert _safe_back(back, 42) == "/netmon/incidents/42"


def test_inventory_message_precedes_fragment():
    from netmon.inventory import back_to

    assert back_to("/netmon/settings/inventory#add?x", "a&b").headers["location"] == "/netmon/settings/inventory?msg=a%26b#add?x"
    assert back_to("/netmon/servers?q=a#labels", "ok").headers["location"] == "/netmon/servers?q=a&msg=ok#labels"
    assert back_to("//example.invalid", "ok").headers["location"] == "/?msg=ok"
    reply = back_to("/netmon/servers?site=a&msg=old&site=b&m%73g=stale#labels", "new result")
    assert reply.headers["location"] == "/netmon/servers?site=a&site=b&msg=new%20result#labels"


def test_cancel_redirects_use_local_records():
    from unittest.mock import Mock, patch
    from netmon import dtest_views as replay, hunt_views as hunt
    from test_web import ADMINPW

    admin = client("admin", ADMINPW)
    data = {"csrf": web.csrf_token(sid(admin))}
    job = Mock()
    with patch.object(replay.T, "job", return_value=job):
        invalid = admin.post(replay.PATH + "/replay/bad%3Fid/cancel", data=data, follow_redirects=False)
        assert invalid.status_code == 404
        job.cancel.set.assert_not_called()
        url = replay.PATH + "/replay/r12345"
        result = admin.post(url + "/cancel", data=data, follow_redirects=False)
        assert result.status_code == 303 and result.headers["location"] == url
        job.cancel.set.assert_called_once()
    with patch.object(hunt, "_run") as lookup, patch.object(hunt.H, "cancel") as cancel:
        result = admin.post("/netmon/hunt/31/cancel", data=data, follow_redirects=False)
        assert result.status_code == 303 and result.headers["location"] == "/netmon/hunt/31"
        lookup.assert_called_once_with(31, "id")
        cancel.assert_called_once()


def test_local_mutation_destinations():
    from unittest.mock import patch
    from netmon import identity_views
    from test_web import ADMINPW

    admin = client("admin", ADMINPW)
    data = {"csrf": web.csrf_token(sid(admin))}
    with patch.object(identity_views.idn, "rename") as rename:
        result = admin.post("/netmon/identities/21/rename", data={**data, "name": "fixture"}, follow_redirects=False)
        assert result.status_code == 303 and result.headers["location"] == "/netmon/identities/21?msg=Saved."
        rename.assert_called_once()
    with patch.object(web.blk, "remove_block") as remove:
        result = admin.post("/netmon/block/32/remove", data=data, follow_redirects=False)
        assert result.status_code == 303 and result.headers["location"] == "/netmon/block/32"
        remove.assert_called_once()


def test_device_hardware_rejects_nonfinite_input():
    from unittest.mock import patch
    from netmon import fwres
    from test_web import ADMINPW

    admin = client("admin", ADMINPW)
    path = "/netmon/settings/devices/site-a/hardware"
    with patch.object(fwres, "save_manual") as save:
        for field, value in (("cpu_cores", "NaN"), ("ram_bytes", "nan"), ("ram_bytes", "inf"), ("cpu_cores", "-inf")):
            result = admin.post(path + "/manual", data={"csrf": web.csrf_token(sid(admin)), field: value}, follow_redirects=False)
            assert result.status_code == 303 and result.headers["location"].startswith(path + "?msg=")
            assert "out%20of%20range" in result.headers["location"]
        save.assert_not_called()


def test_dns_redirect_hides_bad_resolver():
    from test_web import ADMINPW

    admin = client("admin", ADMINPW)
    marker = "private-resolver-detail"
    result = admin.post("/netmon/settings/sites/site-a/dns", follow_redirects=False,
                        data={"csrf": web.csrf_token(sid(admin)), "resolver": marker, "fw_mode": "queries"})
    location = result.headers["location"]
    assert location.startswith("/netmon/settings/sites?msg=Not%20saved") and location.endswith("#site-site-a")
    assert marker not in location


def test_action_messages_use_local_routes():
    from netmon import apps_views, incident_views, identity_views

    for back in (apps_views._back, incident_views._back):
        assert back("//example.invalid", "ok").headers["location"] == "/?msg=ok"
        assert back("/netmon/apps/1?msg=x#details", "a&b").headers["location"] == "/netmon/apps/1?msg=a%26b#details"
    assert identity_views._back(23, "a&b").headers["location"] == "/netmon/identities/23?msg=a%26b"


def test_search_success_protects_query_boundaries():
    from unittest.mock import patch
    from urllib.parse import parse_qs, urlsplit
    from netmon import search_views as view

    viewer = client("viewer1", VIEWPW)
    question = "A&B #1? q=value"
    data = {"csrf": web.csrf_token(sid(viewer)), "q": question}
    with patch.object(view.N, "ai_interpret", return_value={"source": "traffic", "sites": ["site-a", "site-b"], "_internal": "hidden"}):
        result = viewer.post("/netmon/search/ai/run", data=data, follow_redirects=False)
    dest = urlsplit(result.headers["location"])
    assert result.status_code == 303 and dest.path == view.PATH and not (dest.scheme or dest.netloc or dest.fragment)
    assert parse_qs(dest.query) == {"f": ["1"], "source": ["traffic"], "sites": ["site-a", "site-b"], "ai": ["1"], "q": [question]}
