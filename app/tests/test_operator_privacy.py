"""Operator views must describe failed checks without copying private diagnostics."""
import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import parse_qs, unquote, urlsplit

from fastapi import HTTPException
from netmon import web  # noqa: F401  (register routes before importing views)
from netmon import access, autoresp, block, changes_views as changes, fwperms, onboarding_views as onboarding

MARKER = "synthetic-private-detail"
SITE = {"name": "Fixture", "id": "fixture", "tz": "UTC"}


def body(req, title, html, *args, **kwargs):
    return html


class OperatorPrivacy(unittest.TestCase):
    def test_comparison_and_overview_failures(self):
        with (patch.object(changes, "user_of"), patch.object(changes, "cfg", sites=[SITE]),
              patch.object(changes, "page", body), patch.object(changes, "_TOP", {}),
              patch.object(access, "spawn", side_effect=lambda run: run()),
              patch.object(changes.ENGINE, "compute", side_effect=RuntimeError(MARKER))):
            html = changes.changes_page(None)
            summary = json.loads(changes.api_changes_top(None).body)
            self.assertIn("comparison could not run", html)
            self.assertTrue(summary["ready"] and summary["error"])
            for result in (html, str(summary)):
                self.assertNotIn(MARKER, result)
                self.assertNotIn("RuntimeError", result)
            with patch.object(changes, "periods", side_effect=ValueError(MARKER)), self.assertRaises(HTTPException) as bad:
                changes.changes_page(None)
            self.assertEqual(bad.exception.status_code, 400)
            self.assertNotIn(MARKER, bad.exception.detail)

    def test_onboarding_outage_is_not_a_missing_source(self):
        with (patch.object(onboarding, "need"), patch.object(onboarding, "user_of", return_value=("tester", "viewer")),
              patch.object(onboarding, "cfg", sites=[SITE]), patch.object(onboarding, "_site", return_value=SITE),
              patch.object(onboarding, "page", body), patch.object(onboarding, "_monitor_addr", return_value=None),
              patch.object(onboarding, "evaluate_cached", side_effect=OSError(MARKER)),
              patch.object(onboarding.O, "evaluate", side_effect=OSError(MARKER)) as evaluate):
            page = onboarding.onboarding_page(None)
            summary = onboarding.summary_html(None)
            self.assertIn("not shown as missing", page)
            self.assertIn("not evaluated", summary)
            self.assertNotIn(MARKER, page + summary)
            evaluate.side_effect = HTTPException(403)
            with self.assertRaises(HTTPException) as denied:
                onboarding.onboarding_page(None)
            self.assertEqual(denied.exception.status_code, 403)

    def test_firewall_probe_distinguishes_denial_from_transport_failure(self):
        app, need = Mock(), Mock()
        fwperms.register(app, SimpleNamespace(sites=[SITE]), need, body, web.e, lambda *args: "", [])
        handler = app.get.return_value.call_args.args[0]
        firewall = Mock(spec=block.OPNsense, enabled=True)
        with patch.object(block, "enforcer", return_value=firewall) as factory:
            firewall._call.side_effect = OSError(MARKER + " port 4030")
            html = handler(None, "1")
            need.assert_called_once_with(None, "analyst")
            self.assertIn("could not verify", html)
            self.assertNotIn("Missing:", html)
            self.assertNotIn("All privileges granted", html)
            self.assertNotIn(MARKER, html)
            firewall._call.side_effect = block.BlockError("OPNsense HTTP 403: " + MARKER)
            denied = handler(None, "1")
            self.assertIn("Missing:", denied)
            self.assertNotIn(MARKER, denied)
            factory.side_effect = RuntimeError(MARKER)
            failed = handler(None, "1")
            self.assertIn("Check failed", failed)
            self.assertNotIn(MARKER, failed)

    def test_probe_summary_requires_all_checks_for_granted(self):
        first, second = fwperms.OPNSENSE[:2]
        self.assertEqual(fwperms._summary(web.e, None), "")
        self.assertIn("All privileges granted", fwperms._summary(web.e, [(first, "ok"), (second, "ok")]))
        partial = fwperms._summary(web.e, [(first, "denied"), (second, "could not verify")])
        self.assertIn("Missing: " + web.e(first[0]), partial)
        self.assertNotIn(web.e(second[0]), partial)
        self.assertIn("could not be verified", partial)
        self.assertNotIn("All privileges granted", partial)

    def test_response_anchor_and_message_are_separate_components(self):
        req = SimpleNamespace(form=AsyncMock(return_value={"csrf": "fixture", "enabled": "1"}))
        site = dict(SITE, id="branch #1?x&y/2")
        with (patch.object(autoresp, "need_all_sites", return_value="admin") as need,
              patch.object(autoresp, "check_csrf") as csrf, patch.object(autoresp, "cfg") as cfg,
              patch.object(autoresp.respond, "fw_state", return_value={}),
              patch.object(autoresp.blk, "enforcer", side_effect=RuntimeError(MARKER))):
            cfg.site.return_value = site
            response = asyncio.run(autoresp.response_rule(req, site["id"], "auto_in"))
            need.assert_called_once_with(req, "admin", "Auto-response")
            csrf.assert_called_once_with(req, "fixture")
            self.assertEqual(response.status_code, 303)
            url = urlsplit(response.headers["location"])
            self.assertEqual((url.scheme, url.netloc, url.path), ("", "", autoresp.BASE))
            self.assertEqual(unquote(url.fragment), "fw-" + site["id"])
            self.assertNotIn("#", url.fragment)
            self.assertEqual(list(parse_qs(url.query)), ["msg"])
            self.assertNotIn(MARKER, url.query)
            cfg.site.return_value = None
            with self.assertRaises(HTTPException) as unknown:
                asyncio.run(autoresp.response_rule(req, "missing", "auto_in"))
            self.assertEqual(unknown.exception.status_code, 404)

    def test_response_validation_does_not_put_form_input_in_history(self):
        req = SimpleNamespace(form=AsyncMock(return_value={"csrf": "fixture", "allowlist": MARKER}))
        with (patch.object(autoresp, "need_all_sites", return_value="admin"), patch.object(autoresp, "check_csrf"),
              patch.object(autoresp.respond, "settings", return_value={"mode": "off"})):
            response = asyncio.run(autoresp.response_save(req))
        url = urlsplit(response.headers["location"])
        self.assertIn("Not saved", parse_qs(url.query)["msg"][0])
        self.assertNotIn(MARKER, unquote(url.query))


class DetectionPrivacy(unittest.TestCase):
    def test_rule_failure_cannot_pass_a_quiet_scenario(self):
        from netmon import dtest as testing
        config = web.cfg
        with (patch.object(testing.SandboxDetector, "learning", return_value=7),
              patch.dict(testing.RULE_FN, {r: Mock(side_effect=RuntimeError(MARKER)) for r in testing.SCENARIOS["normal"]["rules"]})):
            result = testing.run_scenario(web.conn, config, Mock(), config.sites[0], "normal",
                                          testing.scenario_params("normal", {}, config))
        self.assertFalse(result["passed"])
        self.assertIn("evaluation failed", str(result["errors"]))
        self.assertNotIn(MARKER, str(result))
        self.assertNotIn("RuntimeError", str(result))

    def test_scenario_page_and_isolation_error(self):
        from netmon import dtest as testing, dtest_views as views
        request = SimpleNamespace(form=AsyncMock(return_value={"scenario": "normal"}))
        with (patch.object(views, "need"), patch.object(views, "check_csrf"), patch.object(views, "_site", return_value=web.cfg.sites[0]),
              patch.object(views, "page", body), patch.object(views, "_scenario_form", return_value=""),
              patch.object(testing, "run_scenario", side_effect=[RuntimeError(MARKER), testing.Isolated(MARKER)])):
            html = asyncio.run(views.dtest_run(request))
            self.assertNotIn(MARKER, html)
            self.assertNotIn("RuntimeError", html)
            self.assertIn("could not run", html)
            with self.assertRaises(HTTPException) as blocked:
                asyncio.run(views.dtest_run(request))
            self.assertEqual(blocked.exception.status_code, 500)
            self.assertNotIn(MARKER, blocked.exception.detail)

    def test_replay_errors_are_private_in_memory_and_storage(self):
        from netmon import core, dtest as testing
        with (patch.object(testing, "evaluate", side_effect=RuntimeError(MARKER)),
              patch.object(core, "set_state") as save, patch.object(core, "audit")):
            replay = testing.Replay(web.cfg, Mock(), Mock(), web.cfg.sites[0], {"fanout": {"min_peers": 997}}, {}, 86400, "fixture")
            replay.run()
        for state in (replay.state, save.call_args.args[2]):
            self.assertTrue(state["errors"])
            self.assertIn("current:", str(state["errors"]))
            self.assertIn("proposed:", str(state["errors"]))
            self.assertNotIn(MARKER, str(state))
            self.assertNotIn("RuntimeError", str(state))

    def test_legacy_replay_details_are_not_redisplayed(self):
        from netmon import core, dtest_views as views
        old = {"errors": [MARKER], "done": 4}
        with patch.object(core, "get_state", return_value=(old, 123)):
            state, ts = views._last_replay(SITE)
        self.assertEqual((state["done"], ts), (4, 123))
        self.assertTrue(state["errors"])
        self.assertNotIn(MARKER, str(state))
        self.assertEqual(old["errors"], [MARKER])

    def test_replay_rejects_invalid_objects_without_reflecting_input(self):
        from netmon import dtest_views as views
        with (patch.object(views, "need"), patch.object(views, "check_csrf"), patch.object(views, "_site"),
              patch.object(views.T, "start_replay") as start):
            for changes in (json.dumps([MARKER]), json.dumps({"rules": MARKER}), MARKER):
                req = SimpleNamespace(form=AsyncMock(return_value={"changes": changes}))
                with self.assertRaises(HTTPException) as bad:
                    asyncio.run(views.dtest_replay_start(req))
                self.assertEqual(bad.exception.status_code, 400)
                self.assertNotIn(MARKER, bad.exception.detail)
            start.assert_not_called()
