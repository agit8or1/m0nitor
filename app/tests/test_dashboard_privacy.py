"""Dashboard failures must retain their status without including private details."""
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException
from netmon import web  # noqa: F401  (load web before views for route registration)
from netmon import views

MARKER = "synthetic-internal-detail"


class DashboardPrivacy(unittest.TestCase):
    def test_guard_retains_success_and_http_errors(self):
        data = {"ok": True, "rows": []}
        self.assertIs(views.guard(lambda: data), data)
        denied = HTTPException(403, "access denied")
        with self.assertRaises(HTTPException) as raised:
            views.guard(Mock(side_effect=denied))
        self.assertIs(raised.exception, denied)

    def check_failure(self, response, status):
        self.assertEqual(response.status_code, status)
        body = json.loads(response.body)
        self.assertIs(body["ok"], False)
        self.assertTrue(body["error"])
        self.assertNotIn(MARKER, response.body.decode())

    def test_guard_hides_backend_details(self):
        self.check_failure(views.guard(Mock(side_effect=RuntimeError(MARKER))), 503)

    def test_bad_scope_does_not_echo_input(self):
        with self.assertRaises(HTTPException) as raised:
            views.scope_of(SimpleNamespace(query_params={"port": MARKER}))
        self.assertEqual(raised.exception.status_code, 400)
        self.assertNotIn(MARKER, raised.exception.detail)

    def test_block_stats_error_is_distinct_from_no_blocks(self):
        with patch.object(views, "blocks", side_effect=OSError(MARKER)):
            stats = views.block_stats(None)
        self.assertEqual(stats["state"], "error")
        self.assertTrue(stats["error"])
        self.assertEqual(stats["coverage"], [])
        self.assertNotIn(MARKER, json.dumps(stats))

    def test_policy_fallbacks_preserve_provenance_without_exception_text(self):
        first = {"id": "one", "name": "First"}
        second = {"id": "two", "name": "Second"}
        cached = {"alias": "geo", "alias_enabled": True, "countries": ["CA"], "rules": [], "aliases": []}
        with (patch.object(views, "_GEO", {}), patch.object(views, "cfg", all_sites=[first]) as config,
              patch("netmon.block.enforcer", side_effect=OSError(MARKER)),
              patch.object(views, "get_state", side_effect=[(None, None), (None, None), (cached, 1)])):
            config.get.return_value = {}
            snapshot = views.geo_policy(first)
            unknown = views.geo_policy(second)
            views._GEO.clear()
            stale = views.geo_policy(second)
        self.assertIn("snapshot", snapshot["source"])
        self.assertTrue(unknown["unknown"])
        self.assertIn("last successful", stale["source"])
        self.assertEqual(stale["countries"], ["CA"])
        for result in (snapshot, unknown, stale):
            with self.subTest(source=result["source"]):
                self.assertFalse(result["live"])
                self.assertTrue(result["error"])
                self.assertNotIn(MARKER, json.dumps(result))

    def test_ai_send_hides_provider_error_after_authorization(self):
        preview = (time.time(), "tester", {}, "summary", "")
        with (patch.object(views, "need", return_value="tester") as need, patch.object(views, "check_csrf") as check,
              patch.object(views, "_previews", {"digest": preview}), patch.object(views.ai, "send", side_effect=RuntimeError(MARKER))):
            result = views.api_ai_send(None, "digest", "token")
        need.assert_called_once_with(None, "analyst")
        check.assert_called_once_with(None, "token")
        self.check_failure(result, 400)

    def test_settings_hide_backend_and_stored_error_details(self):
        sources = {"fw": {"state": "", "last": None, "blocks24": 0}, "ids": {"state": "", "last": None, "alerts24": 0}, "channels": 0}
        status = {"errors": [MARKER], "last_run": None, "learning_days": 1, "baseline_days": 7}
        with (patch.object(views, "user_of", return_value=("tester", "admin")), patch.object(views.dash, "collection", side_effect=OSError(MARKER)),
              patch.object(views, "detector_status", return_value=status), patch.object(views, "get_state", return_value=({"error": MARKER}, None)),
              patch.object(views.os, "statvfs", return_value=SimpleNamespace(f_bavail=1, f_blocks=2)),
              patch("netmon.admin.sources", return_value=sources),
              patch.object(views, "page", side_effect=lambda req, title, body, *a, **kw: body)):
            body = views.settings_page(None)
        self.assertIn("Collection query failed.", body)
        self.assertIn("errors 1", body)
        self.assertIn("SNMP poll failed.", body)
        self.assertNotIn(MARKER, body)
