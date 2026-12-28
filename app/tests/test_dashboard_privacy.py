"""Dashboard failures must retain their status without including private details."""
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException
from netmon import web  # noqa: F401  (load web before views for route registration)
from netmon import admin, capacity, capacity_views, inventory, views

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

    def test_inventory_editor_errors_keep_status_and_guards(self):
        req = SimpleNamespace(headers={"x-nm-fetch": "1"})
        with (patch.object(inventory, "need_all_sites", return_value="tester") as need,
              patch.object(inventory, "check_csrf") as csrf, patch.object(inventory, "user_of", return_value=("tester", "admin")),
              patch.object(inventory, "save") as save):
            for exc, status in ((PermissionError, 403), (ValueError, 400)):
                save.side_effect = exc(MARKER)
                self.check_failure(inventory.post_name(req, ip="10.0.0.1", csrf="token"), status)
                csrf.assert_called_with(req, "token")
                self.assertEqual(need.call_args.args[:2], (req, "analyst"))

    def test_form_failures_do_not_reflect_exception_messages(self):
        req = SimpleNamespace(headers={})
        with (patch.object(inventory, "need_all_sites", return_value="tester"), patch.object(inventory, "check_csrf"),
              patch.object(inventory, "user_of", return_value=("tester", "admin")),
              patch.object(inventory, "save") as save, patch.object(inventory, "assign_role") as assign):
            for handler, action, args in ((inventory.post_name, save, {"ip": "10.0.0.1", "back": "/netmon/settings/inventory#labels"}),
                                          (inventory.post_roles, assign, {"ips": "10.0.0.1"})):
                with self.subTest(handler=handler.__name__):
                    action.side_effect = PermissionError(MARKER)
                    with self.assertRaises(HTTPException) as denied:
                        handler(req, **args)
                    self.assertEqual(denied.exception.status_code, 403)
                    self.assertNotIn(MARKER, denied.exception.detail)
                    action.side_effect = ValueError(MARKER)
                    result = handler(req, **args)
                    self.assertEqual(result.status_code, 303)
                    self.assertIn("Not%20saved", result.headers["location"])
                    self.assertNotIn(MARKER, result.headers["location"])

    def test_suggestions_preserve_fallbacks(self):
        with (patch.object(admin, "need") as need, patch.object(admin, "cfg") as cfg,
              patch.object(admin, "lan_candidates", side_effect=RuntimeError(MARKER))):
            result = admin.api_lan_candidates(None, "test")
            need.assert_called_once_with(None, "admin")
            self.assertIs(result["ok"], False)
            self.assertEqual(result["interfaces"], [])
            self.assertNotIn(MARKER, result["error"])
            cfg.site.return_value = None
            with self.assertRaises(HTTPException) as unknown:
                admin.api_lan_candidates(None, "missing")
            self.assertEqual(unknown.exception.status_code, 404)
        with (patch.object(inventory, "need_all_sites"), patch.object(inventory, "cfg"),
              patch.object(inventory, "suggest_role", side_effect=RuntimeError(MARKER))):
            result = inventory.api_role_suggest(None, "10.0.0.1")
            self.assertIs(result["ok"], False)
            self.assertNotIn("RuntimeError", result["error"])
            self.assertNotIn(MARKER, result["error"])

    def test_firewall_failures_do_not_persist_details(self):
        from netmon import block
        fw = Mock(spec=block.OPNsense, enabled=True)
        with (patch.object(inventory, "cfg", sites=[{"id": "test"}]), patch.object(block, "enforcer", return_value=fw),
              patch.object(inventory, "get_setting", return_value={}), patch.object(inventory, "put_setting"),
              patch.object(inventory, "apply_assets"), patch("netmon.core.set_state") as state):
            for key, calls in (("test", [OSError(MARKER)]), ("test:nat", [{"rows": []}, OSError(MARKER)])):
                with self.subTest(key=key):
                    fw._call.side_effect = calls
                    result = inventory.sync_vips()
                    self.assertTrue(result[key])
                    self.assertNotIn(MARKER, str(result))
                    self.assertEqual(state.call_args.args[2]["sites"], result)

    def test_device_capacity_preserves_device_but_redacts_error(self):
        device = {"id": "dev", "name": "synthetic"}
        with (patch("netmon.devices.all_devices", return_value=[device]),
              patch.object(capacity_views.fwres, "device_capacity", side_effect=OSError(MARKER)),
              patch.object(capacity_views, "get_state", return_value=({}, None))):
            data = capacity_views.environment({k: {} for k in ("cpu", "mem", "events", "flows")}, {}, {})
        row, = data["devices"]
        self.assertEqual(row["id"], "dev")
        self.assertTrue(row["error"])
        self.assertNotIn(MARKER, str(data))

    def test_measurements_stay_unknown_on_provider_failures(self):
        ch = Mock()
        ch.query.side_effect = RuntimeError(MARKER)
        with (patch.object(capacity, "hostinfo", return_value={}), patch.object(capacity, "_read", return_value=None),
              patch.object(capacity, "disk_type", return_value={}), patch.object(capacity.os, "statvfs", side_effect=OSError()),
              patch("httpx.get", side_effect=OSError(MARKER))):
            disk = capacity.server_inventory(ch)["clickhouse_disk_total"]
            lag = capacity.kafka_lag({"akvorado_metrics": {"outlet": "https://example.invalid"}})
        for reading in (disk, lag):
            self.assertEqual(reading["label"], "UNKNOWN")
            self.assertIsNone(reading["value"])
            self.assertNotIn(MARKER, str(reading))

    def test_calibration_retains_prediction_without_error_details(self):
        with patch.object(capacity, "workload_series", side_effect=RuntimeError(MARKER)):
            result = capacity.series_or_empty(None, {}, 1, 2)
        self.assertEqual(result[:4], ({}, [], {}, None))
        self.assertTrue(result[4])
        self.assertNotIn("RuntimeError", result[4])
        self.assertNotIn(MARKER, result[4])
        with (patch.object(capacity, "get_state", return_value=({"pred": {"cpu": 3}}, None)),
              patch.object(capacity, "observe", side_effect=RuntimeError(MARKER)), patch.object(capacity, "set_state") as state):
            self.assertIsNone(capacity.record_calibration(None, None, {}))
        saved = state.call_args.args[2]
        self.assertEqual(saved["pred"], {"cpu": 3})
        self.assertTrue(saved["error"])
        self.assertNotIn(MARKER, str(saved))


class GeoPrivacy(unittest.TestCase):
    def test_database_errors_and_health_page_omit_details(self):
        from netmon import geoblocks, geocity
        country = geoblocks.Geo(path="/" + MARKER)
        with (patch.object(country, "_reader", side_effect=OSError(MARKER)),
              patch.object(geocity.GEO, "_reader", side_effect=OSError(MARKER)),
              patch.object(views, "blocks", return_value=SimpleNamespace(geo=country))):
            for source in (geocity.GEO, country):
                result = source.provenance()
                self.assertIsNone(result["database"])
                self.assertTrue(result["error"])
                self.assertNotIn(MARKER, str(result))
            self.assertEqual(country.cc("192.0.2.9"), "")
            self.assertNotIn(MARKER, country.error)
            self.assertNotIn(MARKER, views.geo_sources())
            self.assertIn("no city database", views.geo_sources())

    def test_metadata_failure_and_valid_attribution(self):
        from netmon import geoblocks, geocity
        meta = SimpleNamespace(database_type="fixture", build_epoch=86400)
        for source in (geocity.CityGeo(), geoblocks.Geo(path="/" + MARKER)):
            reader = Mock()
            reader.metadata.side_effect = [ValueError(MARKER), meta]
            with patch.object(source, "_reader", return_value=reader):
                unavailable = source.provenance()
                self.assertIsNone(unavailable["database"])
                self.assertNotIn(MARKER, str(unavailable))
                result = source.provenance()
                self.assertEqual((result["database"], result["built"]), ("fixture", "1970-01-02"))
                self.assertNotIn(MARKER, str(result))
                if isinstance(source, geocity.CityGeo):
                    self.assertEqual(result["attribution"], geocity.ATTRIBUTION)

    def test_refresh_state_omits_transport_errors_and_keeps_old_database(self):
        import os
        import tempfile
        from pathlib import Path
        from netmon import geocity
        with (tempfile.TemporaryDirectory() as tmp, patch.object(geocity, "set_state") as save,
              patch.object(geocity, "get_state", return_value=(None, 0))):
            path = Path(tmp) / "city.mmdb"
            path.write_bytes(b"last good fixture")
            os.utime(path, (1, 1))
            fetch = Mock(side_effect=OSError(MARKER))
            st = geocity.refresh(None, now=1790000000, fetch=fetch, path=str(path))
            self.assertEqual(fetch.call_count, 2)
            self.assertTrue(st["ok"] and st["error"])
            self.assertNotIn(MARKER, str(st))
            self.assertNotIn(MARKER, str(save.call_args))
            self.assertEqual(path.read_bytes(), b"last good fixture")

    def test_rule_list_failure_stays_unknown_in_cache(self):
        from netmon import geoblocks
        enforcer = Mock(side_effect=RuntimeError(MARKER))
        blocks = geoblocks.Blocks(None, None, None, enforcer)
        for _ in range(2):
            rules = blocks.rules({"id": "fixture"})
            self.assertFalse(rules["known"])
            self.assertTrue(rules["error"])
            self.assertNotIn(MARKER, str(rules))
        enforcer.assert_called_once()

    def test_legacy_refresh_error_is_private_during_backoff(self):
        from netmon import geocity
        previous = {"tried": 1790000000, "ok": False, "error": MARKER}
        with patch.object(geocity, "get_state", return_value=(previous, 0)):
            fetch = Mock()
            st = geocity.refresh(None, now=1790000060, fetch=fetch, path="missing.mmdb")
            fetch.assert_not_called()
            self.assertTrue(st["error"])
            self.assertFalse(st["ok"])
            self.assertNotIn(MARKER, str(st))


class IntelPrivacy(unittest.TestCase):
    def render(self, query_result, state, msg=""):
        from netmon import intel
        with (patch.object(intel, "user_of", return_value=("viewer", "viewer")),
              patch.object(intel, "cfg", sites=[]), patch.object(intel, "tabs", return_value=""),
              patch.object(intel.tr, "settings", return_value={"url": "https://example.org"}),
              patch.object(intel.tr, "data", return_value=state), patch.object(intel.tr, "lookup", return_value=[]),
              patch("netmon.access.ch_restrict", return_value=("query", {})),
              patch.object(intel.ch, "query", side_effect=[query_result]) as query,
              patch.object(intel, "page", side_effect=lambda req, title, body, *a, **kw: body)):
            body = intel.intel_page(None, msg)
        query.assert_called_once_with("query", {})
        return body

    def test_ids_failure_is_private_and_distinct_from_no_matches(self):
        body = self.render(RuntimeError(MARKER), {})
        self.assertNotIn(MARKER, body)
        self.assertIn("IDS alert data is unavailable", body)
        self.assertNotIn("No IDS alert", body)
        self.assertNotIn("0 CVE id(s)", body)
        empty = self.render([], {})
        self.assertIn("No IDS alert", empty)
        self.assertIn("0 CVE id(s)", empty)
        self.assertIn("1 CVE id(s)", self.render([{"c": "CVE-2025-1234"}], {}))

    def test_cached_feed_errors_and_old_redirects_are_private(self):
        body = self.render([], {"error": MARKER}, "Fetch failed: " + MARKER)
        self.assertNotIn(MARKER, body)
        self.assertIn("Last fetch failed", body)
        self.assertIn("Fetched.", self.render([], {}, "fetched"))

    def test_admin_redirects_and_audit_hide_failure_details(self):
        from netmon import intel
        with (patch.object(intel, "need", return_value="tester") as need, patch.object(intel, "check_csrf") as check,
              patch.object(intel, "audit") as audit, patch.object(intel.tr, "refresh", return_value={"error": MARKER}),
              patch.object(intel.tr, "save_settings", side_effect=ValueError(MARKER))):
            for handler, code in [(intel.intel_refresh, "fetch-failed"), (intel.intel_settings, "invalid")]:
                need.reset_mock()
                check.reset_mock()
                response = handler(None, csrf="token", **({"interval_hours": "6"} if code == "invalid" else {}))
                need.assert_called_once_with(None, "admin")
                check.assert_called_once_with(None, "token")
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], "/netmon/threat-intel?msg=" + code)
                self.assertNotIn(MARKER, str(audit.call_args_list))
        audit.assert_called_once_with(intel.conn, "tester", "threatintel_refresh", {"ok": False})

    def test_successful_admin_actions_keep_status_and_audit(self):
        from netmon import intel
        settings = {"interval_hours": 12}
        with (patch.object(intel, "need", return_value="tester"), patch.object(intel, "check_csrf"),
              patch.object(intel, "audit") as audit, patch.object(intel.tr, "refresh", return_value={"error": ""}),
              patch.object(intel.tr, "save_settings", return_value=settings)):
            response = intel.intel_settings(None, interval_hours="12", csrf="token")
            self.assertEqual(response.headers["location"], "/netmon/threat-intel?msg=saved")
            audit.assert_called_once_with(intel.conn, "tester", "threatintel_settings", settings)
            response = intel.intel_refresh(None, csrf="token")
            self.assertEqual(response.headers["location"], "/netmon/threat-intel?msg=fetched")
            audit.assert_called_with(intel.conn, "tester", "threatintel_refresh", {"ok": True})

    def test_health_keeps_failure_and_degraded_states_private(self):
        from netmon import health, threatradar
        with (patch.object(threatradar, "settings", return_value={"enabled": True, "interval_hours": 6}),
              patch.object(threatradar, "data") as data):
            for fetched, expected in [(0, "fail"), (time.time(), "warn")]:
                with self.subTest(expected=expected):
                    data.return_value = {"error": MARKER, "fetched": fetched}
                    status = health.Health.c_threatintel(SimpleNamespace(conn=None))
                    self.assertEqual(status["state"], expected)
                    self.assertNotIn(MARKER, str(status))
                    self.assertIn("fetch failed", str(status))
