"""Synthetic file handoff checks, with no Docker, network or live credentials."""
import io
import json
import os
import runpy
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from bench import bench

with patch.dict(sys.modules, {"httpx": Mock(spec=[])}):
    from demo import seed


class OutputPermissions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.private = self.root / "secrets"
        self.password = self.private / "admin_password"
        self.key = self.private / "master.key"
        dirs = patch.multiple(seed, DATA=str(self.root / "data"), SECRETS=str(self.private))
        dirs.start()
        self.addCleanup(dirs.stop)

    def test_private_secrets_and_legacy_upgrade(self):
        old = os.umask(0)
        try:
            seed.write_files()
        finally:
            os.umask(old)
        for path in (self.password, self.key):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        values = [p.read_bytes() for p in (self.password, self.key)]
        self.assertTrue(all(values))
        # Reproduce a seed volume that predates the owner-only policy.
        self.password.unlink()
        self.password.write_bytes(values[0])
        seed.write_files()
        self.assertEqual(stat.S_IMODE(self.password.stat().st_mode), 0o400)
        self.assertEqual([p.read_bytes() for p in (self.password, self.key)], values)

    def test_secret_symlinks_rejected(self):
        target = self.root / "unrelated"
        target.write_text("untouched")
        self.private.mkdir()
        for path in (self.password, self.key):
            path.symlink_to(target)
            with self.assertRaises(OSError):
                seed.write_files()
            self.assertEqual(target.read_text(), "untouched")
            path.unlink()


    def test_invalid_existing_secret_fails_closed(self):
        self.private.mkdir()
        self.password.touch()
        with self.assertRaises(OSError):
            seed.write_files()
        self.password.write_text("sample")
        os.link(self.password, self.root / "alias")
        with self.assertRaises(OSError):
            seed.write_files()

    def test_seed_logs_do_not_contain_password(self):
        log = io.StringIO()
        with patch.object(sys, "argv", ["seed.py", "init"]), patch.object(seed, "ch", return_value="1"), \
                patch.object(seed, "schema"), patch.object(seed, "seed_db"), patch.object(os, "geteuid", return_value=10001), redirect_stdout(log):
            seed.main()
        self.assertNotIn(self.password.read_text(), log.getvalue())

    def test_report_replaces_only_its_own_directory_entry(self):
        data = {"ts": 0, "scope": "component"}
        report = Path(bench.write(str(self.root), data))
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
        target = self.root / "other"
        target.write_text("untouched")
        report.unlink()
        report.symlink_to(target)
        bench.write(str(self.root), data)
        self.assertEqual(target.read_text(), "untouched")
        self.assertFalse(report.is_symlink())
        self.assertEqual(json.loads(report.read_text()), data)
        with self.assertRaises(TypeError):
            bench.write(str(self.root), dict(data, bad=object()))
        self.assertEqual(json.loads(report.read_text()), data)
        self.assertEqual(set(self.root.iterdir()), {report, target})

    def test_default_root_report_goes_to_app_only(self):
        with patch.object(bench, "DEFAULT_OUTPUT", str(self.root)), \
                patch.object(os, "geteuid", return_value=0), patch.object(os, "fchown") as handoff:
            bench.write(str(self.root), {"ts": 0, "scope": "pipeline"})
            handoff.assert_called_once()
            self.assertEqual(handoff.call_args.args[1:], (10001, 10001))


class HostOutputPermissions(unittest.TestCase):
    """Only use synthetic inputs. Do not run host commands or change real ownership."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "snapshot.json"
        helpers = Path(__file__).resolve().parents[1] / "host"
        self.sites = runpy.run_path(str(helpers / "netmon-apply-sites"))["status"]
        self.info = runpy.run_path(str(helpers / "netmon-hostinfo"))["main"]
        self.sites.__globals__["STATUS"] = str(self.path)
        self.info.__globals__.update(OUT=str(self.path), DEFAULT_OUT=str(self.path), run=Mock(return_value=""),
                                     lscpu=Mock(return_value={}), nics=Mock(return_value=[]), disks=Mock(return_value=[]),
                                     containers=Mock(return_value=[]), kafka=Mock(return_value={}))

    def test_private_replacement_and_owner(self):
        for writer, field in ((self.info, "nics"), (self.sites, "applied_at")):
            with self.subTest(field=field):
                old = os.umask(0)
                try:
                    self.path.unlink(missing_ok=True)
                    self.path.write_text("{}")
                    with patch.object(os, "geteuid", return_value=0), patch.object(os, "fchown") as handoff, patch.object(os, "chown"):
                        writer()
                finally:
                    os.umask(old)
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
                self.assertIn(field, json.loads(self.path.read_text()))
                handoff.assert_called_once()
                self.assertEqual(handoff.call_args.args[1:], (10001, 10001))

    def test_symlinks_are_never_followed(self):
        target = self.root / "other"
        target.write_text('{"sample": 1}')
        legacy = self.root / "snapshot.json.tmp"
        legacy.symlink_to(target)
        for writer in (self.info, self.sites):
            self.path.symlink_to(target)
            with patch.object(os, "fchown"), patch.object(os, "chown"):
                writer()
            self.assertEqual(target.read_text(), '{"sample": 1}')
            self.assertFalse(self.path.is_symlink())
            self.assertTrue(legacy.is_symlink())
            self.path.unlink()
        self.info.__globals__["nics"].assert_called_once_with({})

    def test_failed_handoff_preserves_previous_result(self):
        self.path.write_text("{}")
        for writer in (self.info, self.sites):
            with patch.object(os, "geteuid", return_value=0), patch.object(os, "fchown", side_effect=PermissionError), \
                    patch.object(os, "chown", side_effect=PermissionError), self.assertRaises(PermissionError):
                writer()
            self.assertEqual(self.path.read_text(), "{}")
            self.assertEqual(set(self.root.iterdir()), {self.path})

    def test_custom_hostinfo_path_keeps_caller_ownership(self):
        self.info.__globals__["DEFAULT_OUT"] = str(self.root / "default")
        with patch.object(os, "geteuid", return_value=0), patch.object(os, "fchown") as handoff:
            self.info()
        handoff.assert_not_called()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)


class ConfigurationPermissions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = self.root / "config"
        helper = Path(__file__).resolve().parents[1] / "host" / "netmon-apply-sites"
        self.write = runpy.run_path(str(helper))["write_if_changed"]
        self.apply = self.write.__globals__["apply_caddy"]

    def test_new_file_private_even_under_permissive_umask(self):
        old = os.umask(0)
        try:
            self.assertTrue(self.write(str(self.config), "new"))
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)

    def test_replacement_never_adds_readers_or_loses_service_group(self):
        for mode in (0o600, 0o640, 0o644, 0o400):
            with self.subTest(mode=mode):
                self.config.unlink(missing_ok=True)
                self.config.write_text("old")
                self.config.chmod(mode)
                before = self.config.stat()
                self.assertTrue(self.write(str(self.config), "updated"))
                after = self.config.stat()
                self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))
                self.assertEqual(stat.S_IMODE(after.st_mode), mode)
                self.assertFalse(self.write(str(self.config), "updated"))
                self.assertEqual(self.config.stat().st_ino, after.st_ino)

    def test_refuse_to_drop_or_expand_custom_acl(self):
        self.config.write_text("previous")
        for acl in ([["system.posix_acl_access"]], [[], ["system.posix_acl_access"]]):
            with patch.object(os, "listxattr", side_effect=acl), self.assertRaises(self.write.__globals__["Invalid"]):
                self.write(str(self.config), "updated")
            self.assertEqual(self.config.read_text(), "previous")
            self.assertEqual(set(self.root.iterdir()), {self.config})

    def test_firewall_ceiling_cannot_add_group_read(self):
        self.config.touch(mode=0o600)
        self.write(str(self.config), "rules", 0o640)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.config.chmod(0o644)
        self.write(str(self.config), "other rules", 0o640)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o640)

    def test_destination_link_refused_without_touching_target(self):
        target = self.root / "unrelated"
        target.write_text("untouched")
        self.config.symlink_to(target)
        with self.assertRaises(OSError):
            self.write(str(self.config), "settings")
        self.assertEqual(target.read_text(), "untouched")
        self.assertTrue(self.config.is_symlink())

    def test_legacy_temp_path_is_never_opened(self):
        target = self.root / "unrelated"
        target.write_text("untouched")
        legacy = self.root / "config.netmon-tmp"
        legacy.symlink_to(target)
        self.write(str(self.config), "settings")
        self.assertEqual(target.read_text(), "untouched")
        self.assertTrue(legacy.is_symlink())

    def test_failed_replace_cleans_up_and_keeps_old_content(self):
        self.config.write_text("previous")
        with patch.object(os, "replace", side_effect=PermissionError), self.assertRaises(PermissionError):
            self.write(str(self.config), "uncommitted")
        self.assertEqual(self.config.read_text(), "previous")
        self.assertEqual(set(self.root.iterdir()), {self.config})

    def test_caddy_validation_and_rollback_use_private_files(self):
        self.config.write_text("previous")
        self.config.chmod(0o600)
        compose = self.root / "docker-compose.yml"
        compose.write_text("image: example.invalid/test")
        old_name = self.root / "config.netmon-new"
        old_name.write_text("unrelated")
        for fail_at in (0, 1):
            with self.subTest(fail_at=fail_at):
                run = Mock(side_effect=[None] * fail_at + [RuntimeError("synthetic"), None])
                with patch.dict(self.apply.__globals__, CADDY_DIR=str(self.root), CADDYFILE=str(self.config), run=run), self.assertRaises(RuntimeError):
                    self.apply("proposed")
                self.assertEqual(self.config.read_text(), "previous")
                self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
                self.assertEqual(set(self.root.iterdir()), {self.config, compose, old_name})
                self.assertEqual(old_name.read_text(), "unrelated")
