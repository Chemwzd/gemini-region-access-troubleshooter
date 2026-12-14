import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import audit_logs


CN_DENIAL = (
    b"E0115 09:05:00.000000 12 client.go:1] FetchConfig aicode.googleapis.com HTTP/2 403\n"
    b'{"reason":"LOCATION_NOT_ELIGIBLE","metadata":{"detectedLocation":"CN"}}\n'
    b"synthetic continuation data\n"
)
JP_DENIAL = CN_DENIAL.replace(b"09:05:00", b"09:06:00").replace(b'"CN"', b'"JP"')
TIMEOUT = b"W0115 09:07:00.000000 12 client.go:1] FetchConfig aicode.googleapis.com: i/o timeout\n"
LOCATION_TEXT = (
    b'E0115 09:11:00.000000 12 client.go:1] HTTP 400 FAILED_PRECONDITION: '
    b'User location is not supported for the API use\n'
)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.log = self.root / ".gemini/antigravity-cli/log/cli-20260115_090000.log"
        self.log.parent.mkdir(parents=True)
        self.args = argparse.Namespace(
            gemini_dir=self.root / ".gemini", scope="cli", region="CN",
            since=audit_logs.parse_time("2026-01-15T09:00:00"),
            until=audit_logs.parse_time("2026-01-15T10:00:00"),
            hours=None, all_dates=False, apply=False, show_paths=False,
            backup_root=self.root / "backups",
        )

    def test_read_only_reports_conflicts_and_omits_private_data(self):
        ambiguous = CN_DENIAL.replace(b"09:05:00", b"09:08:00") + b"Detected country: JP\n"
        rate_limit = CN_DENIAL.replace(b"09:05:00", b"09:09:00").replace(b"403", b"429")
        informational = CN_DENIAL.replace(b"E0115 09:05:00", b"I0115 09:10:00")
        outside = CN_DENIAL.replace(b"09:05:00", b"10:00:00")
        data = CN_DENIAL + JP_DENIAL + TIMEOUT + ambiguous + rate_limit + informational + outside
        self.log.write_bytes(data)

        report = audit_logs.run(self.args)

        self.assertEqual([item["line"] for item in report["matches"]], [1])
        self.assertEqual(len(report["review_needed"]), 3)
        self.assertIn("JP", report["review_needed"][0]["detected_locations"])
        self.assertEqual(report["coverage"][0]["records"], 6)
        self.assertEqual(report["coverage"][0]["fetch_config_timeouts"], 1)
        self.assertNotIn(str(self.root), json.dumps(report))
        self.assertNotIn("synthetic continuation data", json.dumps(report))
        self.assertEqual(self.log.read_bytes(), data)
        self.assertFalse(self.args.backup_root.exists())

    def test_apply_removes_only_confirmed_record_and_verifies_backup(self):
        data = CN_DENIAL + JP_DENIAL + TIMEOUT
        self.log.write_bytes(data)
        self.args.apply = True
        with patch.object(audit_logs, "check_idle") as safety_check:
            report = audit_logs.run(self.args)
        self.assertEqual(safety_check.call_count, 2)
        self.assertEqual(report["cleaned"][0]["removed_records"], 1)
        self.assertEqual(self.log.read_bytes(), JP_DENIAL + TIMEOUT)
        backup = self.args.backup_root / report["backup_dir"]
        manifest = json.loads((backup / "manifest.json").read_text())[str(self.log)]
        self.assertEqual((backup / manifest["backup"]).read_bytes(), data)
        self.assertEqual(manifest["original_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(manifest["cleaned_sha256"], hashlib.sha256(self.log.read_bytes()).hexdigest())
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)

    def test_location_text_is_reported_without_a_country_and_never_removed(self):
        data = CN_DENIAL + LOCATION_TEXT + TIMEOUT
        self.log.write_bytes(data)
        report = audit_logs.run(self.args)
        self.assertEqual(len(report["matches"]), 1)
        self.assertEqual(report["review_needed"][0]["reason"], "USER_LOCATION_NOT_SUPPORTED_TEXT")
        self.assertEqual(report["review_needed"][0]["detected_locations"], [])
        self.assertNotIn("User location is not supported", json.dumps(report))
        self.args.apply = True
        with patch.object(audit_logs, "check_idle"):
            audit_logs.run(self.args)
        self.assertEqual(self.log.read_bytes(), LOCATION_TEXT + TIMEOUT)
        self.args.apply = False
        report = audit_logs.run(self.args)
        self.assertEqual(report["matches"], [])
        self.assertEqual(len(report["review_needed"]), 1)

    def test_end_only_uses_the_day_before_the_exclusive_boundary(self):
        stale = CN_DENIAL.replace(b"0115 09:05:00", b"0114 08:59:59")
        self.log.write_bytes(stale + CN_DENIAL)
        self.args.since = None
        self.args.until = audit_logs.parse_time("2026-01-15T09:05:01")
        report = audit_logs.run(self.args)
        self.assertEqual(report["since"], "2026-01-14T09:05:01")
        self.assertEqual(len(report["matches"]), 1)

    def test_manifest_write_failure_keeps_log_and_does_not_block_next_file(self):
        second_log = self.log.with_name("cli-20260115_090001.log")
        for path in (self.log, second_log):
            path.write_bytes(CN_DENIAL + TIMEOUT)
        self.args.apply = True
        replace = Path.replace
        fail_once = True

        def replace_manifest(path, target):
            nonlocal fail_once
            if fail_once and target.name == "manifest.json":
                fail_once = False
                raise OSError("synthetic manifest error")
            return replace(path, target)

        with patch.object(audit_logs, "check_idle"), patch.object(Path, "replace", replace_manifest):
            report = audit_logs.run(self.args)
        self.assertEqual(self.log.read_bytes(), CN_DENIAL + TIMEOUT)
        self.assertEqual(second_log.read_bytes(), TIMEOUT)
        backup = self.args.backup_root / report["backup_dir"]
        self.assertEqual(list(backup.glob(".manifest-*")), [])
        self.assertEqual(len(json.loads((backup / "manifest.json").read_text())), 1)

    def test_busy_file_is_not_changed_or_backed_up(self):
        self.log.write_bytes(CN_DENIAL)
        self.args.apply = True
        active = subprocess.CompletedProcess([], 0, f"p{os.getpid()}\np{os.getpid() + 1}\n", "")
        with patch.object(audit_logs.shutil, "which", return_value="/usr/bin/lsof"), \
                patch.object(audit_logs.subprocess, "run", return_value=active):
            report = audit_logs.run(self.args)
        self.assertEqual(report["skipped"][0]["reason"], "log is open in another process")
        self.assertEqual(report["cleaned"], [])
        self.assertEqual(self.log.read_bytes(), CN_DENIAL)
        self.assertFalse(self.args.backup_root.exists())

    def test_symlink_is_never_followed(self):
        other = self.root / "other.log"
        other.write_bytes(CN_DENIAL)
        self.log.symlink_to(other)
        self.args.apply = True
        report = audit_logs.run(self.args)
        self.assertEqual(report["matches"], [])
        self.assertIn("symbolic link", report["skipped"][0]["reason"])
        self.assertEqual(other.read_bytes(), CN_DENIAL)

    def test_dated_file_can_cross_year_boundary(self):
        log = self.log.with_name("cli-20251231_235900.log")
        data = (TIMEOUT.replace(b"0115 09:07:00", b"1231 23:59:59")
                + CN_DENIAL.replace(b"0115 09:05:00", b"0101 00:00:00"))
        _, matches, _, coverage, _ = audit_logs.scan(log, data, 0, None, None, "CN")
        self.assertEqual(coverage["first"], "2025-12-31T23:59:59")
        self.assertEqual(matches[0][2]["time"], "2026-01-01T00:00:00")

    def test_only_docker_warning_on_proven_other_device_is_ignored(self):
        mount = "/run/docker/netns/" + "a" * 12
        warning = f"lsof: WARNING: can't stat() nsfs file system {mount}\n      Output information may be incomplete.\n"
        info = f"19 11 0:37 / {mount} rw - nsfs nsfs rw\n"
        with patch.object(audit_logs.sys, "platform", "linux"), \
                patch.object(Path, "read_text", return_value=info):
            different = audit_logs.relevant_lsof_diagnostics(warning + "other warning\n", os.makedev(8, 1))
            same = audit_logs.relevant_lsof_diagnostics(warning, os.makedev(0, 37))
        self.assertEqual(different, "other warning\n")
        self.assertEqual(same, warning)


if __name__ == "__main__":
    unittest.main()
