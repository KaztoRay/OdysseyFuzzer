"""Focused status tests for the bounded known-issue regression runner."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/known-regression.py"
SPEC = importlib.util.spec_from_file_location("known_regression", SCRIPT)
assert SPEC and SPEC.loader
known_regression = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(known_regression)


class KnownRegressionStatusTests(unittest.TestCase):
    def test_verified_environment_and_small_per_issue_budget(self) -> None:
        issue = known_regression.CATALOG["CVE-2024-27815"]
        self.assertFalse(known_regression.environment_check(issue, "arm64", "27.0.1")[
            "verified"])
        self.assertEqual(known_regression.environment_check(
            issue, "arm64", "27.0.1")["reasons"], [
                "architecture_outside_verified_range",
                "macos_version_outside_verified_range"])
        self.assertTrue(known_regression.environment_check(
            issue, "x86_64", "14.4")["verified"])
        self.assertTrue(known_regression.environment_check(
            issue, "x86_64", "14.4.0")["verified"])
        self.assertFalse(known_regression.environment_check(
            issue, "x86_64", None)["verified"])
        self.assertEqual(known_regression.limit_iterations(issue, None), 1)
        self.assertEqual(known_regression.limit_iterations(issue, 200000), 16)
        key_store = known_regression.CATALOG["CVE-2026-20637"]
        self.assertTrue(known_regression.environment_check(
            key_store, "arm64", "26.2")["verified"])
        self.assertFalse(known_regression.environment_check(
            key_store, "arm64", "27.0.1")["verified"])
        self.assertEqual(known_regression.limit_iterations(key_store, 200000), 512)

    def test_batch_skips_unverified_host_and_missing_binary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            catalog_path = root / "catalog.json"
            catalog_path.write_text(json.dumps(known_regression.CATALOG))
            batch = root / "batch"
            with mock.patch.object(known_regression, "CATALOG_PATH", catalog_path), \
                    mock.patch.object(known_regression, "BINARIES", {}), \
                    mock.patch.object(known_regression.platform, "machine",
                                      return_value="arm64"), \
                    mock.patch.object(known_regression, "macos_version",
                                      return_value="27.0.1"):
                summary = known_regression.run_batch(batch, 5, None, resume=False)
            self.assertEqual(summary["state"], "completed")
            statuses = {item["known_issue_id"]: item["status"]
                        for item in summary["results"]}
            self.assertEqual(statuses["CVE-2024-27815"],
                             "skipped_outside_verified_environment")
            self.assertEqual(statuses["CVE-2024-44285"],
                             "skipped_missing_binary")
            self.assertEqual(statuses["CVE-2026-20637"],
                             "skipped_outside_verified_environment")

    def test_batch_explains_an_unimplemented_public_issue(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            catalog_path = root / "catalog.json"
            catalog = {"CVE-2099-12345": {
                "classification": "previously_disclosed",
                "runner": {"status": "no_public_reproducer",
                           "reason": "No reviewable reproducer is available"},
            }}
            catalog_path.write_text(json.dumps(catalog))
            with mock.patch.object(known_regression, "CATALOG", catalog), \
                    mock.patch.object(known_regression, "CATALOG_PATH", catalog_path), \
                    mock.patch.object(known_regression, "BINARIES", {}), \
                    mock.patch.object(known_regression, "macos_version",
                                      return_value="27.0.1"):
                summary = known_regression.run_batch(root / "batch", 5, None,
                                                     resume=False)
            self.assertEqual(summary["results"][0]["status"],
                             "skipped_no_public_reproducer")
            self.assertEqual(summary["results"][0]["reason"],
                             "No reviewable reproducer is available")

    def test_explicit_case_requires_override_outside_verified_host(self) -> None:
        argv = ["known-regression.py", "run", "--id", "CVE-2024-27815"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(known_regression.platform, "machine",
                                  return_value="arm64"), \
                mock.patch.object(known_regression, "macos_version",
                                  return_value="27.0.1"), \
                mock.patch.object(known_regression.subprocess, "Popen") as launch, \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as stopped:
                known_regression.main()
        self.assertEqual(stopped.exception.code, 2)
        launch.assert_not_called()

    def test_resume_never_replays_active_case(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            catalog_path = root / "catalog.json"
            catalog_path.write_text(json.dumps(known_regression.CATALOG))
            batch = root / "batch"
            batch.mkdir()
            active = batch / "CVE-2024-27815"
            active.mkdir()
            (active / "run-start").write_text("known_issue_id=CVE-2024-27815\n")
            with mock.patch.object(known_regression, "CATALOG_PATH", catalog_path):
                summary = known_regression.batch_summary(batch, 5, None)
            summary["active_id"] = "CVE-2024-27815"
            summary["active_environment"] = known_regression.environment_check(
                known_regression.CATALOG["CVE-2024-27815"], "x86_64", "14.4")
            summary["active_binary_sha256"] = "a" * 64
            (batch / "summary.json").write_text(json.dumps(summary))
            with mock.patch.object(known_regression, "CATALOG_PATH", catalog_path), \
                    mock.patch.object(known_regression, "BINARIES", {}), \
                    mock.patch.object(known_regression.platform, "machine",
                                      return_value="arm64"), \
                    mock.patch.object(known_regression, "macos_version",
                                      return_value="27.0.1"), \
                    mock.patch.object(known_regression, "collect",
                                      return_value=({}, None, None)), \
                    mock.patch.object(known_regression, "run_issue") as replay:
                resumed = known_regression.run_batch(batch, 5, None, resume=True)
            replay.assert_not_called()
            self.assertEqual(resumed["results"][0]["status"],
                             "interrupted_run_unverified")
            self.assertEqual(resumed["state"], "completed")
            self.assertFalse((active / "run-end").exists())
            interrupted = json.loads((active / "result.json").read_text())
            self.assertEqual(interrupted["environment"]["macos_version"], "14.4")
            self.assertFalse(interrupted["outside_verified_environment"])
            self.assertEqual(interrupted["binary_sha256"], "a" * 64)

    def test_report_never_proves_known_regression_by_itself(self) -> None:
        self.assertEqual(known_regression.assess_run("completed", 0),
                         "not_reproduced_in_this_run")
        self.assertEqual(known_regression.assess_run("completed", 1),
                         "unverified_panic_candidate")
        self.assertEqual(known_regression.assess_run("completed", 3),
                         "unverified_panic_candidate")
        self.assertEqual(known_regression.assess_run("timed_out", 1), "timed_out")

    def test_incomplete_collection_cannot_be_a_negative_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary)
            (workdir / "run-start").write_text("known_issue_id=CVE-2024-44285\n")

            def fake_collect(command, **kwargs):
                del kwargs
                panics = workdir / "panics"
                panics.mkdir()
                (panics / "manifest.json").write_text(json.dumps({
                    "reports": [],
                    "collection_errors": ["report changed while being read"],
                    "attribution": {"status": "bounded_time_window"},
                }))
                return subprocess.CompletedProcess(command, 0, "", "")

            with mock.patch.object(known_regression.subprocess, "run",
                                   side_effect=fake_collect):
                manifest, triage, error = known_regression.collect(workdir)
            self.assertEqual(manifest["reports"], [])
            self.assertIsNone(triage)
            self.assertIn("incomplete", error)

    def test_post_fix_report_remains_unverified_in_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "known-44285"
            binary.write_bytes(b"test binary")
            workdir = root / "run"

            class FakeProcess:
                returncode = 0

                def communicate(self, timeout: int):
                    del timeout
                    (workdir / "run-start").write_text("known_issue_id=CVE-2024-44285\n")
                    (workdir / "input.bin").write_bytes(b"known input")
                    return "completed", ""

            def fake_run(command, **kwargs):
                del kwargs
                if Path(command[1]).name == "collect-panics.py":
                    panics = workdir / "panics"
                    panics.mkdir()
                    (panics / "manifest.json").write_text(json.dumps({
                        "reports": [{"sha256": "a" * 64}],
                        "attribution": {"status": "bounded_time_window"},
                    }))
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 0,
                    json.dumps({"new_findings": [{"classification":
                        "known_path_unverified_signature"}]}), "")

            argv = ["known-regression.py", "run", "--id", "CVE-2024-44285",
                    "--workdir", str(workdir)]
            with mock.patch.object(known_regression, "ROOT", root), \
                    mock.patch.dict(known_regression.BINARIES,
                                    {"CVE-2024-44285": binary}), \
                    mock.patch.object(known_regression, "macos_version", return_value="27.0.1"), \
                    mock.patch.object(known_regression.subprocess, "Popen",
                                      return_value=FakeProcess()), \
                    mock.patch.object(known_regression.subprocess, "run", side_effect=fake_run), \
                    mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(known_regression.main(), 0)

            result = json.loads((workdir / "result.json").read_text())
            self.assertEqual(result["status"], "unverified_panic_candidate")
            self.assertEqual(result["panic_attribution"], "unverified")
            self.assertEqual(result["report_time_window"], "bounded_time_window")
            self.assertEqual(result["classification"], "previously_disclosed")
            self.assertTrue((workdir / "run-end").is_file())


if __name__ == "__main__":
    unittest.main()
