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
    def test_report_never_proves_known_regression_by_itself(self) -> None:
        self.assertEqual(known_regression.assess_run("completed", 0),
                         "not_reproduced_in_this_run")
        self.assertEqual(known_regression.assess_run("completed", 1),
                         "unverified_panic_candidate")
        self.assertEqual(known_regression.assess_run("completed", 3),
                         "unverified_panic_candidate")
        self.assertEqual(known_regression.assess_run("timed_out", 1), "timed_out")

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
