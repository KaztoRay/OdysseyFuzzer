"""IOKit campaign cycles keep evidence separate while reusing one target corpus."""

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


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/campaign.py"
SPEC = importlib.util.spec_from_file_location("iokit_campaign", SCRIPT)
assert SPEC and SPEC.loader
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)


class IOKitCampaignTests(unittest.TestCase):
    def test_adaptive_schedule_uses_recent_novelty_and_rotates_exploration(self) -> None:
        targets = [(f"Service{index}", 0, f"Name{index}") for index in range(8)]
        history = {target: [(0, 10.0)] for target in targets}
        history[targets[-1]] = [(20, 10.0)]
        schedules = [campaign.adaptive_schedule(targets, history, cycle)
                     for cycle in range(1, 5)]
        self.assertTrue(all(len(schedule) == len(targets) for schedule in schedules))
        self.assertEqual(sum(schedule.count(targets[-1]) for schedule in schedules), 8)
        explored = {target for schedule in schedules for target in schedule[:2]}
        self.assertEqual(explored, set(targets))
        self.assertEqual(campaign.adaptive_schedule(targets,
                         {target: [] for target in targets}, 1), targets)

    def test_scheduler_ignores_incomplete_runs_and_reads_summary(self) -> None:
        log = ("other output\nexecutions=100 rate=20.0/s corpus=7 new=4 "
               "success=80 unsupported=2 errors=0\n")
        self.assertEqual(campaign.feedback_observation(log, 10), (4, 5.0))
        self.assertEqual(campaign.feedback_observation(
            log + "output_mode=all output_corpus=8 output_new=3 "
            "output_probes=10/4096\n", 10), (4, 5.0))
        self.assertEqual(campaign.feedback_observation(
            log.replace("executions=100", "executions=3") +
            "output_mode=all output_corpus=8 output_new=2\n", 10),
            (4, 1.0))
        self.assertIsNone(campaign.feedback_observation(
            log + "output_mode=all output_new=101\n", 10))
        self.assertIsNone(campaign.feedback_observation(
            log + "output_mode=all output_new=9\n", 10))
        self.assertIsNone(campaign.feedback_observation("fake run completed", 10))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = ("Service", 0, "Name")
            runs = campaign.run_dir(root, *target) / "runs"
            complete = runs / "cycle-000001"
            complete.mkdir(parents=True)
            (complete / "campaign.log").write_text(log)
            (complete / "run-end").write_text("status=0\n")
            incomplete = runs / "cycle-000002"
            incomplete.mkdir()
            (incomplete / "campaign.log").write_text(log)
            newer = runs / "cycle-000003"
            newer.mkdir()
            (newer / "campaign.log").write_text(log.replace("new=4", "new=2"))
            (newer / "run-end").write_text("status=0\n")
            self.assertEqual(campaign.recent_history(root, [target], 10)[target],
                             [(4, 5.0), (2, 5.0)])
            (newer / "campaign.log").write_text(
                "noise\n" * 30000 + log.replace("new=4", "new=9") +
                "output_mode=all output_corpus=8 output_new=9\n")
            self.assertEqual(campaign.recent_history(root, [target], 10)[target],
                             [(4, 5.0), (9, 5.0)])

    def test_cycles_separate_evidence_and_share_corpus(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "fake-fuzzer"
            binary.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
args = sys.argv
run = Path(args[args.index('--workdir') + 1])
corpus = Path(args[args.index('--corpus-dir') + 1])
with (run / 'run-start').open('x') as marker:
    marker.write('class=MockService\\nname=MockName\\ntype=0\\n')
    marker.flush()
    os.fsync(marker.fileno())
corpus.mkdir(parents=True, exist_ok=True)
(corpus / 'shared.case').write_text('shared input')
(run / 'pending-0.case').write_text('last input')
(run / 'args.txt').write_text(' '.join(args))
print('fake run completed')
""")
            binary.chmod(0o700)
            targets = root / "targets.tsv"
            targets.write_text("MockService\t0\tMockName\n")
            output = root / "campaign"
            argv = ["campaign.py", "--binary", str(binary), "--targets", str(targets),
                    "--root", str(output), "--cycles", "2", "--per-target-seconds", "1",
                    "--adaptive-targets", "--output-feedback-all"]
            with mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(campaign.main(), 0)

            target = campaign.run_dir(output, "MockService", 0, "MockName")
            runs = sorted((target / "runs").iterdir())
            self.assertEqual(len(runs), 2)
            self.assertEqual([case.name for case in (target / "corpus").iterdir()],
                             ["shared.case"])
            self.assertFalse((target / "run-start").exists())
            for run in runs:
                self.assertTrue((run / "run-start").is_file())
                self.assertTrue((run / "run-end").is_file())
                self.assertTrue((run / "pending-0.case").is_file())
                self.assertTrue((run / "campaign.log").is_file())
                self.assertTrue((run / "selection.json").is_file())
                self.assertIn("--output-feedback-all", (run / "args.txt").read_text())
                empty_reports = root / "reports"
                empty_reports.mkdir(exist_ok=True)
                subprocess.run([sys.executable, str(ROOT / "scripts/collect-panics.py"),
                                str(run), "--reports-dir", str(empty_reports)],
                               capture_output=True, text=True, check=True)
                manifest = json.loads((run / "panics/manifest.json").read_text())
                self.assertEqual(manifest["attribution"]["status"], "bounded_time_window")
                self.assertEqual(manifest["validation_status"], "no_panic_report")

    def test_stuck_child_does_not_close_evidence_window(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "fake-fuzzer"
            binary.write_text("placeholder")
            targets = root / "targets.tsv"
            targets.write_text("MockService\t0\tMockName\n")
            output = root / "campaign"

            class StuckProcess:
                pid = 12345
                returncode = None

                def wait(self, timeout: int) -> int:
                    raise subprocess.TimeoutExpired("fake-fuzzer", timeout)

                def kill(self) -> None:
                    pass

            def start_stuck(command: list[str], **_kwargs: object) -> StuckProcess:
                run = Path(command[command.index("--workdir") + 1])
                (run / "run-start").write_text("started=1\n")
                return StuckProcess()

            argv = ["campaign.py", "--binary", str(binary), "--targets",
                    str(targets), "--root", str(output), "--cycles", "1",
                    "--per-target-seconds", "1"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(campaign.subprocess, "Popen",
                                      side_effect=start_stuck), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(campaign.main(), 1)
            run = next((campaign.run_dir(output, "MockService", 0,
                                         "MockName") / "runs").iterdir())
            self.assertFalse((run / "run-end").exists())
            self.assertIn("STUCK:", (run / "campaign.log").read_text())

    def test_failed_target_propagates_failure_after_preserving_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "fake-fuzzer"
            binary.write_text("placeholder")
            targets = root / "targets.tsv"
            targets.write_text("MockService\t0\tMockName\n")
            output = root / "campaign"

            class FailedProcess:
                returncode = 7

                def wait(self, timeout: int) -> int:
                    return self.returncode

            def start_failed(command: list[str], **_kwargs: object) -> FailedProcess:
                run = Path(command[command.index("--workdir") + 1])
                (run / "run-start").write_text("started=1\n")
                return FailedProcess()

            argv = ["campaign.py", "--binary", str(binary), "--targets",
                    str(targets), "--root", str(output), "--cycles", "1",
                    "--per-target-seconds", "1"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(campaign.subprocess, "Popen",
                                      side_effect=start_failed), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(campaign.main(), 1)
            run = next((campaign.run_dir(output, "MockService", 0,
                                         "MockName") / "runs").iterdir())
            self.assertIn("status=7", (run / "run-end").read_text())


if __name__ == "__main__":
    unittest.main()
