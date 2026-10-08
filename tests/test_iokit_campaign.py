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
print('fake run completed')
""")
            binary.chmod(0o700)
            targets = root / "targets.tsv"
            targets.write_text("MockService\t0\tMockName\n")
            output = root / "campaign"
            argv = ["campaign.py", "--binary", str(binary), "--targets", str(targets),
                    "--root", str(output), "--cycles", "2", "--per-target-seconds", "1"]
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
                empty_reports = root / "reports"
                empty_reports.mkdir(exist_ok=True)
                subprocess.run([sys.executable, str(ROOT / "scripts/collect-panics.py"),
                                str(run), "--reports-dir", str(empty_reports)],
                               capture_output=True, text=True, check=True)
                manifest = json.loads((run / "panics/manifest.json").read_text())
                self.assertEqual(manifest["attribution"]["status"], "bounded_time_window")
                self.assertEqual(manifest["validation_status"], "no_panic_report")


if __name__ == "__main__":
    unittest.main()
