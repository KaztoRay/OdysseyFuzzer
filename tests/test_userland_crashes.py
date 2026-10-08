"""Evidence and conservative dedup checks for userland crash collection."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/collect-userland-crashes.py"
SPEC = importlib.util.spec_from_file_location("collect_userland_crashes", SCRIPT)
assert SPEC and SPEC.loader
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


def report(process: str, address: str) -> str:
    return (f"Process: {process} [123]\n"
            "OS Version: macOS 27.0.1 (26A434)\n"
            "Exception Type: EXC_BAD_ACCESS (SIGSEGV)\n"
            "Thread 0 Crashed:\n"
            f"0   ImageIO  {address} decode_header + 12\n"
            f"1   ImageIO  {address} create_image + 24\n"
            f"2   odyssey-imageio  {address} run_case + 8\n")


class UserlandCrashEvidenceTests(unittest.TestCase):
    def test_nonfinite_collection_window_is_rejected(self) -> None:
        completed = subprocess.run([sys.executable, str(SCRIPT), "/no-such-run",
                                    "--since", "nan"], capture_output=True,
                                   text=True, check=False)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("finite timestamps", completed.stderr)
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            (run / "run-start").write_text("harness=imageio\n")
            out_of_range = subprocess.run([sys.executable, str(SCRIPT), str(run),
                                           "--since", "1e100"], capture_output=True,
                                          text=True, check=False)
            self.assertEqual(out_of_range.returncode, 2)
            self.assertIn("supported date range", out_of_range.stderr)

    def test_distinct_addresses_share_only_a_stable_three_frame_signature(self) -> None:
        first = report("odyssey-imageio", "0x100001234").encode()
        second = report("odyssey-imageio", "0x200001234").encode()
        first_key, strength = collector.crash_fingerprint(first, ".crash")
        second_key, _ = collector.crash_fingerprint(second, ".crash")
        self.assertEqual(strength, "exception_and_three_frames")
        self.assertEqual(first_key, second_key)
        incomplete = first.split(b"1   ImageIO", 1)[0]
        self.assertEqual(collector.crash_fingerprint(incomplete, ".crash")[1],
                         "exact_report")

    def test_ips_fingerprint_keeps_distinct_offsets_separate(self) -> None:
        def ips(first_offset: int, shifted_address: int) -> bytes:
            body = {
                "osVersion": {"build": "26A434"},
                "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
                "usedImages": [{"name": "ImageIO", "uuid": "fixed-image-uuid"}],
                "threads": [{"triggered": True, "frames": [
                    {"imageIndex": 0, "symbol": "decode", "imageOffset": first_offset,
                     "instructionAddr": shifted_address},
                    {"imageIndex": 0, "symbol": "create", "imageOffset": 500},
                    {"imageIndex": 0, "symbol": "run", "imageOffset": 900},
                ]}],
            }
            return (json.dumps({"procName": "odyssey-imageio"}) + "\n" +
                    json.dumps(body)).encode()

        first, strength = collector.crash_fingerprint(ips(100, 10000), ".ips")
        shifted, _ = collector.crash_fingerprint(ips(100, 20000), ".ips")
        distinct, _ = collector.crash_fingerprint(ips(120, 10000), ".ips")
        self.assertEqual(strength, "exception_and_three_frames")
        self.assertEqual(first, shifted)
        self.assertNotEqual(first, distinct)

    def test_collector_filters_process_and_preserves_pending_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "run"
            run.mkdir()
            start = run / "run-start"
            start.write_text("class=ImageIOUserland\nharness=imageio\n")
            pending = run / "pending-imageio-42.case"
            pending.write_bytes(b"OIMG-test-input")
            end = run / "run-end"
            end.write_text("status=0\n")
            reports = root / "reports"
            reports.mkdir()
            matching = reports / "odyssey-imageio.crash"
            matching.write_text(report("odyssey-imageio", "0x100001234"))
            unrelated = reports / "other.crash"
            unrelated.write_text(report("other-process", "0x100001234"))
            base = time.time() - 100
            for path, stamp in ((start, base), (matching, base + 10),
                                (unrelated, base + 10), (pending, base + 15),
                                (end, base + 20)):
                os.utime(path, (stamp, stamp))
            completed = subprocess.run([sys.executable, str(SCRIPT), str(run),
                                        "--reports-dir", str(reports)],
                                       capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            manifest = json.loads((run / "userland-crashes/manifest.json").read_text())
            self.assertEqual(manifest["attribution"]["status"], "bounded_time_window")
            self.assertEqual(len(manifest["reports"]), 1)
            self.assertEqual(manifest["reports"][0]["fingerprint_strength"],
                             "exception_and_three_frames")
            self.assertEqual(len(manifest["last_pending_cases"]), 1)
            self.assertEqual(Path(manifest["last_pending_cases"][0]["copy"]).read_bytes(),
                             b"OIMG-test-input")

    def test_fifo_and_symlink_reports_are_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "run"
            run.mkdir()
            marker = run / "run-start"
            marker.write_text("class=ImageIOUserland\nharness=imageio\n")
            reports = root / "reports"
            reports.mkdir()
            regular = reports / "odyssey-imageio.crash"
            regular.write_text(report("odyssey-imageio", "0x100001234"))
            os.mkfifo(reports / "odyssey-imageio-fifo.crash")
            (reports / "odyssey-imageio-link.crash").symlink_to(regular)
            os.mkfifo(run / "pending-imageio-42.case")
            os.utime(marker, (time.time() - 100, time.time() - 100))
            completed = subprocess.run([sys.executable, str(SCRIPT), str(run),
                                        "--reports-dir", str(reports)],
                                       capture_output=True, text=True, check=False,
                                       timeout=30)
            self.assertEqual(completed.returncode, 1, completed.stderr)
            manifest = json.loads((run / "userland-crashes/manifest.json").read_text())
            self.assertEqual(len(manifest["reports"]), 1)
            self.assertEqual(len(manifest["last_pending_cases"]), 0)
            self.assertEqual(len(manifest["collection_errors"]), 3)
            self.assertTrue(all("not a regular file" in error for error in
                                manifest["collection_errors"]))


if __name__ == "__main__":
    unittest.main()
