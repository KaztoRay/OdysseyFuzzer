"""End-to-end checks for durable collection and conservative panic grouping."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
COLLECT = ROOT / "scripts/collect-panics.py"
TRIAGE = ROOT / "scripts/triage-findings.py"


def run_script(script: Path, *arguments: str) -> dict | str:
    result = subprocess.run([sys.executable, str(script), *map(str, arguments)],
                            text=True, capture_output=True, check=True)
    return json.loads(result.stdout) if script == TRIAGE else result.stdout


def create_run(base: Path, name: str, started: float, *, known: bool = False) -> Path:
    directory = base / name
    directory.mkdir()
    text = "class=IOSurfacePublicAPI\nname=IOSurface\ntype=0\n"
    if known:
        text += "known_issue_id=CVE-2024-44285\n"
    marker = directory / "run-start"
    marker.write_text(text)
    os.utime(marker, (started, started))
    return directory


def create_report(directory: Path, name: str, text: str, modified: float) -> Path:
    path = directory / name
    path.write_text(text)
    os.utime(path, (modified, modified))
    return path


class PanicEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.base = Path(self.scratch.name)
        self.reports = self.base / "reports"
        self.reports.mkdir()
        self.now = time.time()

    def collect(self, directory: Path) -> dict:
        run_script(COLLECT, directory, "--reports-dir", self.reports)
        return json.loads((directory / "panics/manifest.json").read_text())

    def triage(self, root: Path) -> tuple[dict, sqlite3.Connection]:
        database = self.base / "findings.sqlite"
        result = run_script(TRIAGE, root, "--database", database)
        self.assertIsInstance(result, dict)
        connection = sqlite3.connect(database)
        self.addCleanup(connection.close)
        return result, connection

    def test_repeated_collection_keeps_original_manifest_and_input(self) -> None:
        run = create_run(self.base, "run", self.now - 100)
        pending = create_report(run, "pending-surface-0.case", "first input", self.now - 40)
        first_report = create_report(self.reports, "Kernel-first.panic", "first panic",
                                     self.now - 30)
        first = self.collect(run)
        first_path = run / "panics/collections" / first["collection_id"] / "manifest.json"
        first_bytes = first_path.read_bytes()
        copied_input = Path(first["last_pending_cases"][0]["path"])
        self.assertEqual(copied_input.read_text(), "first input")

        pending.write_text("second input")
        os.utime(pending, (self.now - 20, self.now - 20))
        create_report(self.reports, "Kernel-second.panic", "second panic", self.now - 10)
        second = self.collect(run)
        self.assertNotEqual(first["collection_id"], second["collection_id"])
        self.assertEqual(first_path.read_bytes(), first_bytes)
        self.assertEqual(copied_input.read_text(), "first input")
        self.assertEqual(len(second["reports"]), 2)
        self.assertEqual(len(list((run / "panics/collections").glob("*/manifest.json"))), 2)
        self.assertEqual(Path(first["reports"][0]["copy"]).read_bytes(), first_report.read_bytes())

    def test_run_end_excludes_later_reports(self) -> None:
        run = create_run(self.base, "bounded", self.now - 100)
        create_report(self.reports, "Kernel-during.panic", "during", self.now - 50)
        create_report(self.reports, "Kernel-after.panic", "after", self.now - 10)
        end = run / "run-end"
        end.write_text("completed\n")
        os.utime(end, (self.now - 20, self.now - 20))
        manifest = self.collect(run)
        self.assertEqual(manifest["attribution"]["status"], "bounded_time_window")
        self.assertEqual(len(manifest["reports"]), 1)
        self.assertTrue(manifest["reports"][0]["source"].endswith("Kernel-during.panic"))

    def test_one_report_can_be_observed_in_two_runs_without_double_finding(self) -> None:
        first = create_run(self.base, "first", self.now - 100)
        second = create_run(self.base, "second", self.now - 80)
        create_report(self.reports, "Kernel-shared.panic",
                      "panic(cpu 0 caller 0x1234): Kernel data abort at 0x9999\n"
                      "Kernel Extensions in backtrace:\ncom.apple.iokit.IOSurface\n",
                      self.now - 20)
        self.collect(first)
        self.collect(second)
        result, db = self.triage(self.base)
        self.assertEqual(len(result["new_findings"]), 1)
        self.assertEqual(result["new_findings"][0]["classification"],
                         "unattributed_panic_candidate")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM report_observations").fetchone()[0], 2)
        again = run_script(TRIAGE, self.base, "--database", self.base / "findings.sqlite")
        self.assertEqual(again["new_findings"], [])
        self.assertEqual(again["new_run_observations"], 0)

    def test_distinct_generic_fault_sites_are_not_merged(self) -> None:
        run = create_run(self.base, "generic", self.now - 100)
        for name, address in (("one", "0x1111"), ("two", "0x2222")):
            create_report(self.reports, f"Kernel-{name}.panic",
                          f"panic(cpu 0 caller 0xABC): Kernel data abort at {address}\n"
                          "Kernel Extensions in backtrace:\ncom.apple.iokit.IOSurface\n",
                          self.now - 20)
        self.collect(run)
        result, _ = self.triage(run)
        self.assertEqual(len(result["new_findings"]), 2)
        self.assertEqual({item["strength"] for item in result["new_findings"]},
                         {"exact_report"})

    def test_distinctive_repeat_panic_is_grouped_without_run_metadata(self) -> None:
        run = create_run(self.base, "repeat", self.now - 100)
        message = "IOSurface allocator detected duplicate release of a tracked surface"
        for index in (1, 2):
            create_report(self.reports, f"Kernel-repeat-{index}.panic",
                          f"panic(cpu {index} caller 0xABC{index}): {message}\n"
                          "Kernel Extensions in backtrace:\ncom.apple.iokit.IOSurface\n"
                          f"incident={index}\n", self.now - 20)
        self.collect(run)
        result, db = self.triage(run)
        self.assertEqual(len(result["new_findings"]), 1)
        self.assertEqual(result["new_findings"][0]["strength"],
                         "distinct_panic_text_and_kext")
        self.assertEqual(db.execute("SELECT occurrences FROM findings").fetchone()[0], 2)

    def test_changed_report_copy_is_rejected_by_manifest_checksum(self) -> None:
        run = create_run(self.base, "tampered", self.now - 100)
        create_report(self.reports, "Kernel-tampered.panic", "original report", self.now - 20)
        manifest = self.collect(run)
        Path(manifest["reports"][0]["copy"]).write_text("different report")
        result, db = self.triage(run)
        self.assertEqual(result["new_findings"], [])
        self.assertEqual(result["skipped_reports"], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)

    def test_known_path_needs_specific_signature_before_regression_label(self) -> None:
        run = create_run(self.base, "known", self.now - 100, known=True)
        create_report(self.reports, "Kernel-known.panic",
                      "panic(cpu 0 caller 0xABC): IOSurface unrelated failure in test\n"
                      "Kernel Extensions in backtrace:\ncom.apple.iokit.IOSurface\n",
                      self.now - 20)
        end = run / "run-end"
        end.write_text("completed\n")
        os.utime(end, (self.now - 10, self.now - 10))
        self.collect(run)
        result, _ = self.triage(run)
        self.assertEqual(result["new_findings"][0]["classification"],
                         "known_path_unverified_signature")

    def test_legacy_manifest_is_archived_before_latest_copy_changes(self) -> None:
        run = create_run(self.base, "legacy", self.now - 100)
        panics = run / "panics"
        panics.mkdir()
        original = b'{"reports": [], "run": {"class": "old"}}\n'
        (panics / "manifest.json").write_bytes(original)
        self.collect(run)
        archive = panics / "collections" / f"legacy-{hashlib.sha256(original).hexdigest()}"
        self.assertEqual((archive / "manifest.json").read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
