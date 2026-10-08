"""Persistent, conservative grouping of preserved ImageIO crash evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TRIAGE = ROOT / "scripts/triage-userland.py"


def crash(address: str, *, first_offset: int = 12,
          process: str = "odyssey-imageio") -> bytes:
    return (f"Process: {process} [123]\n"
            "OS Version: macOS 27.0.1 (26A434)\n"
            "Exception Type: EXC_BAD_ACCESS (SIGSEGV)\n"
            "Thread 0 Crashed:\n"
            f"0   ImageIO  {address} decode_header + {first_offset}\n"
            f"1   ImageIO  {address} create_image + 24\n"
            f"2   odyssey-imageio  {address} run_case + 8\n").encode()


def create_collection(base: Path, run_name: str, collection_id: str,
                      reports: list[bytes]) -> Path:
    root = base / run_name / "userland-crashes"
    saved = root / "reports"
    saved.mkdir(parents=True, exist_ok=True)
    entries = []
    for raw in reports:
        digest = hashlib.sha256(raw).hexdigest()
        report = saved / f"{digest}.crash"
        report.write_bytes(raw)
        entries.append({"copy": str(report), "sha256": digest,
                        "source_mtime_utc": "2026-10-08T00:00:00+00:00"})
    manifest = {
        "collection_id": collection_id,
        "run_id": hashlib.sha256(run_name.encode()).hexdigest(),
        "process": "odyssey-imageio",
        "run": {"harness": "imageio", "class": "ImageIOUserland"},
        "attribution": {"status": "bounded_time_window"},
        "reports": entries,
    }
    collection = root / "collections" / collection_id
    collection.mkdir(parents=True)
    path = collection / "manifest.json"
    path.write_text(json.dumps(manifest))
    (root / "manifest.json").write_text(json.dumps(manifest))
    return path


def triage(path: Path, database: Path, *, listing: bool = False) -> tuple[int, dict]:
    arguments = [sys.executable, str(TRIAGE), str(path), "--database", str(database)]
    if listing:
        arguments.append("--list")
    completed = subprocess.run(arguments, capture_output=True, text=True, check=False)
    return completed.returncode, json.loads(completed.stdout)


class UserlandTriageTests(unittest.TestCase):
    def test_one_report_in_two_runs_keeps_two_observations_without_realert(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            same_report = crash("0x100001234")
            create_collection(base, "run-a", "collection-a", [same_report])
            create_collection(base, "run-b", "collection-b", [same_report])
            database = base / "findings.sqlite"
            code, first = triage(base, database, listing=True)
            self.assertEqual(code, 0)
            self.assertEqual(len(first["new_groups"]), 1)
            self.assertEqual(first["new_run_observations"], 2)
            self.assertEqual(first["duplicate_reports_suppressed"], 1)
            self.assertEqual(first["findings"][0]["distinct_reports"], 1)
            self.assertEqual(first["findings"][0]["run_observations"], 2)
            with sqlite3.connect(database) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM observations")
                                 .fetchone()[0], 2)
                self.assertEqual(db.execute("SELECT COUNT(DISTINCT run_id) "
                                            "FROM observations").fetchone()[0], 2)
            code, second = triage(base, database)
            self.assertEqual(code, 0)
            self.assertEqual(second["new_groups"], [])
            self.assertEqual(second["repeat_groups"], [])
            self.assertEqual(second["new_run_observations"], 0)
            self.assertEqual(second["duplicate_reports_suppressed"], 0)

    def test_incomplete_collection_is_visible_without_discarding_saved_report(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            manifest_path = create_collection(base, "run", "collection-a",
                                              [crash("0x100001234")])
            manifest = json.loads(manifest_path.read_text())
            manifest["collection_errors"] = ["source report changed while reading"]
            manifest_path.write_text(json.dumps(manifest))
            code, result = triage(base, base / "findings.sqlite", listing=True)
            self.assertEqual(code, 1)
            self.assertEqual(result["incomplete_collections"], 1)
            self.assertEqual(len(result["new_groups"]), 1)
            self.assertEqual(len(result["findings"]), 1)

    def test_address_shift_groups_but_different_fault_site_stays_separate(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            create_collection(base, "run", "collection-a", [
                crash("0x100001234"), crash("0x200001234"),
                crash("0x300001234", first_offset=28)])
            code, result = triage(base, base / "findings.sqlite", listing=True)
            self.assertEqual(code, 0)
            self.assertEqual(len(result["new_groups"]), 2)
            self.assertEqual(sorted(group["distinct_reports"] for group in
                                    result["new_groups"]), [1, 2])
            self.assertEqual({group["strength"] for group in result["new_groups"]},
                             {"exception_and_three_frames"})
            self.assertEqual(len(result["findings"]), 2)

    def test_new_report_with_same_stable_stack_is_only_a_repeat(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            database = base / "findings.sqlite"
            create_collection(base, "run-a", "collection-a", [crash("0x100001234")])
            first_code, first = triage(base, database)
            self.assertEqual(first_code, 0)
            self.assertEqual(len(first["new_groups"]), 1)
            create_collection(base, "run-b", "collection-b", [crash("0x200001234")])
            second_code, second = triage(base, database, listing=True)
            self.assertEqual(second_code, 0)
            self.assertEqual(second["new_groups"], [])
            self.assertEqual(len(second["repeat_groups"]), 1)
            self.assertEqual(second["repeat_groups"][0]["distinct_reports"], 1)
            self.assertEqual(second["findings"][0]["distinct_reports"], 2)
            self.assertEqual(second["findings"][0]["run_observations"], 2)

    def test_mutated_or_wrong_process_report_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            manifest_path = create_collection(base, "run", "collection-a", [
                crash("0x100001234"), crash("0x200001234", process="other")])
            manifest = json.loads(manifest_path.read_text())
            tampered = Path(manifest["reports"][0]["copy"])
            tampered.write_bytes(crash("0x900001234"))
            code, result = triage(base, base / "findings.sqlite", listing=True)
            self.assertEqual(code, 1)
            self.assertEqual(result["new_groups"], [])
            self.assertEqual(result["skipped_reports"], 2)
            self.assertEqual(result["findings"], [])
            self.assertTrue(any("sha256 mismatch" in error for error in
                                result["errors"]))
            self.assertTrue(any("process is not odyssey-imageio" in error for error in
                                result["errors"]))

    def test_immutable_collection_directory_must_match_manifest_id(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            manifest_path = create_collection(base, "run", "collection-a",
                                              [crash("0x100001234")])
            manifest = json.loads(manifest_path.read_text())
            manifest["collection_id"] = "collection-other"
            manifest_path.write_text(json.dumps(manifest))
            code, result = triage(base, base / "findings.sqlite", listing=True)
            self.assertEqual(code, 1)
            self.assertEqual(result["new_groups"], [])
            self.assertEqual(result["skipped_manifests"], 1)
            self.assertTrue(any("collection directory and ID disagree" in error
                                for error in result["errors"]))


if __name__ == "__main__":
    unittest.main()
