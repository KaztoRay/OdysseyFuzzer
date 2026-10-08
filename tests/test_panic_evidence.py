"""End-to-end checks for durable collection and conservative panic grouping."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
COLLECT = ROOT / "scripts/collect-panics.py"
TRIAGE = ROOT / "scripts/triage-findings.py"
TRIAGE_SPEC = importlib.util.spec_from_file_location("triage_findings", TRIAGE)
TRIAGE_MODULE = importlib.util.module_from_spec(TRIAGE_SPEC)
TRIAGE_SPEC.loader.exec_module(TRIAGE_MODULE)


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

    def test_nonfinite_collection_window_is_rejected(self) -> None:
        result = subprocess.run([sys.executable, str(COLLECT), str(self.base),
                                 "--since", "nan"], capture_output=True,
                                text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("finite timestamps", result.stderr)
        out_of_range = subprocess.run([sys.executable, str(COLLECT), str(self.base),
                                       "--since", "1e100"], capture_output=True,
                                      text=True, check=False)
        self.assertEqual(out_of_range.returncode, 2)
        self.assertIn("supported date range", out_of_range.stderr)

    def test_fifo_and_symlink_evidence_is_rejected_without_blocking(self) -> None:
        run = create_run(self.base, "special-paths", self.now - 100)
        regular = create_report(self.reports, "Kernel-regular.panic", "panic report",
                                self.now - 20)
        os.mkfifo(self.reports / "Kernel-fifo.panic")
        (self.reports / "Kernel-link.panic").symlink_to(regular)
        os.mkfifo(run / "pending-fifo.case")
        completed = subprocess.run([sys.executable, str(COLLECT), str(run),
                                    "--reports-dir", str(self.reports)],
                                   capture_output=True, text=True, check=False,
                                   timeout=30)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("incomplete panic evidence collection", completed.stderr)
        manifest = json.loads((run / "panics/manifest.json").read_text())
        self.assertEqual(len(manifest["reports"]), 1)
        self.assertEqual(len(manifest["last_pending_cases"]), 0)
        self.assertEqual(manifest["validation_status"], "incomplete_collection")
        self.assertEqual(len(manifest["collection_errors"]), 3)
        self.assertTrue(all("not a regular file" in error for error in
                            manifest["collection_errors"]))

        database = self.base / "incomplete-findings.sqlite"
        command = [sys.executable, str(TRIAGE), str(run),
                   "--database", str(database)]
        first = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(first.returncode, 1, first.stderr)
        grouped = json.loads(first.stdout)
        self.assertEqual(grouped["incomplete_collections"], 1)
        self.assertEqual(len(grouped["new_findings"]), 1)
        self.assertEqual(grouped["new_run_observations"], 1)

        repeated = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(repeated.returncode, 1, repeated.stderr)
        regrouped = json.loads(repeated.stdout)
        self.assertEqual(regrouped["incomplete_collections"], 1)
        self.assertEqual(regrouped["new_findings"], [])
        self.assertEqual(regrouped["new_run_observations"], 0)

        listed = subprocess.run([*command, "--list"], capture_output=True,
                                text=True, check=False)
        self.assertEqual(listed.returncode, 1, listed.stderr)
        self.assertEqual(len(json.loads(listed.stdout)), 1)
        self.assertIn("collection(s) were incomplete", listed.stderr)

    def test_existing_fifo_manifest_is_preserved_with_an_error_record(self) -> None:
        run = create_run(self.base, "fifo-manifest", self.now - 100)
        panics = run / "panics"
        panics.mkdir()
        alias = panics / "manifest.json"
        os.mkfifo(alias)
        completed = subprocess.run([sys.executable, str(COLLECT), str(run),
                                    "--reports-dir", str(self.reports)],
                                   capture_output=True, text=True, check=False,
                                   timeout=30)
        self.assertEqual(completed.returncode, 1)
        self.assertTrue(alias.is_fifo())
        immutable = list((panics / "collections").glob("*/manifest.json"))
        self.assertEqual(len(immutable), 1)
        manifest = json.loads(immutable[0].read_text())
        self.assertTrue(any("existing manifest path is not a regular file" in
                            error for error in manifest["collection_errors"]))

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

    def test_reviewed_mutex_stacks_group_across_slides_but_reject_extra_frame(self) -> None:
        run = create_run(self.base, "mutex-cluster", self.now - 100)
        offsets = (0x54218, 0x1e18f0, 0x1df714, 0x31f4, 0x5453c,
                   0x9859f0, 0x988e2c, 0x6bc98, 0x6a8060, 0x6a48b4,
                   0x6a5780, 0x68b734, 0x68be1c, 0x5da070, 0x6a4d9c,
                   0x688474, 0x69208c, 0x691fc0, 0x6a20e4, 0x796228,
                   0x1df7a8, 0x31f4)

        def sanitized_report(base: int, incident: int, *, variant: bool = False,
                             extra_kernel: bool = False) -> str:
            frames = list(offsets)
            if variant:
                frames[9] -= 0x68
            panic = (
                f"panic(cpu {incident} caller 0x{base + 0x988e2c:x}): "
                f"Mutex 0x{base + 0x1200000:x} is unexpectedly owned by "
                f"thread 0x{base + 0x1300000:x} @lock_mtx.c:165\n"
                "OS version: 26A434\n"
                "Kernel version: Darwin Kernel Version 27.0.0: "
                "xnu-13432.1.9~1/RELEASE_ARM64_T8112\n"
                "Kernel UUID: 95D4D299-EB6D-3F85-8B6D-B9F00605F492\n"
                f"Kernel text exec base: 0x{base:x}\n"
                "Panicked thread: 0x123, backtrace: 0x456\n" +
                "".join(f"  lr: 0x{base + offset:x}  fp: 0x123\n" for offset in frames) +
                (f"  lr: 0x{base + 0x20000000:x}  fp: 0x123\n"
                 if extra_kernel else "") +
                "  lr: 0x19296544c  fp: 0x0\n\n"
            )
            return json.dumps({"panicString": panic, "incident": incident})

        for index, (base, variant, extra_kernel) in enumerate(
            ((0xfffffe003f5c4000, False, False),
             (0xfffffe004f5c4000, False, False),
             (0xfffffe005f5c4000, True, False),
             (0xfffffe006f5c4000, False, True)), 1
        ):
            create_report(self.reports, f"Kernel-mutex-{index}.panic",
                          sanitized_report(base, index, variant=variant,
                                           extra_kernel=extra_kernel), self.now - 20)
        end = run / "run-end"
        end.write_text("completed\n")
        os.utime(end, (self.now - 10, self.now - 10))
        self.collect(run)
        result, db = self.triage(run)
        self.assertEqual(len(result["new_findings"]), 2)
        cluster = [item for item in result["new_findings"]
                   if item.get("internal_cluster_id")][0]
        self.assertEqual(cluster["strength"], "exact_normalized_kernel_stack")
        self.assertEqual(cluster["classification"], "unverified_panic_candidate")
        self.assertEqual(cluster["public_known_status"], "unconfirmed")
        self.assertEqual(cluster["security_impact"],
                         "confirmed_local_system_wide_availability_loss_on_26A434")
        self.assertIsNone(cluster["known_issue_id"])
        self.assertEqual(db.execute("SELECT occurrences FROM findings WHERE fingerprint=?",
                                    (cluster["fingerprint"],)).fetchone()[0], 3)
        self.assertEqual({item["strength"] for item in result["new_findings"]},
                         {"exact_normalized_kernel_stack", "exact_report"})
        self.assertEqual(len(cluster["positive_isolated_replay_cases"]), 5)
        self.assertEqual(
            cluster["positive_standalone_reproducer"]["panic_report_sha256"],
            "85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f"
        )
        non_admin = cluster["positive_non_admin_standalone_reproducer"]
        self.assertEqual(non_admin["target_account"], "nobody")
        self.assertEqual(non_admin["panic_process_uid"], 4294967294)
        self.assertEqual(non_admin["panic_process_gid"], 4294967294)
        self.assertEqual(non_admin["panic_process_parent"], "sudo")
        self.assertEqual(non_admin["sip_preflight"], "enabled_before_run")
        self.assertEqual(non_admin["panic_report_sha256"],
                         "2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb")
        self.assertEqual(non_admin["source_sha256"],
                         cluster["positive_standalone_reproducer"]["source_sha256"])
        self.assertEqual(non_admin["tested_binary_sha256"],
                         cluster["positive_standalone_reproducer"]["tested_binary_sha256"])
        self.assertEqual(
            TRIAGE_MODULE.REVIEWED_REPORTS[non_admin["panic_report_sha256"]],
            cluster["internal_cluster_id"]
        )

        # Older triagers stored each address-bearing panic as an exact-byte
        # finding. Reingesting the manifest folds only the three exact-stack
        # rows into the reviewed cluster and retains all report identities.
        legacy_db = self.base / "legacy-mutex.sqlite"
        with sqlite3.connect(legacy_db) as previous:
            previous.execute("CREATE TABLE findings (fingerprint TEXT PRIMARY KEY, "
                             "first_seen TEXT, last_seen TEXT, occurrences INTEGER, "
                             "classification TEXT, known_issue_id TEXT, signature TEXT, "
                             "strength TEXT, representative_report TEXT)")
            previous.execute("CREATE TABLE reports (sha256 TEXT PRIMARY KEY, "
                             "fingerprint TEXT, path TEXT, seen_at TEXT)")
            for report in sorted((run / "panics/reports").glob("*.panic")):
                digest = hashlib.sha256(report.read_bytes()).hexdigest()
                previous.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                                 (digest, "before", "before", 1, "unverified_new_candidate",
                                  None, "old signature", "exact_report", str(report)))
                previous.execute("INSERT INTO reports VALUES (?,?,?,?)",
                                 (digest, digest, str(report), "before"))
        run_script(TRIAGE, run, "--database", legacy_db)
        with sqlite3.connect(legacy_db) as migrated:
            self.assertEqual(migrated.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 2)
            self.assertEqual(migrated.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 4)
            self.assertEqual(migrated.execute("SELECT occurrences FROM findings "
                                              "WHERE fingerprint=?",
                                              (cluster["fingerprint"],)).fetchone()[0], 3)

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
        self.assertIsNone(result["new_findings"][0]["known_issue_id"])

    def test_exact_reviewed_signature_is_required_for_known_identity(self) -> None:
        message = "IOSurface allocator detected duplicate release of a tracked surface"
        report = (f"panic(cpu 2 caller 0xABC): {message}\n"
                  "Kernel Extensions in backtrace:\ncom.apple.iokit.IOSurface\n")
        issue = {"component": "IOSurfaceRoot", "fixed_macos_version": "15.1",
                 "panic_signatures": [{"type": "exact", "value": message,
                                       "evidence_url": "https://example.org/advisory"}]}
        bounded = {"status": "bounded_time_window"}
        with mock.patch.object(TRIAGE_MODULE, "KNOWN", {"CVE-TEST": issue}):
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, report, {"macos": "ProductVersion: 15.1"}, bounded)[:2],
                ("possible_post_fix_regression", "CVE-TEST"))
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, report + "irrelevant suffix\n", {}, bounded)[0],
                "known_path_unverified_version")
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, report.replace(message, message + " in another path"),
                {"macos": "ProductVersion: 15.1"}, bounded)[0],
                "unverified_new_candidate")
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, report, {"macos": "ProductVersion: 15.1"},
                {"status": "unbounded_time_window"})[0],
                "unattributed_panic_candidate")
        second = dict(issue, panic_signatures=issue["panic_signatures"])
        with mock.patch.object(TRIAGE_MODULE, "KNOWN", {"CVE-TEST": issue,
                                                        "CVE-OTHER": second}):
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, report, {"macos": "ProductVersion: 15.1"}, bounded)[0],
                "unverified_new_candidate")
        unix_issue = {"component": "Kernel / AF_UNIX datagram socket",
                      "panic_component_hints": ["sbconcat_mbufs"],
                      "fixed_macos_version": "14.5", "panic_signatures": []}
        with mock.patch.object(TRIAGE_MODULE, "KNOWN", {"CVE-UNIX": unix_issue}):
            self.assertEqual(TRIAGE_MODULE.classify_details(
                "CVE-UNIX", "panic(cpu 0 caller 0xABC): sbconcat_mbufs failure",
                {"macos": "ProductVersion: 14.4"}, bounded)[:2],
                ("known_path_unverified_signature", None))

    def test_reviewed_signature_requires_its_backtrace_extension(self) -> None:
        message = "[iokit.IOCommandGate]: element modified after free"
        issue = {"fixed_macos_version": "26.3", "panic_signatures": [{
            "type": "exact", "value": message,
            "required_kext": "com.apple.driver.AppleSEPKeyStore",
            "evidence_url": "https://example.org/researcher-panic-log"}]}
        prefix = f"panic(cpu 4 caller 0xABCD): {message}\n"
        matching = prefix + ("Kernel Extensions in backtrace:\n"
                             "com.apple.driver.AppleSEPKeyStore(2.0)\n")
        unrelated = prefix + ("Kernel Extensions in backtrace:\n"
                              "com.apple.driver.SomeOtherDriver(2.0)\n")
        bounded = {"status": "bounded_time_window"}
        environment = {"macos": "ProductVersion: 26.2"}
        with mock.patch.object(TRIAGE_MODULE, "KNOWN", {"CVE-TEST": issue}):
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, json.dumps({"panicString": matching}), environment,
                bounded)[:2], ("previously_disclosed_candidate", "CVE-TEST"))
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, unrelated, environment, bounded)[:2],
                ("unverified_new_candidate", None))
            self.assertEqual(TRIAGE_MODULE.classify_details(
                None, prefix + "AppleSEPKeyStore\n", environment, bounded)[:2],
                ("unverified_new_candidate", None))

    def test_later_bounded_observation_updates_finding_without_duplicate(self) -> None:
        run = create_run(self.base, "later-bounded", self.now - 100)
        create_report(self.reports, "Kernel-later.panic",
                      "panic(cpu 0 caller 0xABC): Kernel data abort at 0x9999\n",
                      self.now - 20)
        self.collect(run)
        first, db = self.triage(run)
        self.assertEqual(first["new_findings"][0]["classification"],
                         "unattributed_panic_candidate")
        end = run / "run-end"
        end.write_text("completed\n")
        os.utime(end, (self.now - 10, self.now - 10))
        self.collect(run)
        second, _ = self.triage(run)
        self.assertEqual(second["new_findings"], [])
        self.assertEqual(len(second["updated_findings"]), 1)
        self.assertEqual(second["updated_findings"][0]["classification"],
                         "unverified_new_candidate")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM report_observations").fetchone()[0], 2)

    def test_known_input_is_preserved_as_context_without_issue_match(self) -> None:
        run = create_run(self.base, "known-input", self.now - 100, known=True)
        (run / "input.bin").write_bytes(b"known-path-input")
        manifest = self.collect(run)
        evidence = manifest["known_regression"]
        self.assertEqual(evidence["id"], "CVE-2024-44285")
        self.assertEqual(evidence["evidence_status"],
                         "run_input_only_no_issue_identity")
        self.assertEqual(Path(evidence["input"]).read_bytes(), b"known-path-input")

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
