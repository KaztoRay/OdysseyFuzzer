"""Mach VM snapshot layout, determinism, and unsafe-import regression tests."""

from __future__ import annotations

import gzip
import importlib.util
import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/machvm-corpus.py"
SPEC = importlib.util.spec_from_file_location("machvm_corpus", SCRIPT)
assert SPEC and SPEC.loader
corpus_tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(corpus_tool)


def make_case(steps: list[tuple[int, int, int, int, int]],
              result: tuple[int, ...], *, version: int = 2) -> tuple[str, bytes]:
    data = bytearray(corpus_tool.CASE_SIZE)
    struct.pack_into("<4IQ", data, 0, corpus_tool.MAGIC, version,
                     len(steps), 0, 0)
    for index, step in enumerate(steps):
        struct.pack_into("<4BI", data, 24 + index * 8, *step)
    struct.pack_into("<10I", data, corpus_tool.RESULT_OFFSET, *result)
    feedback = corpus_tool.feedback_hash_v1(result) if version == 1 \
        else corpus_tool.feedback_hash(result)
    struct.pack_into("<Q", data, 16, feedback)
    name = f"{corpus_tool.input_hash(data, len(steps)):016x}.case"
    return name, bytes(data)


def write_tar(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w") as archive:
                for member, data in members:
                    archive.addfile(member, io.BytesIO(data) if data is not None else None)


class MachVMCorpusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        # This is src/machvm.c's successful selftest result on 16K-page macOS.
        self.vm_result = (1, 1, 1, 2, 3, 3, 0x67E, 0, 2, 0)
        self.vm_steps = [
            (0, 0, 0, 3, 0), (4, 0, 0, 0, 0), (1, 0, 2, 1, 0),
            (2, 0, 2, 0, 0), (3, 0, 1, 1, 2), (4, 1, 0, 0, 0),
            (5, 1, 0, 0, 0), (5, 0, 0, 0, 0),
        ]

    def test_layout_matches_c_selftest_feedback(self) -> None:
        name, data = make_case(self.vm_steps, self.vm_result)
        self.assertEqual(corpus_tool.feedback_hash(self.vm_result),
                         0x11967934F353982C)
        self.assertEqual(corpus_tool.validate_case(name, data),
                         0x11967934F353982C)
        self.assertEqual(len(data), 256)

    def test_legacy_v1_case_validates_and_uses_canonical_v2_feedback(self) -> None:
        name, data = make_case(self.vm_steps, self.vm_result, version=1)
        self.assertEqual(struct.unpack_from("<Q", data, 16)[0],
                         0x5C0DC1B627A6AE46)
        self.assertEqual(corpus_tool.validate_case(name, data),
                         0x11967934F353982C)
        changed = list(self.vm_result)
        changed[7] |= 1  # An ordinary VM error was ignored in v1 feedback.
        changed[9] |= 1  # A skipped operation was also ignored in v1.
        self.assertEqual(corpus_tool.feedback_hash_v1(tuple(changed)),
                         corpus_tool.feedback_hash_v1(self.vm_result))
        self.assertNotEqual(corpus_tool.feedback_hash(tuple(changed)),
                            corpus_tool.feedback_hash(self.vm_result))

    def test_rejects_invalid_actions_result_bounds_and_filename(self) -> None:
        name, data = make_case(self.vm_steps, self.vm_result)
        malformed = bytearray(data)
        malformed[24] = 6
        with self.assertRaisesRegex(ValueError, "invalid action"):
            corpus_tool.validate_case(name, malformed)
        malformed = bytearray(data)
        struct.pack_into("<I", malformed, corpus_tool.RESULT_OFFSET + 6 * 4,
                         1 << 11)
        with self.assertRaisesRegex(ValueError, "invalid result bounds"):
            corpus_tool.validate_case(name, malformed)
        with self.assertRaisesRegex(ValueError, "filename does not match"):
            corpus_tool.validate_case("0000000000000001.case", data)

    def test_deterministic_export_dedup_and_idempotent_import(self) -> None:
        first = make_case(self.vm_steps, self.vm_result)
        same_feedback = make_case(self.vm_steps + [(5, 0, 0, 0, 0)],
                                  self.vm_result)
        another_result = (1, 0, 0, 0, 1, 1, 0x1E, 0, 1, 0)
        another = make_case([(0, 0, 0, 1, 0), (4, 0, 0, 0, 0),
                             (5, 0, 0, 0, 0)], another_result)
        for name, data in (first, same_feedback, another):
            (self.source / name).write_bytes(data)
        archive_a, archive_b = self.root / "a.tar.gz", self.root / "b.tar.gz"
        count, dropped, digest = corpus_tool.export_snapshot(self.source, archive_a)
        self.assertEqual((count, dropped), (2, 1))
        self.assertEqual(corpus_tool.export_snapshot(self.source, archive_b),
                         (count, dropped, digest))
        self.assertEqual(archive_a.read_bytes(), archive_b.read_bytes())
        with tarfile.open(archive_a, "r:gz") as archive:
            self.assertEqual(archive.getnames(),
                             ["corpus", *[f"corpus/{name}" for name in sorted(
                                 [min(first[0], same_feedback[0]), another[0]])]])
            self.assertTrue(all(member.mtime == 0 for member in archive))
        destination = self.root / "run"
        self.assertEqual(corpus_tool.import_snapshot(archive_a, destination, digest),
                         (2, 0, digest))
        self.assertEqual(corpus_tool.import_snapshot(archive_a, destination, digest),
                         (0, 2, digest))
        self.assertEqual(len(list((destination / "corpus").glob("*.case"))), 2)

    def test_import_preflights_conflicting_existing_file(self) -> None:
        first_name, first_data = make_case(self.vm_steps, self.vm_result)
        second_name, second_data = make_case(
            [(0, 0, 0, 1, 0), (5, 0, 0, 0, 0)], (1, 0, 0, 0, 0, 1, 0, 0, 1, 0))
        (self.source / first_name).write_bytes(first_data)
        (self.source / second_name).write_bytes(second_data)
        archive = self.root / "snapshot.tar.gz"
        corpus_tool.export_snapshot(self.source, archive)
        destination = self.root / "run" / "corpus"
        destination.mkdir(parents=True)
        conflicting = bytearray(first_data)
        conflicting[24 + len(self.vm_steps) * 8] = 0x7F  # Unused tail: same input hash.
        (destination / first_name).write_bytes(conflicting)
        with self.assertRaisesRegex(ValueError, "conflicting existing case"):
            corpus_tool.import_snapshot(archive, destination.parent)
        self.assertFalse((destination / second_name).exists())

    def test_import_rejects_duplicate_feedback_in_destination(self) -> None:
        incoming_name, incoming_data = make_case(self.vm_steps, self.vm_result)
        existing_name, existing_data = make_case(
            self.vm_steps + [(5, 0, 0, 0, 0)], self.vm_result)
        (self.source / incoming_name).write_bytes(incoming_data)
        archive = self.root / "snapshot.tar.gz"
        corpus_tool.export_snapshot(self.source, archive)
        destination = self.root / "run" / "corpus"
        destination.mkdir(parents=True)
        (destination / existing_name).write_bytes(existing_data)
        with self.assertRaisesRegex(ValueError, "feedback key already belongs"):
            corpus_tool.import_snapshot(archive, destination.parent)
        self.assertFalse((destination / incoming_name).exists())

    def test_rejects_traversal_link_duplicate_and_corrupt_feedback(self) -> None:
        name, data = make_case(self.vm_steps, self.vm_result)
        for bad_name in ("../escape.case", "/tmp/escape.case",
                         "corpus/../../escape.case"):
            with self.subTest(name=bad_name):
                archive = self.root / "bad.tar.gz"
                member = tarfile.TarInfo(bad_name)
                member.size = len(data)
                write_tar(archive, [(member, data)])
                with self.assertRaisesRegex(ValueError, "unsafe archive member"):
                    corpus_tool.import_snapshot(archive, self.root / "never-created")
                self.assertFalse((self.root / "never-created").exists())
                archive.unlink()
        archive = self.root / "bad.tar.gz"
        link = tarfile.TarInfo(f"corpus/{name}")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../escape"
        write_tar(archive, [(link, None)])
        with self.assertRaisesRegex(ValueError, "unsafe archive member"):
            corpus_tool.read_archive(archive)
        archive.unlink()
        member = tarfile.TarInfo(f"corpus/{name}")
        member.size = len(data)
        write_tar(archive, [(member, data), (member, data)])
        with self.assertRaisesRegex(ValueError, "duplicate archive member"):
            corpus_tool.read_archive(archive)
        archive.unlink()
        corrupted = bytearray(data)
        corrupted[16] ^= 1
        write_tar(archive, [(member, corrupted)])
        with self.assertRaisesRegex(ValueError, "feedback does not match"):
            corpus_tool.read_archive(archive)

    def test_rejects_duplicate_feedback_across_distinct_archive_cases(self) -> None:
        first_name, first_data = make_case(self.vm_steps, self.vm_result)
        second_name, second_data = make_case(
            self.vm_steps + [(5, 0, 0, 0, 0)], self.vm_result, version=1)
        archive = self.root / "duplicate-feedback.tar.gz"
        members = []
        for name, data in ((first_name, first_data), (second_name, second_data)):
            info = tarfile.TarInfo(f"corpus/{name}")
            info.size = len(data)
            members.append((info, data))
        write_tar(archive, members)
        with self.assertRaisesRegex(ValueError, "duplicate feedback in archive"):
            corpus_tool.import_snapshot(archive, self.root / "never-created")
        self.assertFalse((self.root / "never-created").exists())

    def test_cli_sha256_and_source_symlink_rejection(self) -> None:
        name, data = make_case(self.vm_steps, self.vm_result)
        (self.source / name).write_bytes(data)
        archive = self.root / "snapshot.tar.gz"
        command = [sys.executable, str(SCRIPT), "export", "--corpus",
                   str(self.source), "--output", str(archive)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertIn("cases=1", result.stdout)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            corpus_tool.import_snapshot(archive, self.root / "run", "0" * 64)
        self.assertFalse((self.root / "run").exists())
        symlink = self.source / "aaaaaaaaaaaaaaaa.case"
        symlink.symlink_to(name)
        with self.assertRaisesRegex(ValueError, "unsafe corpus entry"):
            corpus_tool.export_snapshot(self.source, self.root / "second.tar.gz")


if __name__ == "__main__":
    unittest.main()
