"""Mach port snapshot layout, determinism, and import safety tests."""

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
SCRIPT = ROOT / "scripts/machport-corpus.py"
SPEC = importlib.util.spec_from_file_location("machport_corpus", SCRIPT)
assert SPEC and SPEC.loader
corpus_tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(corpus_tool)


def make_case(steps: list[tuple[int, int, int, int, int]],
              result: tuple[int, ...], *,
              version: int = corpus_tool.LEGACY_VERSION) -> tuple[str, bytes]:
    data = bytearray(corpus_tool.CASE_SIZE)
    struct.pack_into("<4IQ", data, 0, corpus_tool.MAGIC, version,
                     len(steps), 0, 0)
    for index, step in enumerate(steps):
        struct.pack_into("<4BI", data, 24 + index * 8, *step)
    struct.pack_into("<10I", data, corpus_tool.RESULT_OFFSET, *result)
    struct.pack_into("<Q", data, 16,
                     corpus_tool.feedback_hash(result, version))
    name = f"{corpus_tool.input_hash(data, len(steps), version):016x}.case"
    return name, bytes(data)


def write_tar(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w") as archive:
                for member, data in members:
                    archive.addfile(member, io.BytesIO(data) if data is not None else None)


class MachPortCorpusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.user_result = (0x1, 0x2, 0x4, 0x8, 0x10,
                            0x20, 0x10, 0x80, 0x100, 0x200)
        self.user_steps = [(0, 0, 0, 0, 1), (1, 0, 1, 0, 0),
                           (8, 0, 0, 0, 0)]

    def test_layout_and_validation(self) -> None:
        for version in (corpus_tool.LEGACY_VERSION, corpus_tool.VERSION):
            with self.subTest(version=version):
                name, data = make_case(self.user_steps, self.user_result,
                                       version=version)
                self.assertEqual(corpus_tool.validate_case(name, data),
                                 corpus_tool.feedback_hash(self.user_result,
                                                           version))
                self.assertEqual(len(data), 256)

    def test_v2_domain_separates_legacy_filename_and_feedback(self) -> None:
        legacy_name, legacy_data = make_case(self.user_steps, self.user_result)
        v2_name, v2_data = make_case(self.user_steps, self.user_result,
                                     version=corpus_tool.VERSION)
        self.assertNotEqual(legacy_name, v2_name)
        self.assertNotEqual(legacy_data[16:24], v2_data[16:24])
        self.assertEqual(corpus_tool.validate_case(legacy_name, legacy_data),
                         corpus_tool.feedback_hash(self.user_result))
        self.assertEqual(corpus_tool.validate_case(v2_name, v2_data),
                         corpus_tool.feedback_hash(self.user_result,
                                                   corpus_tool.VERSION))
        broad_option_name, broad_option_data = make_case(
            [(2, 0, 16, 0x80, 123)], self.user_result)
        self.assertEqual(corpus_tool.validate_case(broad_option_name,
                                                   broad_option_data),
                         corpus_tool.feedback_hash(self.user_result))

    def test_v2_rejects_wrong_version_hash_send_mask_and_trait_mask(self) -> None:
        steps = [(2, 0, 16, 0x1F, 0x120000),
                 (3, 0, 3, 0, 0)]
        result = (*self.user_result[:-1], 1 << 18)
        name, data = make_case(steps, result, version=corpus_tool.VERSION)
        self.assertEqual(corpus_tool.validate_case(name, data),
                         corpus_tool.feedback_hash(result,
                                                   corpus_tool.VERSION))
        legacy_name = f"{corpus_tool.input_hash(data, len(steps)):016x}.case"
        with self.assertRaisesRegex(ValueError, "filename does not match"):
            corpus_tool.validate_case(legacy_name, data)
        bad_feedback = bytearray(data)
        struct.pack_into("<Q", bad_feedback, 16,
                         corpus_tool.feedback_hash(result))
        with self.assertRaisesRegex(ValueError, "feedback does not match"):
            corpus_tool.validate_case(name, bytes(bad_feedback))
        bad_version = bytearray(data)
        struct.pack_into("<I", bad_version, 4, 3)
        with self.assertRaisesRegex(ValueError, "invalid case header"):
            corpus_tool.validate_case(name, bytes(bad_version))
        for option in (0x20, 0x40, 0x80, 0xFF):
            with self.subTest(option=option):
                bad_name, bad_data = make_case(
                    [(2, 0, 16, option, 0), (3, 0, 3, 0, 0)],
                    self.user_result, version=corpus_tool.VERSION)
                with self.assertRaisesRegex(ValueError,
                                            "invalid v2 send option"):
                    corpus_tool.validate_case(bad_name, bad_data)
        for version, trait in ((corpus_tool.LEGACY_VERSION, 1 << 11),
                               (corpus_tool.VERSION, 1 << 19)):
            with self.subTest(version=version, trait=trait):
                bad_name, bad_data = make_case(
                    self.user_steps, (*self.user_result[:-1], trait),
                    version=version)
                with self.assertRaisesRegex(ValueError, "invalid result bounds"):
                    corpus_tool.validate_case(bad_name, bad_data)

    def test_rejects_invalid_header_action_name_and_feedback(self) -> None:
        name, data = make_case(self.user_steps, self.user_result)
        for offset, value, reason in ((0, 0, "invalid case header"),
                                      (4, 3, "invalid case header"),
                                      (12, 1, "invalid case header")):
            with self.subTest(offset=offset):
                changed = bytearray(data)
                struct.pack_into("<I", changed, offset, value)
                with self.assertRaisesRegex(ValueError, reason):
                    corpus_tool.validate_case(name, bytes(changed))
        changed = bytearray(data)
        changed[24] = 9
        with self.assertRaisesRegex(ValueError, "invalid action"):
            corpus_tool.validate_case(name, bytes(changed))
        changed = bytearray(data)
        changed[24 + len(self.user_steps) * 8] = 1
        with self.assertRaisesRegex(ValueError, "nonzero unused step bytes"):
            corpus_tool.validate_case(name, bytes(changed))
        for count in (0, 25):
            with self.subTest(step_count=count):
                changed = bytearray(data)
                struct.pack_into("<I", changed, 8, count)
                with self.assertRaisesRegex(ValueError, "invalid case header"):
                    corpus_tool.validate_case(name, bytes(changed))
        with self.assertRaisesRegex(ValueError, "invalid case size"):
            corpus_tool.validate_case(name, data[:-1])
        with self.assertRaisesRegex(ValueError, "filename does not match"):
            corpus_tool.validate_case("0" * 16 + ".case", data)
        changed = bytearray(data)
        changed[corpus_tool.RESULT_OFFSET] ^= 1
        with self.assertRaisesRegex(ValueError, "feedback does not match"):
            corpus_tool.validate_case(name, bytes(changed))

    def test_rejects_out_of_range_result_with_valid_checksum(self) -> None:
        for index, mask in enumerate(corpus_tool.RESULT_MASKS):
            with self.subTest(result_field=index):
                result = list(self.user_result)
                result[index] = mask + 1
                name, data = make_case(self.user_steps, tuple(result))
                self.assertEqual(struct.unpack_from("<Q", data, 16)[0],
                                 corpus_tool.feedback_hash(tuple(result)))
                with self.assertRaisesRegex(ValueError, "invalid result bounds"):
                    corpus_tool.validate_case(name, data)

    def test_deterministic_export_dedup_and_idempotent_import(self) -> None:
        first = make_case(self.user_steps, self.user_result)
        same_feedback = make_case(self.user_steps + [(8, 0, 0, 0, 0)],
                                  self.user_result)
        another_result = (1, 0, 0, 1, 1, 0, 0, 0, 4, 0)
        another = make_case([(0, 0, 0, 0, 0), (3, 1, 0, 1, 65),
                             (8, 0, 0, 0, 0)], another_result)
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

    def test_mixed_version_export_and_import_keep_both_namespaces(self) -> None:
        legacy = make_case(self.user_steps, self.user_result)
        v2 = make_case(self.user_steps, self.user_result,
                       version=corpus_tool.VERSION)
        v2_duplicate = make_case(
            self.user_steps + [(8, 0, 0, 0, 0)], self.user_result,
            version=corpus_tool.VERSION)
        for name, data in (legacy, v2, v2_duplicate):
            (self.source / name).write_bytes(data)
        first_archive = self.root / "mixed-a.tar.gz"
        second_archive = self.root / "mixed-b.tar.gz"
        count, dropped, digest = corpus_tool.export_snapshot(
            self.source, first_archive)
        self.assertEqual((count, dropped), (2, 1))
        self.assertEqual(corpus_tool.export_snapshot(
            self.source, second_archive), (count, dropped, digest))
        self.assertEqual(first_archive.read_bytes(), second_archive.read_bytes())
        workdir = self.root / "mixed-run"
        self.assertEqual(corpus_tool.import_snapshot(
            first_archive, workdir, digest), (2, 0, digest))
        self.assertEqual(corpus_tool.import_snapshot(
            first_archive, workdir, digest), (0, 2, digest))
        self.assertIn(legacy[0], {path.name for path in
                                   (workdir / "corpus").glob("*.case")})
        self.assertEqual(len(list((workdir / "corpus").glob("*.case"))), 2)

    def test_import_preflights_conflicting_existing_file(self) -> None:
        first_name, first_data = make_case(self.user_steps, self.user_result)
        second_name, second_data = make_case(
            [(0, 0, 0, 0, 0), (8, 0, 0, 0, 0)], (1, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        (self.source / first_name).write_bytes(first_data)
        (self.source / second_name).write_bytes(second_data)
        archive = self.root / "snapshot.tar.gz"
        corpus_tool.export_snapshot(self.source, archive)
        destination = self.root / "run" / "corpus"
        destination.mkdir(parents=True)
        conflicting = bytearray(first_data)
        conflicting[corpus_tool.RESULT_OFFSET] ^= 1  # Same input, different result.
        changed_result = struct.unpack_from("<10I", conflicting,
                                           corpus_tool.RESULT_OFFSET)
        struct.pack_into("<Q", conflicting, 16,
                         corpus_tool.feedback_hash(changed_result))
        (destination / first_name).write_bytes(conflicting)
        with self.assertRaisesRegex(ValueError, "conflicting existing case"):
            corpus_tool.import_snapshot(archive, destination.parent)
        self.assertFalse((destination / second_name).exists())

    def test_import_rejects_duplicate_feedback_in_destination(self) -> None:
        incoming_name, incoming_data = make_case(self.user_steps, self.user_result)
        existing_name, existing_data = make_case(
            self.user_steps + [(8, 0, 0, 0, 0)], self.user_result)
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
        name, data = make_case(self.user_steps, self.user_result)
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
        first_name, first_data = make_case(self.user_steps, self.user_result)
        second_name, second_data = make_case(
            self.user_steps + [(8, 0, 0, 0, 0)], self.user_result)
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
        name, data = make_case(self.user_steps, self.user_result)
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

    def test_archive_and_destination_symlink_no_clobber(self) -> None:
        name, data = make_case(self.user_steps, self.user_result)
        (self.source / name).write_bytes(data)
        archive = self.root / "snapshot.tar.gz"
        corpus_tool.export_snapshot(self.source, archive)
        alias = self.root / "archive-alias.tar.gz"
        alias.symlink_to(archive.name)
        with self.assertRaisesRegex(ValueError, "symlinked"):
            corpus_tool.read_archive(alias)
        existing_output = self.root / "existing.tar.gz"
        existing_output.write_bytes(b"keep this archive")
        with self.assertRaisesRegex(ValueError, "already exists"):
            corpus_tool.export_snapshot(self.source, existing_output)
        self.assertEqual(existing_output.read_bytes(), b"keep this archive")
        archive_directory = self.root / "real-archives"
        archive_directory.mkdir()
        archive_directory_alias = self.root / "archive-dir-alias"
        archive_directory_alias.symlink_to(archive_directory.name,
                                            target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "output parent"):
            corpus_tool.export_snapshot(self.source,
                                        archive_directory_alias / "new.tar.gz")
        self.assertFalse((archive_directory / "new.tar.gz").exists())
        real_workdir = self.root / "real-run"
        real_workdir.mkdir()
        workdir_alias = self.root / "run-alias"
        workdir_alias.symlink_to(real_workdir.name, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlinked workdir"):
            corpus_tool.import_snapshot(archive, workdir_alias)
        self.assertFalse((real_workdir / "corpus").exists())


if __name__ == "__main__":
    unittest.main()
