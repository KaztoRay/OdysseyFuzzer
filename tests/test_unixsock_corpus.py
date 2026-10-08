"""UNIX socket snapshot layout, determinism, and import safety tests."""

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
SCRIPT = ROOT / "scripts/unixsock-corpus.py"
SPEC = importlib.util.spec_from_file_location("unixsock_corpus", SCRIPT)
assert SPEC and SPEC.loader
corpus_tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(corpus_tool)
GATE_SCRIPT = ROOT / "scripts/remote-case-gate.py"
GATE_SPEC = importlib.util.spec_from_file_location("remote_case_gate", GATE_SCRIPT)
assert GATE_SPEC and GATE_SPEC.loader
gate_tool = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(gate_tool)


def make_case(steps: list[tuple[int, int, int, int, int]],
              result: tuple[int, ...], mode: int = 0,
              version: int = corpus_tool.VERSION) -> tuple[str, bytes]:
    data = bytearray(corpus_tool.CASE_SIZE)
    struct.pack_into("<4IQ", data, 0, corpus_tool.MAGIC, version,
                     len(steps), mode, 0)
    for index, step in enumerate(steps):
        struct.pack_into("<4BI", data, 24 + index * 8, *step)
    struct.pack_into("<10I", data, corpus_tool.RESULT_OFFSET, *result)
    struct.pack_into("<Q", data, 16,
                     corpus_tool.feedback_hash(result, mode, version))
    name = f"{corpus_tool.input_hash(data, len(steps)):016x}.case"
    return name, bytes(data)


def write_tar(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w") as archive:
                for member, data in members:
                    archive.addfile(member, io.BytesIO(data) if data is not None else None)


class UnixSocketCorpusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.user_result = (0x1, 0x2, 0x100, 0x4, 0x1,
                            0x2, 0x1, 0, 0x12, 0)
        self.user_steps = [(0, 0, 1, 24, 1), (1, 1, 2, 96, 0),
                           (7, 0, 0, 0, 0)]

    def test_layout_and_validation(self) -> None:
        name, data = make_case(self.user_steps, self.user_result)
        self.assertEqual(corpus_tool.validate_case(name, data),
                         corpus_tool.feedback_hash(self.user_result))
        self.assertEqual(len(data), 256)

    def test_socket_rights_mode_has_distinct_input_and_feedback_namespace(self) -> None:
        safe_name, safe_data = make_case(self.user_steps, self.user_result)
        mode_name, mode_data = make_case(
            self.user_steps, self.user_result, corpus_tool.CASE_SOCKET_RIGHTS)
        v1_name, v1_data = make_case(
            self.user_steps, self.user_result,
            version=corpus_tool.LEGACY_VERSION)
        self.assertNotEqual(safe_name, mode_name)
        self.assertNotEqual(v1_name, safe_name)
        self.assertNotEqual(corpus_tool.validate_case(safe_name, safe_data),
                            corpus_tool.validate_case(mode_name, mode_data))
        self.assertNotEqual(corpus_tool.validate_case(v1_name, v1_data),
                            corpus_tool.validate_case(safe_name, safe_data))
        (self.source / safe_name).write_bytes(safe_data)
        (self.source / mode_name).write_bytes(mode_data)
        (self.source / v1_name).write_bytes(v1_data)
        archive = self.root / "mode-split.tar.gz"
        count, dropped, digest = corpus_tool.export_snapshot(self.source, archive)
        self.assertEqual((count, dropped), (3, 0))
        self.assertEqual(corpus_tool.import_snapshot(archive, self.root / "run", digest),
                         (3, 0, digest))
        self.assertEqual(corpus_tool.import_snapshot(archive, self.root / "run", digest),
                         (0, 3, digest))
        changed = bytearray(mode_data)
        struct.pack_into("<I", changed, 12, 0)
        with self.assertRaisesRegex(ValueError, "feedback does not match"):
            corpus_tool.validate_case(mode_name, bytes(changed))

    def test_new_socket_send_trait_mode_preserves_old_cases(self) -> None:
        old_mode = corpus_tool.CASE_SOCKET_RIGHTS
        new_mode = old_mode | corpus_tool.CASE_SOCKET_SEND_TRAIT
        old_name, old_data = make_case(self.user_steps, self.user_result,
                                       mode=old_mode)
        observed = list(self.user_result)
        observed[5] |= corpus_tool.RIGHTS_SOCKET_SEND_OK
        new_name, new_data = make_case(self.user_steps, tuple(observed),
                                       mode=new_mode)
        self.assertNotEqual(old_name, new_name)
        self.assertNotEqual(corpus_tool.validate_case(old_name, old_data),
                            corpus_tool.validate_case(new_name, new_data))
        gate_tool.validate_case(new_data)
        bad_name, bad_data = make_case(self.user_steps, tuple(observed),
                                       mode=old_mode)
        with self.assertRaisesRegex(ValueError, "invalid result bounds"):
            corpus_tool.validate_case(bad_name, bad_data)

    def test_legacy_v1_hash_and_mode_validation(self) -> None:
        name, data = make_case(self.user_steps, self.user_result,
                               version=corpus_tool.LEGACY_VERSION)
        old_input = corpus_tool.mix(len(self.user_steps))
        for action, target, option, length, value in self.user_steps:
            packed = (action | target << 8 | option << 16 |
                      length << 24 | value << 32)
            old_input = corpus_tool.mix(old_input ^ packed)
        self.assertEqual(name, f"{old_input or 1:016x}.case")
        old_feedback = 0xE51D4BC7F924093A
        for field in self.user_result:
            old_feedback = corpus_tool.mix(old_feedback ^ field)
        self.assertEqual(corpus_tool.validate_case(name, data), old_feedback or 1)
        invalid_name, invalid_data = make_case(
            self.user_steps, self.user_result,
            mode=corpus_tool.CASE_SOCKET_RIGHTS,
            version=corpus_tool.LEGACY_VERSION)
        with self.assertRaisesRegex(ValueError, "invalid case header"):
            corpus_tool.validate_case(invalid_name, invalid_data)

    def test_rejects_invalid_header_action_name_and_result_masks(self) -> None:
        name, data = make_case(self.user_steps, self.user_result)
        for offset, value, reason in ((0, 0, "invalid case header"),
                                      (4, 3, "invalid case header"),
                                      (12, 2, "invalid case header")):
            with self.subTest(offset=offset):
                changed = bytearray(data)
                struct.pack_into("<I", changed, offset, value)
                with self.assertRaisesRegex(ValueError, reason):
                    corpus_tool.validate_case(name, bytes(changed))
        changed = bytearray(data)
        changed[24] = 8
        with self.assertRaisesRegex(ValueError, "invalid action"):
            corpus_tool.validate_case(name, bytes(changed))
        with self.assertRaisesRegex(ValueError, "filename does not match"):
            corpus_tool.validate_case("0" * 16 + ".case", data)
        valid_masks = (0x7F7F, 0x1F1F1F1F, 0x1F1F, 0x7F, 0x7,
                       0x7F, 0xFF, 0xFF, 0xFF, 0xFFFFFF)
        for index, mask in enumerate(valid_masks):
            with self.subTest(result=index):
                changed_result = list(self.user_result)
                changed_result[index] = 1 << mask.bit_length()
                changed = bytearray(data)
                struct.pack_into("<10I", changed, corpus_tool.RESULT_OFFSET,
                                 *changed_result)
                struct.pack_into("<Q", changed, 16,
                                 corpus_tool.feedback_hash(tuple(changed_result)))
                with self.assertRaisesRegex(ValueError, "invalid result bounds"):
                    corpus_tool.validate_case(name, bytes(changed))

    def test_deterministic_export_dedup_and_idempotent_import(self) -> None:
        first = make_case(self.user_steps, self.user_result)
        same_feedback = make_case(self.user_steps + [(7, 0, 0, 0, 0)],
                                  self.user_result)
        socket_result = (1, 0, 0, 1, 1, 0, 0, 0, 4, 0)
        another = make_case([(0, 0, 0, 0, 0), (3, 1, 0, 1, 65),
                             (7, 0, 0, 0, 0)], socket_result)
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
        first_name, first_data = make_case(self.user_steps, self.user_result)
        second_name, second_data = make_case(
            [(0, 0, 0, 0, 0), (7, 0, 0, 0, 0)], (1, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        (self.source / first_name).write_bytes(first_data)
        (self.source / second_name).write_bytes(second_data)
        archive = self.root / "snapshot.tar.gz"
        corpus_tool.export_snapshot(self.source, archive)
        destination = self.root / "run" / "corpus"
        destination.mkdir(parents=True)
        conflicting = bytearray(first_data)
        conflicting[24 + len(self.user_steps) * 8] = 0x7F  # Unused tail: same input hash.
        (destination / first_name).write_bytes(conflicting)
        with self.assertRaisesRegex(ValueError, "conflicting existing case"):
            corpus_tool.import_snapshot(archive, destination.parent)
        self.assertFalse((destination / second_name).exists())

    def test_import_rejects_duplicate_feedback_in_destination(self) -> None:
        incoming_name, incoming_data = make_case(self.user_steps, self.user_result)
        existing_name, existing_data = make_case(
            self.user_steps + [(7, 0, 0, 0, 0)], self.user_result)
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
            self.user_steps + [(7, 0, 0, 0, 0)], self.user_result)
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


if __name__ == "__main__":
    unittest.main()
