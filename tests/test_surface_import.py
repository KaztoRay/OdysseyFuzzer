"""IOSurface archive importer rejects duplicate member names before writing."""

from __future__ import annotations

import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/import-corpus.py"


class SurfaceImportTests(unittest.TestCase):
    def test_duplicate_member_is_rejected_without_import(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            archive_path = root / "duplicates.tar.gz"
            payload = struct.pack("<II", 0x4F445953, 1) + bytes(304)
            with tarfile.open(archive_path, "w:gz") as archive:
                for _ in range(2):
                    member = tarfile.TarInfo("corpus/0000000000000001.case")
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
            workdir = root / "work"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--archive", str(archive_path),
                 "--workdir", str(workdir)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("unexpected archive member", result.stderr)
            self.assertFalse(workdir.exists())

    def test_case_version_and_size_must_agree(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            archive_path = root / "wrong-version.tar.gz"
            payload = struct.pack("<II", 0x4F445953, 2) + bytes(304)
            with tarfile.open(archive_path, "w:gz") as archive:
                member = tarfile.TarInfo("corpus/0000000000000001.case")
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            workdir = root / "work"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--archive", str(archive_path),
                 "--workdir", str(workdir)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("invalid case header", result.stderr)
            self.assertFalse(workdir.exists())


if __name__ == "__main__":
    unittest.main()
