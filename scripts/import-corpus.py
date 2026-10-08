#!/usr/bin/env python3
"""Import a checked IOSurface corpus archive without extracting arbitrary paths."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tarfile


CASE_MAGIC = 0x4F445953
CASE_NAME = re.compile(r"corpus/[0-9a-f]{16}\.case")
MAX_FILES = 50000
MAX_ARCHIVE_SIZE = 64 * 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path,
                        default=Path("seeds/iosurface-2026-10-08.tar.gz"))
    parser.add_argument("--workdir", type=Path, required=True)
    args = parser.parse_args()
    archive_path = args.archive.resolve()
    if not archive_path.is_file() or archive_path.stat().st_size > MAX_ARCHIVE_SIZE:
        parser.error("archive missing or too large")
    expected_count = None
    manifest_path = Path(__file__).resolve().parent.parent / "seeds/manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text())
        for entry in manifest.get("archives", []):
            if (manifest_path.parent / entry["path"]).resolve() == archive_path:
                digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
                if digest != entry["sha256"]:
                    parser.error("archive SHA-256 does not match manifest")
                expected_count = entry["case_count"]
                break
    cases = {}
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            if member.isdir() and member.name in ("corpus", "corpus/"):
                continue
            name = Path(member.name).name
            if not member.isfile() or not CASE_NAME.fullmatch(member.name) or \
                    member.size not in (312, 328) or len(cases) >= MAX_FILES or \
                    name in cases:
                parser.error(f"unexpected archive member: {member.name}")
            stream = archive.extractfile(member)
            if stream is None:
                parser.error(f"cannot read: {member.name}")
            data = stream.read(329)
            if len(data) != member.size:
                parser.error(f"invalid case size: {member.name}")
            magic, version = struct.unpack_from("<II", data)
            if magic != CASE_MAGIC or (version, len(data)) not in ((1, 312), (2, 328)):
                parser.error(f"invalid case header: {member.name}")
            cases[name] = data
    if expected_count is not None and len(cases) != expected_count:
        parser.error("archive case count does not match manifest")
    destination = args.workdir.resolve() / "corpus"
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, data in cases.items():
        path = destination / name
        if path.exists() and path.read_bytes() != data:
            parser.error(f"conflicting existing case: {path}")
    imported = skipped = 0
    for name, data in cases.items():
        path = destination / name
        if path.exists():
            skipped += 1
            continue
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        imported += 1
    print(f"archive={archive_path} imported={imported} existing={skipped} workdir={args.workdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
