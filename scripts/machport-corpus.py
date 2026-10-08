#!/usr/bin/env python3
"""Export and import validated, deterministic Mach port corpus snapshots.

The v1 and v2 binary layouts mirror machport_case_t in src/machport.c. Import
never calls tarfile.extract(), never overwrites an existing case, and checks
the whole archive and destination corpus for conflicts before writing a case.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import struct
import tarfile
import tempfile


MAGIC = 0x4F445950
VERSION = 2
LEGACY_VERSION = 1
CASE_SIZE = 256
MAX_STEPS = 24
MAX_CASES = 32768
MAX_ARCHIVE_SIZE = 128 * 1024 * 1024
CASE_NAME = re.compile(r"[0-9a-f]{16}\.case\Z")
ARCHIVE_NAME = re.compile(r"corpus/[0-9a-f]{16}\.case\Z")
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
MASK64 = (1 << 64) - 1
RESULT_OFFSET = 24 + MAX_STEPS * 8
RESULT_MASKS = (0xFF, 0xFF, 0xFFF, 0xFFF, 0xFFFF,
                0xFFFF, 0x3F, 0x3FF, 0x7FFFFFF, 0x7FF)
V2_RESULT_MASKS = (*RESULT_MASKS[:-1], 0x7FFFF)
V2_DOMAIN = 0x6D616368706F7274


def mix(value: int) -> int:
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
    return value ^ (value >> 31)


def input_hash(data: bytes, step_count: int,
               version: int = LEGACY_VERSION) -> int:
    key = mix(step_count)
    if version == VERSION:
        key = mix(key ^ V2_DOMAIN)
    elif version != LEGACY_VERSION:
        raise ValueError(f"unsupported case version: {version}")
    for index in range(step_count):
        action, target, other, option, value = struct.unpack_from(
            "<4BI", data, 24 + index * 8)
        step = (action | target << 8 | other << 16 | option << 24 |
                value << 32)
        key = mix(key ^ step)
    return key or 1


def feedback_hash(result: tuple[int, ...],
                  version: int = LEGACY_VERSION) -> int:
    key = 0x9AC5A52ED52B2471
    if version == VERSION:
        key = mix(key ^ V2_DOMAIN)
    elif version != LEGACY_VERSION:
        raise ValueError(f"unsupported case version: {version}")
    for feature in result:
        key = mix(key ^ feature)
    return key or 1


def validate_case(name: str, data: bytes) -> int:
    """Return nonzero feedback after checking size, layout, and filename hash."""
    if not CASE_NAME.fullmatch(name):
        raise ValueError(f"invalid case filename: {name}")
    if len(data) != CASE_SIZE:
        raise ValueError(f"invalid case size: {name}")
    magic, version, step_count, reserved, feedback = struct.unpack_from("<4IQ", data)
    if magic != MAGIC or version not in (LEGACY_VERSION, VERSION) or reserved != 0 or \
            not 1 <= step_count <= MAX_STEPS or feedback == 0:
        raise ValueError(f"invalid case header: {name}")
    for index in range(step_count):
        action, _, _, option, _ = struct.unpack_from(
            "<4BI", data, 24 + index * 8)
        if action >= 9:
            raise ValueError(f"invalid action in case: {name}")
        if version == VERSION and action == 2 and option & ~0x1F:
            raise ValueError(f"invalid v2 send option: {name}")
    if any(data[24 + step_count * 8:RESULT_OFFSET]):
        raise ValueError(f"nonzero unused step bytes: {name}")
    result = struct.unpack_from("<10I", data, RESULT_OFFSET)
    masks = V2_RESULT_MASKS if version == VERSION else RESULT_MASKS
    if any(value & ~mask for value, mask in zip(result, masks)):
        raise ValueError(f"invalid result bounds: {name}")
    if feedback != feedback_hash(result, version):
        raise ValueError(f"feedback does not match results: {name}")
    if int(name[:16], 16) != input_hash(data, step_count, version):
        raise ValueError(f"filename does not match input: {name}")
    return feedback


def read_regular_case(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | \
        getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != CASE_SIZE:
            raise ValueError(f"not a regular {CASE_SIZE}-byte case: {path}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(CASE_SIZE + 1)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != \
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f"case changed while reading: {path}")
        if len(data) != CASE_SIZE:
            raise ValueError(f"invalid case size: {path}")
        return data
    finally:
        os.close(fd)


def read_directory(directory: Path) -> dict[str, tuple[bytes, int]]:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"not a corpus directory: {directory}")
    cases: dict[str, tuple[bytes, int]] = {}
    feedback_owner: dict[int, str] = {}
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.endswith(".case"):
                continue
            if not CASE_NAME.fullmatch(entry.name) or \
                    not entry.is_file(follow_symlinks=False):
                raise ValueError(f"unsafe corpus entry: {entry.name}")
            if len(cases) >= MAX_CASES:
                raise ValueError("corpus case limit exceeded")
            data = read_regular_case(Path(entry.path))
            feedback = validate_case(entry.name, data)
            if feedback in feedback_owner:
                raise ValueError(f"duplicate feedback in corpus: {entry.name} "
                                 f"and {feedback_owner[feedback]}")
            feedback_owner[feedback] = entry.name
            cases[entry.name] = (data, feedback)
    return cases


def select_export_cases(directory: Path) -> tuple[list[tuple[str, bytes]], int]:
    """Choose the first filename for each nonzero feedback key."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"not a corpus directory: {directory}")
    candidates: list[tuple[str, bytes, int]] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.endswith(".case"):
                continue
            if not CASE_NAME.fullmatch(entry.name) or \
                    not entry.is_file(follow_symlinks=False):
                raise ValueError(f"unsafe corpus entry: {entry.name}")
            if len(candidates) >= MAX_CASES:
                raise ValueError("corpus case limit exceeded")
            data = read_regular_case(Path(entry.path))
            feedback = validate_case(entry.name, data)
            candidates.append((entry.name, data, feedback))
    if not candidates:
        raise ValueError("corpus contains no valid cases")
    selected: list[tuple[str, bytes]] = []
    feedback_keys: set[int] = set()
    for name, data, feedback in sorted(candidates):
        if feedback not in feedback_keys:
            selected.append((name, data))
            feedback_keys.add(feedback)
    return selected, len(candidates) - len(selected)


def tar_info(name: str, size: int, *, directory: bool = False) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.mode = 0o700 if directory else 0o600
    info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    info.size = 0 if directory else size
    return info


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fsync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def export_snapshot(corpus: Path, output: Path) -> tuple[int, int, str]:
    cases, duplicates = select_export_cases(corpus)
    if output.parent.is_symlink() or not output.parent.is_dir() or \
            output.exists() or output.is_symlink():
        raise ValueError(f"output parent missing or archive already exists: {output}")
    fd, temporary = tempfile.mkstemp(prefix=".machport-corpus-", suffix=".tmp",
                                    dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0,
                               compresslevel=9) as compressed:
                with tarfile.open(fileobj=compressed, mode="w",
                                  format=tarfile.USTAR_FORMAT) as archive:
                    archive.addfile(tar_info("corpus", 0, directory=True))
                    for name, data in cases:
                        archive.addfile(tar_info(f"corpus/{name}", len(data)),
                                        io.BytesIO(data))
            raw.flush()
            os.fsync(raw.fileno())
        digest = file_sha256(Path(temporary))
        os.link(temporary, output)
        fsync_directory(output.parent)
        return len(cases), duplicates, digest
    finally:
        os.unlink(temporary)


def read_archive(archive_path: Path, expected_sha256: str | None = None
                 ) -> tuple[dict[str, tuple[bytes, int]], str]:
    if archive_path.is_symlink():
        raise ValueError("archive missing, symlinked, or too large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | \
        getattr(os, "O_NONBLOCK", 0)
    fd = os.open(archive_path, flags)
    try:
        with os.fdopen(fd, "rb", closefd=False) as raw:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or \
                    before.st_size > MAX_ARCHIVE_SIZE:
                raise ValueError("archive missing, symlinked, or too large")
            sha = hashlib.sha256()
            for block in iter(lambda: raw.read(1024 * 1024), b""):
                sha.update(block)
            digest = sha.hexdigest()
            if expected_sha256 is not None:
                if not SHA256.fullmatch(expected_sha256):
                    raise ValueError("expected SHA-256 must be 64 hexadecimal digits")
                if digest != expected_sha256.lower():
                    raise ValueError("archive SHA-256 mismatch")
            raw.seek(0)
            cases: dict[str, tuple[bytes, int]] = {}
            feedback_owner: dict[int, str] = {}
            saw_directory = False
            members = 0
            with tarfile.open(fileobj=raw, mode="r:gz") as archive:
                for member in archive:
                    members += 1
                    if members > MAX_CASES + 1:
                        raise ValueError("archive member limit exceeded")
                    if member.isdir() and member.name in ("corpus", "corpus/"):
                        if saw_directory:
                            raise ValueError("duplicate corpus directory")
                        saw_directory = True
                        continue
                    if not member.isfile() or not ARCHIVE_NAME.fullmatch(member.name) or \
                            member.size != CASE_SIZE:
                        raise ValueError(f"unsafe archive member: {member.name}")
                    name = member.name[7:]
                    if name in cases:
                        raise ValueError(f"duplicate archive member: {name}")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise ValueError(f"cannot read archive member: {name}")
                    with stream:
                        data = stream.read(CASE_SIZE + 1)
                    feedback = validate_case(name, data)
                    if feedback in feedback_owner:
                        raise ValueError(f"duplicate feedback in archive: {name} "
                                         f"and {feedback_owner[feedback]}")
                    feedback_owner[feedback] = name
                    cases[name] = (data, feedback)
            after = os.fstat(fd)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != \
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("archive changed while reading")
            if not cases:
                raise ValueError("archive contains no cases")
            return cases, digest
    finally:
        os.close(fd)


def import_snapshot(archive_path: Path, workdir: Path,
                    expected_sha256: str | None = None) -> tuple[int, int, str]:
    cases, digest = read_archive(archive_path, expected_sha256)
    if workdir.is_symlink():
        raise ValueError(f"symlinked workdir: {workdir}")
    workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = workdir / "corpus"
    if destination.is_symlink():
        raise ValueError(f"symlinked destination: {destination}")
    destination.mkdir(mode=0o700, exist_ok=True)
    existing = read_directory(destination)
    if len(existing.keys() | cases.keys()) > MAX_CASES:
        raise ValueError("merged corpus case limit exceeded")
    existing_feedback = {feedback: name for name, (_, feedback) in existing.items()}
    for name, (data, feedback) in cases.items():
        if name in existing and existing[name][0] != data:
            raise ValueError(f"conflicting existing case: {name}")
        owner = existing_feedback.get(feedback)
        if owner is not None and owner != name:
            raise ValueError(f"feedback key already belongs to {owner}: {name}")
    imported = skipped = 0
    for name, (data, _) in sorted(cases.items()):
        if name in existing:
            skipped += 1
            continue
        fd, temporary = tempfile.mkstemp(prefix=".machport-case-", suffix=".tmp",
                                        dir=destination)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, destination / name)
            except FileExistsError:
                if read_regular_case(destination / name) != data:
                    raise ValueError(f"case appeared with conflicting contents: {name}")
                skipped += 1
            else:
                imported += 1
        finally:
            os.unlink(temporary)
    fsync_directory(destination)
    return imported, skipped, digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    export = subparsers.add_parser("export", help="create a deterministic tar.gz")
    export.add_argument("--corpus", required=True, type=Path)
    export.add_argument("--output", required=True, type=Path)
    importer = subparsers.add_parser("import", help="validate then merge into workdir/corpus")
    importer.add_argument("--archive", required=True, type=Path)
    importer.add_argument("--workdir", required=True, type=Path)
    importer.add_argument("--expected-sha256", help="optional known archive digest")
    args = parser.parse_args()
    try:
        if args.command == "export":
            count, duplicates, digest = export_snapshot(args.corpus, args.output)
            print(f"archive={args.output} cases={count} duplicate_feedback_dropped={duplicates} "
                  f"sha256={digest}")
        else:
            imported, skipped, digest = import_snapshot(
                args.archive, args.workdir, args.expected_sha256)
            print(f"archive={args.archive} imported={imported} existing={skipped} "
                  f"sha256={digest} workdir={args.workdir}")
    except (OSError, ValueError, tarfile.TarError, EOFError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
