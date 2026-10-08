#!/usr/bin/env python3
"""Export and import validated, deterministic UNIX socket corpus snapshots.

The binary layout mirrors unixsock_case_t in src/unixsock.c. Version 1 cases
retain their original hash and replay semantics. Version 2 cases use reserved
0 for the safe default, 1 for the original socket-rights behavior, and 3 for
the new socket-send feedback behavior. Import never calls tarfile.extract(),
never overwrites an existing case, and checks
the whole archive and destination corpus for conflicts before writing.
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


MAGIC = 0x4F445955
LEGACY_VERSION = 1
VERSION = 2
CASE_SIZE = 256
MAX_STEPS = 24
MAX_CASES = 32768
MAX_ARCHIVE_SIZE = 128 * 1024 * 1024
CASE_NAME = re.compile(r"[0-9a-f]{16}\.case\Z")
ARCHIVE_NAME = re.compile(r"corpus/[0-9a-f]{16}\.case\Z")
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
MASK64 = (1 << 64) - 1
RESULT_OFFSET = 24 + MAX_STEPS * 8
CASE_SOCKET_RIGHTS = 1
CASE_SOCKET_SEND_TRAIT = 2
RIGHTS_SOCKET_SEND_OK = 1 << 31
VERSION_HASH_TAG = 0x51A7456D43CA2B8E
MODE_HASH_TAG = 0x71794B757F6F3EA9
SOCKET_SEND_TRAIT_HASH_TAG = 0x1CE492F6B9537AD0


def mix(value: int) -> int:
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
    return value ^ (value >> 31)


def input_hash(data: bytes, step_count: int) -> int:
    key = mix(step_count)
    for index in range(step_count):
        action, target, option, length, value = struct.unpack_from(
            "<4BI", data, 24 + index * 8)
        step = (action | target << 8 | option << 16 | length << 24 |
                value << 32)
        key = mix(key ^ step)
    version = struct.unpack_from("<I", data, 4)[0]
    mode = struct.unpack_from("<I", data, 12)[0]
    if version == VERSION:
        key = mix(key ^ VERSION_HASH_TAG)
        if mode & CASE_SOCKET_RIGHTS:
            key = mix(key ^ MODE_HASH_TAG)
        if mode & CASE_SOCKET_SEND_TRAIT:
            key = mix(key ^ SOCKET_SEND_TRAIT_HASH_TAG)
    return key or 1


def feedback_hash(result: tuple[int, ...], mode: int = 0,
                  version: int = VERSION) -> int:
    key = 0xE51D4BC7F924093A
    for feature in result:
        key = mix(key ^ feature)
    if version == VERSION:
        key = mix(key ^ VERSION_HASH_TAG)
        if mode & CASE_SOCKET_RIGHTS:
            key = mix(key ^ MODE_HASH_TAG)
        if mode & CASE_SOCKET_SEND_TRAIT:
            key = mix(key ^ SOCKET_SEND_TRAIT_HASH_TAG)
    return key or 1


def validate_case(name: str, data: bytes) -> int:
    """Return nonzero feedback after checking size, layout, and filename hash."""
    if not CASE_NAME.fullmatch(name):
        raise ValueError(f"invalid case filename: {name}")
    if len(data) != CASE_SIZE:
        raise ValueError(f"invalid case size: {name}")
    magic, version, step_count, reserved, feedback = struct.unpack_from("<4IQ", data)
    valid_mode = ((version == LEGACY_VERSION and reserved == 0) or
                  (version == VERSION and reserved in
                   (0, CASE_SOCKET_RIGHTS,
                    CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT)))
    if magic != MAGIC or not valid_mode or \
            not 1 <= step_count <= MAX_STEPS or feedback == 0:
        raise ValueError(f"invalid case header: {name}")
    for index in range(step_count):
        if data[24 + index * 8] >= 8:
            raise ValueError(f"invalid action in case: {name}")
    result = struct.unpack_from("<10I", data, RESULT_OFFSET)
    send_ok, recv_ok, options_ok, lifecycle, recv_flags, rights, \
        poll_bits, errors, transfer_classes, errors_by_action = result
    allowed_rights = 0x7F
    if reserved & CASE_SOCKET_SEND_TRAIT:
        allowed_rights |= RIGHTS_SOCKET_SEND_OK
    if send_ok & ~0x7F7F or recv_ok & ~0x1F1F1F1F or \
            options_ok & ~0x1F1F or lifecycle & ~0x7F or \
            recv_flags & ~0x7 or rights & ~allowed_rights or \
            poll_bits & ~0xFF or \
            errors & ~0xFF or transfer_classes & ~0xFF or \
            errors_by_action & ~0xFFFFFF:
        raise ValueError(f"invalid result bounds: {name}")
    if feedback != feedback_hash(result, reserved, version):
        raise ValueError(f"feedback does not match results: {name}")
    if int(name[:16], 16) != input_hash(data, step_count):
        raise ValueError(f"filename does not match input: {name}")
    return feedback


def read_regular_case(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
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
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def export_snapshot(corpus: Path, output: Path) -> tuple[int, int, str]:
    cases, duplicates = select_export_cases(corpus)
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError(f"output parent missing or archive already exists: {output}")
    fd, temporary = tempfile.mkstemp(prefix=".unixsock-corpus-", suffix=".tmp",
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
    if archive_path.is_symlink() or not archive_path.is_file() or \
            archive_path.stat().st_size > MAX_ARCHIVE_SIZE:
        raise ValueError("archive missing, symlinked, or too large")
    digest = file_sha256(archive_path)
    if expected_sha256 is not None:
        if not SHA256.fullmatch(expected_sha256):
            raise ValueError("expected SHA-256 must be 64 hexadecimal digits")
        if digest != expected_sha256.lower():
            raise ValueError("archive SHA-256 mismatch")
    cases: dict[str, tuple[bytes, int]] = {}
    feedback_owner: dict[int, str] = {}
    saw_directory = False
    members = 0
    with tarfile.open(archive_path, "r:gz") as archive:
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
            data = stream.read(CASE_SIZE + 1)
            feedback = validate_case(name, data)
            if feedback in feedback_owner:
                raise ValueError(f"duplicate feedback in archive: {name} "
                                 f"and {feedback_owner[feedback]}")
            feedback_owner[feedback] = name
            cases[name] = (data, feedback)
    if not cases:
        raise ValueError("archive contains no cases")
    return cases, digest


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
        fd, temporary = tempfile.mkstemp(prefix=".unixsock-case-", suffix=".tmp",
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
