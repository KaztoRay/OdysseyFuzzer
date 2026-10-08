#!/usr/bin/env python3
"""Read-only structural audit of IOSurface corpus directories or tar.gz snapshots.

The offsets and bounds mirror surface_case_t and valid_case() in src/surface.c.
Counts and validation reasons are emitted, never case data or embedded payloads.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile


MAGIC = 0x4F445953
MAX_ALLOC = 1024 * 1024
OLD_SIZE = 312  # offsetof(surface_case_t, result_flags)
NEW_SIZE = 328  # sizeof(surface_case_t)
RACE_OPERATION = 128
RACE_MODE_SHIFT = 8
RACE_MODE_MASK = 3 << RACE_MODE_SHIFT
CASE_NAME = re.compile(r"[0-9a-f]{16}\.case\Z")
MASK64 = (1 << 64) - 1


def mix(value: int) -> int:
    """The 64-bit mix() used by src/surface.c."""
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
    return value ^ (value >> 31)


def content_hash(fields: tuple[int, ...], data: bytes) -> int:
    """Name used by save_case(..., replace=true) for upgraded seed cases."""
    width, height = fields[2:4]
    result = mix(width ^ (height << 32))
    for field in fields[4:12]:
        result = mix(result ^ field)
    for value in data[56:56 + fields[10]]:
        result = mix(result ^ value)
    return result


def validate(data: bytes) -> tuple[str | None, tuple[int, ...] | None, int | None]:
    """Return a reason for invalid payload, or parsed fields and feedback key."""
    if len(data) not in (OLD_SIZE, NEW_SIZE):
        return "size", None, None
    fields = struct.unpack_from("<12I", data)
    feedback = struct.unpack_from("<Q", data, 48)[0]
    (magic, version, width, height, element_size, _, optional_mask,
     bytes_per_row, alloc_size, offset, data_len, operation_mask) = fields
    if magic != MAGIC:
        return "magic", None, None
    if (version, len(data)) not in ((1, OLD_SIZE), (2, NEW_SIZE)):
        return "version_or_length", None, None
    planar = bool(operation_mask & 8)
    row = width * element_size
    if optional_mask & 1:
        row = max(row, bytes_per_row)
    plane_row = ((width + 1) // 2) * 2 if planar else 0
    actual_offset = offset * (2 if planar else 1) if optional_mask & 4 else 0
    if (width > 1024 or height > 1024 or not 1 <= element_size <= 16 or
            bytes_per_row > MAX_ALLOC or alloc_size > MAX_ALLOC or
            offset > MAX_ALLOC or data_len > 256 or
            actual_offset + (row + plane_row) * height > MAX_ALLOC):
        return "bounds", None, None
    return None, fields, feedback


def directory_entries(directory: Path):
    """Yield only regular .case contents; do not follow symlinks."""
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.endswith(".case"):
                yield "other", None, None
                continue
            try:
                metadata = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(metadata.st_mode):
                    yield "case", entry.name, None
                    continue
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(entry.path, flags)
                with os.fdopen(fd, "rb") as stream:
                    data = stream.read(NEW_SIZE + 1)
                yield "case", entry.name, data
            except OSError:
                yield "case", entry.name, None


def archive_entries(archive_path: Path):
    """Inspect snapshot members in memory; never extract to disk."""
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.name.startswith("corpus/") or "/" in member.name[7:]:
                yield "other", None, None
                continue
            name = member.name[7:]
            if not name.endswith(".case"):
                yield "other", None, None
                continue
            if not member.isfile() or member.size not in (OLD_SIZE, NEW_SIZE):
                yield "case", name, None
                continue
            stream = archive.extractfile(member)
            yield "case", name, stream.read(NEW_SIZE + 1) if stream else None


def audit(entries, source: str) -> dict:
    total_entries = ignored_entries = case_files = valid_payloads = 0
    invalid_reasons = Counter()
    filename_kinds = Counter()
    race_modes = Counter({"none": 0, "mode_0": 0, "mode_1": 0,
                          "mode_2": 0, "reserved_mode_3": 0})
    feedback_counts = Counter()
    content_counts = Counter()
    zero_feedback_files = 0
    for kind, name, data in entries:
        total_entries += 1
        if kind == "other":
            ignored_entries += 1
            continue
        case_files += 1
        if data is None:
            invalid_reasons["not_regular_or_unreadable"] += 1
            continue
        reason, fields, feedback = validate(data)
        if reason:
            invalid_reasons[reason] += 1
            continue
        assert fields is not None and feedback is not None and name is not None
        valid_payloads += 1
        if feedback:
            feedback_counts[feedback] += 1
        else:
            zero_feedback_files += 1
        content_counts[hashlib.sha256(data).digest()] += 1
        if CASE_NAME.fullmatch(name):
            filename_key = int(name[:16], 16)
            if filename_key == feedback:
                filename_kinds["feedback_key"] += 1
            elif filename_key == content_hash(fields, data):
                filename_kinds["content_hash"] += 1
            else:
                filename_kinds["conflict"] += 1
        else:
            filename_kinds["invalid_name"] += 1
        operation_mask = fields[11]
        if operation_mask & RACE_OPERATION:
            encoded_mode = (operation_mask & RACE_MODE_MASK) >> RACE_MODE_SHIFT
            key = f"mode_{encoded_mode}" if encoded_mode < 3 else "reserved_mode_3"
            race_modes[key] += 1
        else:
            race_modes["none"] += 1
    return {
        "source": source,
        "entries_total": total_entries,
        "case_files": case_files,
        "ignored_entries": ignored_entries,
        "valid_payloads": valid_payloads,
        "invalid_payloads": case_files - valid_payloads,
        "invalid_reasons": dict(sorted(invalid_reasons.items())),
        "distinct_nonzero_feedback_keys": len(feedback_counts),
        "duplicate_feedback_files": sum(count - 1 for count in feedback_counts.values()),
        "duplicate_exact_files": sum(count - 1 for count in content_counts.values()),
        "zero_feedback_files": zero_feedback_files,
        "filename_kinds": {key: filename_kinds[key] for key in
                           ("feedback_key", "content_hash", "conflict", "invalid_name")},
        "race_modes": dict(race_modes),
    }


def print_text(results: list[dict]) -> None:
    for result in results:
        print(result["source"])
        print(f"  case_files={result['case_files']}  valid_payloads={result['valid_payloads']}"
              f"  invalid_payloads={result['invalid_payloads']}"
              f"  ignored_entries={result['ignored_entries']}")
        print(f"  distinct_nonzero_feedback_keys={result['distinct_nonzero_feedback_keys']}"
              f"  duplicate_feedback_files={result['duplicate_feedback_files']}"
              f"  duplicate_exact_files={result['duplicate_exact_files']}"
              f"  zero_feedback_files={result['zero_feedback_files']}")
        print("  filename_kinds=" + json.dumps(result["filename_kinds"], sort_keys=True))
        print("  race_modes=" + json.dumps(result["race_modes"], sort_keys=True))
        if result["invalid_reasons"]:
            print("  invalid_reasons=" + json.dumps(result["invalid_reasons"], sort_keys=True))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", nargs="*", type=Path,
                        help="corpus directories to inspect without modifying")
    parser.add_argument("--archive", action="append", type=Path, default=[],
                        help="optional tar.gz corpus snapshot; may be repeated")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    if not args.directories and not args.archive:
        parser.error("provide at least one corpus directory or --archive")
    results = []
    try:
        for directory in args.directories:
            if not directory.is_dir():
                parser.error(f"not a directory: {directory}")
            results.append(audit(directory_entries(directory), str(directory)))
        for archive_path in args.archive:
            results.append(audit(archive_entries(archive_path), str(archive_path)))
    except (OSError, tarfile.TarError) as exc:
        parser.error(str(exc))
    if args.format == "json":
        json.dump({"corpora": results}, sys.stdout, indent=2)
        print()
    else:
        print_text(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
