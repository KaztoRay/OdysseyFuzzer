#!/usr/bin/env python3
"""Export a deterministic IOSurface corpus snapshot, one case per feedback key.

Every zero-feedback case is retained. The input files are only read. Output is
published atomically and an existing archive is never replaced.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile


def load_auditor():
    path = Path(__file__).with_name("audit-corpus.py")
    spec = importlib.util.spec_from_file_location("odyssey_audit_corpus", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load corpus validator: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collect_cases(directory: Path, auditor) -> tuple[list[tuple[str, bytes]], int, int]:
    """Choose the lexicographically first file for each nonzero feedback key."""
    if not directory.is_dir():
        raise ValueError(f"not a corpus directory: {directory}")
    candidates = []
    for kind, name, data in auditor.directory_entries(directory):
        if kind == "other":
            continue
        if name is None or data is None:
            raise ValueError("unreadable or non-regular .case file")
        reason, fields, feedback = auditor.validate(data)
        if reason is not None:
            raise ValueError(f"invalid .case file ({reason})")
        assert fields is not None and feedback is not None
        if not auditor.CASE_NAME.fullmatch(name):
            raise ValueError("invalid .case filename")
        filename_key = int(name[:16], 16)
        if filename_key != feedback and filename_key != auditor.content_hash(fields, data):
            raise ValueError(".case filename conflicts with its contents")
        candidates.append((name, data, feedback))
    if not candidates:
        raise ValueError("corpus contains no .case files")
    selected = []
    seen = set()
    zero_feedback = 0
    for name, data, feedback in sorted(candidates):
        if feedback == 0:
            selected.append((name, data))
            zero_feedback += 1
        elif feedback not in seen:
            selected.append((name, data))
            seen.add(feedback)
    return selected, len(seen), zero_feedback


def tar_info(name: str, size: int, *, directory: bool = False) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.mode = 0o700 if directory else 0o600
    info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    info.size = 0 if directory else size
    return info


def write_snapshot(output: Path, cases: list[tuple[str, bytes]]) -> str:
    """Write fully to a temporary file, then link it without overwriting."""
    if not output.parent.is_dir():
        raise ValueError(f"output directory does not exist: {output.parent}")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"archive already exists: {output}")
    fd, temporary = tempfile.mkstemp(prefix=".odyssey-corpus-", suffix=".tmp",
                                    dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0,
                               compresslevel=9) as compressed:
                with tarfile.open(fileobj=compressed, mode="w",
                                  format=tarfile.PAX_FORMAT) as archive:
                    archive.addfile(tar_info("corpus", 0, directory=True))
                    for name, data in sorted(cases):
                        archive.addfile(tar_info(f"corpus/{name}", len(data)),
                                        io.BytesIO(data))
            raw.flush()
            os.fsync(raw.fileno())
        digest = hashlib.sha256()
        with open(temporary, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        os.link(temporary, output)  # EEXIST leaves the existing archive untouched.
        return digest.hexdigest()
    finally:
        os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, type=Path,
                        help="directory containing IOSurface .case files")
    parser.add_argument("--output", required=True, type=Path,
                        help="new .tar.gz archive path; must not exist")
    args = parser.parse_args()
    try:
        auditor = load_auditor()
        cases, feedback_keys, zero_feedback = collect_cases(args.corpus, auditor)
        digest = write_snapshot(args.output, cases)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(f"archive={args.output} case_count={len(cases)} sha256={digest} "
          f"nonzero_feedback_keys={feedback_keys} zero_feedback_cases={zero_feedback}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
