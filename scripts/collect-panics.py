#!/usr/bin/env python3
"""Preserve panic reports and in-flight inputs in per-collection manifests."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parent.parent
KNOWN = json.loads((ROOT / "known/known_issues.json").read_text(encoding="utf-8"))
MAX_REPORT = 32 * 1024 * 1024
MAX_INPUT = 2 * 1024 * 1024
MAX_MARKER = 64 * 1024
MAX_LEGACY_MANIFEST = 16 * 1024 * 1024


def command_output(*args: str) -> str | None:
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def utc_timestamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def stable_read(path: Path, limit: int) -> tuple[bytes, os.stat_result]:
    """Read one regular inode, with bounded bytes and no FIFO/symlink follow."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("evidence path is not a regular file")
        if before.st_size > limit:
            raise ValueError(f"file exceeds {limit} byte evidence limit")
        chunks, size = [], 0
        while size <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise ValueError(f"file exceeds {limit} byte evidence limit")
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_mtime_ns,
                before.st_ctime_ns, before.st_size) != (
                after.st_dev, after.st_ino, after.st_mtime_ns,
                after.st_ctime_ns, after.st_size) or size != before.st_size:
            raise ValueError("file changed while being read")
        return b"".join(chunks), before
    finally:
        os.close(fd)


def save_bytes(path: Path, contents: bytes) -> None:
    """Create a content-addressed copy once, without replacing earlier evidence."""
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            existing, _ = stable_read(path, len(contents))
            if existing != contents:
                raise ValueError(f"evidence filename collision: {path}")
    finally:
        temporary.unlink(missing_ok=True)


def save_json(path: Path, data: dict, *, replace: bool = False) -> None:
    contents = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if not replace:
        save_bytes(path, contents)
        return
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    try:
        save_bytes(temporary, contents)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def preserve_legacy_manifest(out_dir: Path) -> None:
    """Keep the last manifest written by older collectors before replacing its path."""
    legacy = out_dir / "manifest.json"
    try:
        existing = legacy.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(existing.st_mode):
        raise ValueError("existing manifest path is not a regular file")
    original, _ = stable_read(legacy, MAX_LEGACY_MANIFEST)
    try:
        if json.loads(original).get("collection_id"):
            return
    except (ValueError, AttributeError):
        pass
    directory = out_dir / "collections" / f"legacy-{hashlib.sha256(original).hexdigest()}"
    directory.mkdir(parents=True, exist_ok=True)
    save_bytes(directory / "manifest.json", original)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--reports-dir", type=Path, action="append")
    parser.add_argument("--since", type=float, help="report file mtime lower bound, Unix seconds")
    parser.add_argument("--until", type=float, help="report file mtime upper bound, Unix seconds")
    args = parser.parse_args()
    if any(value is not None and not math.isfinite(value)
           for value in (args.since, args.until)):
        parser.error("--since and --until must be finite timestamps")
    run_dir = args.run_dir.resolve()
    if not run_dir.is_dir():
        parser.error(f"run directory does not exist: {run_dir}")

    marker = run_dir / "run-start"
    if not marker.is_file() and args.since is None:
        parser.error("run-start is missing; provide --since to collect without run attribution")
    if marker.is_file():
        try:
            marker_bytes, marker_stat = stable_read(marker, MAX_MARKER)
        except (OSError, ValueError) as exc:
            parser.error(f"run-start cannot be read safely: {exc}")
        marker_mtime_ns = marker_stat.st_mtime_ns
    else:
        marker_bytes = b""
        marker_mtime_ns = None
    marker_sha256 = hashlib.sha256(marker_bytes).hexdigest() if marker_bytes else None
    since = args.since if args.since is not None else marker_mtime_ns / 1_000_000_000
    until = args.until
    run_end = run_dir / "run-end"
    if until is None:
        try:
            end_stat = run_end.lstat()
        except FileNotFoundError:
            end_stat = None
        if end_stat is not None and not stat.S_ISREG(end_stat.st_mode):
            parser.error("run-end must be a regular file")
        if end_stat is not None and end_stat.st_mtime > since:
            until = end_stat.st_mtime
    if until is not None and until <= since:
        parser.error("--until must be after --since")
    try:
        utc_timestamp(since)
        if until is not None:
            utc_timestamp(until)
    except (OverflowError, OSError, ValueError):
        parser.error("collection timestamps are outside the supported date range")
    run_info = {}
    for line in marker_bytes.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            run_info[key] = value
    run_id = hashlib.sha256(
        f"{run_dir}\n{marker_mtime_ns}\n{marker_sha256}\n{since}".encode()
    ).hexdigest()

    out_dir = run_dir / "panics"
    reports_out = out_dir / "reports"
    inputs_out = out_dir / "inputs"
    reports_out.mkdir(parents=True, exist_ok=True)
    inputs_out.mkdir(parents=True, exist_ok=True)
    collection_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + \
        f"-{os.getpid()}-{uuid.uuid4().hex[:12]}"
    collection_dir = out_dir / "collections" / collection_id
    collection_dir.mkdir(parents=True)
    directories = args.reports_dir or [
        Path("/Library/Logs/DiagnosticReports"),
        Path.home() / "Library/Logs/DiagnosticReports",
    ]
    copied = []
    errors = []
    for directory in directories:
        if not directory.is_dir():
            continue
        reports = set(directory.glob("*.panic"))
        reports.update(report for report in directory.glob("*.ips")
                       if report.name.lower().startswith(("kernel-", "kernel_", "panic-", "panic_")))
        for report in sorted(reports):
            try:
                before = report.lstat()
                report_mtime = before.st_mtime
                if report_mtime < since or (until is not None and report_mtime >= until):
                    continue
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError("report path is not a regular file")
                contents, copied_stat = stable_read(report, MAX_REPORT)
                report_mtime = copied_stat.st_mtime
                if report_mtime < since or (until is not None and report_mtime >= until):
                    continue
                digest = hashlib.sha256(contents).hexdigest()
                destination = reports_out / f"{digest}{report.suffix}"
                save_bytes(destination, contents)
            except (OSError, ValueError) as exc:
                errors.append(f"{report}: {exc}")
                continue
            copied.append({"source": str(report), "copy": str(destination), "sha256": digest,
                           "source_mtime_utc": utc_timestamp(report_mtime)})

    pending = []
    for case in sorted(run_dir.glob("pending-*.case")):
        try:
            before = case.lstat()
            case_mtime = before.st_mtime
            if case_mtime < since or (until is not None and case_mtime >= until):
                continue
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("pending case path is not a regular file")
            contents, copied_stat = stable_read(case, MAX_INPUT)
            case_mtime = copied_stat.st_mtime
            if case_mtime < since or (until is not None and case_mtime >= until):
                continue
            digest = hashlib.sha256(contents).hexdigest()
            destination = inputs_out / f"{case.stem}-{digest}.case"
            save_bytes(destination, contents)
        except (OSError, ValueError) as exc:
            errors.append(f"{case}: {exc}")
            continue
        if run_info.get("class") == "IOSurfacePublicAPI":
            replay = ["./build/odyssey-surface", "replay", "--case", str(destination)]
        elif run_info.get("class") == "KqueuePublicAPI":
            replay = ["./build/odyssey-kqueue", "replay", "--case", str(destination),
                      "--workdir", str(run_dir)]
        elif run_info.get("class") == "MachVMUserAPI":
            replay = ["./build/odyssey-machvm", "replay", "--case", str(destination),
                      "--workdir", str(run_dir)]
        elif run_info.get("class") == "MachPortUserAPI":
            replay = ["./build/odyssey-machport", "replay", "--case", str(destination),
                      "--workdir", str(run_dir)]
        elif run_info.get("class") == "UnixSocketPublicAPI":
            replay = ["./build/odyssey-unixsock", "replay", "--case", str(destination),
                      "--workdir", str(run_dir)]
        else:
            replay = ["./build/odyssey-fuzz", "replay", "--class", run_info.get("class", "CLASS"),
                      "--type", run_info.get("type", "0"), "--case", str(destination)]
            if run_info.get("name"):
                replay.extend(["--name", run_info["name"]])
        pending.append({"path": str(destination), "sha256": digest,
                        "sha256_prefix": digest[:16], "source_mtime_utc": utc_timestamp(case_mtime),
                        "replay_command": replay})

    known_regression = None
    known_input = run_dir / "input.bin"
    known_id = run_info.get("known_issue_id")
    if known_id and known_input.exists():
        try:
            contents, _ = stable_read(known_input, 1024 * 1024)
            digest = hashlib.sha256(contents).hexdigest()
            destination = inputs_out / f"known-input-{digest}.bin"
            save_bytes(destination, contents)
            known_regression = {
                "id": known_id, "input": str(destination),
                "input_sha256": digest,
                "evidence_status": "run_input_only_no_issue_identity",
            }
            if KNOWN.get(known_id, {}).get("runner", {}).get("status") == "implemented":
                known_regression["replay_command"] = [
                    "python3", "scripts/known-regression.py", "run", "--id",
                    known_id, "--duration", run_info.get("duration", "5"),
                    "--iterations", run_info.get("iterations", "200000")]
        except (OSError, ValueError) as exc:
            errors.append(f"{known_input}: {exc}")

    alias_safe = True
    try:
        preserve_legacy_manifest(out_dir)
    except (OSError, ValueError) as exc:
        errors.append(f"{out_dir / 'manifest.json'}: {exc}")
        alias_safe = False

    manifest = {
        "collection_id": collection_id,
        "run_id": run_id,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_status": ("incomplete_collection" if errors else
                              "unverified_candidate" if copied else "no_panic_report"),
        "attribution": {
            "status": "bounded_time_window" if until is not None else "unbounded_time_window",
            "start_utc": utc_timestamp(since),
            "end_utc": utc_timestamp(until) if until is not None else None,
            "basis": "report_file_mtime",
            "run_marker_sha256": marker_sha256,
        },
        "run": run_info,
        "environment": {
            "machine": platform.machine(), "kernel": platform.release(),
            "macos": command_output("sw_vers"),
            "hardware_model": command_output("sysctl", "-n", "hw.model"),
            "sip": command_output("csrutil", "status"),
        },
        "reports": copied,
        "last_pending_cases": pending,
        "known_regression": known_regression,
        "collection_errors": errors,
    }
    save_json(collection_dir / "manifest.json", manifest)
    if alias_safe:
        save_json(out_dir / "manifest.json", manifest, replace=True)
    print(f"reports={len(copied)} pending_cases={len(pending)} "
          f"manifest={collection_dir / 'manifest.json'} output={out_dir}")
    if errors:
        print(f"incomplete panic evidence collection: {len(errors)} error(s); "
              f"see {collection_dir / 'manifest.json'}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
