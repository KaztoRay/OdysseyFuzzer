#!/usr/bin/env python3
"""Preserve ImageIO process crashes and pending inputs from a bounded run."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import uuid


MAX_REPORT = 16 * 1024 * 1024
MAX_INPUT = 2 * 1024 * 1024
PROCESS = "odyssey-imageio"


def utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def command_output(*argv: str) -> str | None:
    try:
        result = subprocess.run(argv, capture_output=True, text=True,
                                timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def save_bytes(path: Path, contents: bytes) -> None:
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if stable_read(path, len(contents)) != contents:
                raise ValueError(f"evidence filename collision: {path}")
    finally:
        temporary.unlink(missing_ok=True)


def save_json(path: Path, data: dict, *, replace: bool = False) -> None:
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    if not replace:
        save_bytes(path, payload)
        return
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    try:
        save_bytes(temporary, payload)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def process_name(report: bytes, suffix: str) -> str | None:
    beginning = report[:262144].decode("utf-8", errors="replace")
    if suffix == ".ips":
        found = re.search(r'"procName"\s*:\s*"([^"\\]{1,128})"', beginning)
        return found.group(1) if found else None
    found = re.search(r"(?m)^Process:\s*([^\s\[]+)", beginning)
    return found.group(1) if found else None


def crash_fingerprint(report: bytes, suffix: str) -> tuple[str, str]:
    """Group only reports with a concrete exception and three stable frames."""
    exact = hashlib.sha256(report).hexdigest()
    text = report.decode("utf-8", errors="replace")
    if suffix == ".ips":
        decoder = json.JSONDecoder()
        try:
            stripped = text.lstrip()
            _, first_end = decoder.raw_decode(stripped)
            body, _ = decoder.raw_decode(stripped[first_end:].lstrip())
            exception = body.get("exception") or {}
            threads = body.get("threads") or []
            crashed = next((thread for thread in threads
                            if isinstance(thread, dict) and thread.get("triggered")), None)
            frames = (crashed or {}).get("frames") or []
            images = body.get("usedImages") or []
            identity = []
            for frame in frames[:3]:
                if not isinstance(frame, dict):
                    break
                index = frame.get("imageIndex")
                image_info = images[index] if isinstance(index, int) and \
                    0 <= index < len(images) else None
                image = image_info.get("name") if isinstance(image_info, dict) else None
                symbol = frame.get("symbol")
                offset = frame.get("imageOffset")
                if not image or not isinstance(offset, int):
                    break
                identity.append([image, image_info.get("uuid"), symbol, offset])
            if exception.get("type") and len(identity) == 3:
                basis = ["ips_stack_v1", body.get("osVersion"),
                         exception.get("type"), exception.get("signal"), identity]
                return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest(), \
                    "exception_and_three_frames"
        except (ValueError, AttributeError, TypeError, IndexError, KeyError):
            pass
    else:
        kind = re.search(r"(?m)^Exception Type:\s*(.+)$", text)
        thread = re.search(r"(?m)^Thread \d+ Crashed:.*$", text)
        version = re.search(r"(?m)^OS Version:\s*(.+)$", text)
        if kind and thread:
            frames = []
            for line in text[thread.end():].splitlines()[1:4]:
                found = re.match(r"\s*\d+\s+(\S+)\s+0x[0-9a-fA-F]+\s+(.+)", line)
                if not found:
                    break
                frames.append([found.group(1), found.group(2).strip()])
            if len(frames) == 3:
                basis = ["crash_stack_v1", version.group(1) if version else None,
                         kind.group(1).strip(), frames]
                return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest(), \
                    "exception_and_three_frames"
    return exact, "exact_report"


def _read_up_to(fd: int, amount: int) -> bytes:
    chunks = []
    while amount > 0:
        chunk = os.read(fd, min(amount, 65536))
        if not chunk:
            break
        chunks.append(chunk)
        amount -= len(chunk)
    return b"".join(chunks)


def _unchanged(before: os.stat_result, after: os.stat_result) -> bool:
    return (before.st_dev, before.st_ino, before.st_mtime_ns,
            before.st_ctime_ns, before.st_size) == (
            after.st_dev, after.st_ino, after.st_mtime_ns,
            after.st_ctime_ns, after.st_size)


def _stable_read(path: Path, limit: int, suffix: str | None = None
                 ) -> tuple[bytes | None, os.stat_result]:
    """Use one nonblocking, no-follow descriptor for filtering and copying."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("evidence path is not a regular file")
        if suffix is not None:
            prefix_length = min(before.st_size, 262144)
            prefix = _read_up_to(fd, prefix_length)
            if (len(prefix) != prefix_length or
                    not _unchanged(before, os.fstat(fd))):
                raise ValueError("file changed while being read")
            if process_name(prefix, suffix) != PROCESS:
                return None, before
        else:
            prefix = b""
        if before.st_size > limit:
            raise ValueError(f"file exceeds {limit} byte evidence limit")
        contents = prefix + _read_up_to(fd, limit + 1 - len(prefix))
        if len(contents) > limit:
            raise ValueError(f"file exceeds {limit} byte evidence limit")
        if len(contents) != before.st_size or not _unchanged(before, os.fstat(fd)):
            raise ValueError("file changed while being read")
        return contents, before
    finally:
        os.close(fd)


def stable_read(path: Path, limit: int) -> bytes:
    contents, _ = _stable_read(path, limit)
    if contents is None:
        raise ValueError("evidence path has no readable contents")
    return contents


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--reports-dir", type=Path, action="append")
    parser.add_argument("--since", type=float)
    parser.add_argument("--until", type=float)
    args = parser.parse_args()
    if any(value is not None and not math.isfinite(value)
           for value in (args.since, args.until)):
        parser.error("--since and --until must be finite timestamps")
    run_dir = args.run_dir.resolve()
    marker = run_dir / "run-start"
    if not run_dir.is_dir() or not marker.is_file():
        parser.error("run directory with run-start is required")
    try:
        marker_bytes, marker_stat = _stable_read(marker, 65536)
    except (OSError, ValueError) as exc:
        parser.error(f"run-start cannot be read safely: {exc}")
    if marker_bytes is None:
        parser.error("run-start has no readable contents")
    run_info = dict(line.split("=", 1) for line in
                    marker_bytes.decode("utf-8", errors="replace").splitlines()
                    if "=" in line)
    if run_info.get("harness") != "imageio":
        parser.error("run marker does not identify the ImageIO harness")
    since = args.since if args.since is not None else marker_stat.st_mtime
    end = run_dir / "run-end"
    until = args.until
    if until is None:
        try:
            end_stat = end.lstat()
        except FileNotFoundError:
            end_stat = None
        if end_stat is not None and not stat.S_ISREG(end_stat.st_mode):
            parser.error("run-end must be a regular file")
        if end_stat is not None and end_stat.st_mtime > since:
            until = end_stat.st_mtime
    if until is not None and until <= since:
        parser.error("--until must be after --since")
    try:
        utc(since)
        if until is not None:
            utc(until)
    except (OverflowError, OSError, ValueError):
        parser.error("collection timestamps are outside the supported date range")

    root = run_dir / "userland-crashes"
    reports_out, inputs_out = root / "reports", root / "inputs"
    reports_out.mkdir(parents=True, exist_ok=True)
    inputs_out.mkdir(parents=True, exist_ok=True)
    collection_id = (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") +
                     f"-{os.getpid()}-{uuid.uuid4().hex[:12]}")
    collection = root / "collections" / collection_id
    collection.mkdir(parents=True)
    errors, reports, pending = [], [], []
    directories = args.reports_dir or [Path("/Library/Logs/DiagnosticReports"),
                                       Path.home() / "Library/Logs/DiagnosticReports"]
    seen = set()
    for directory in directories:
        if not directory.is_dir():
            continue
        for report in sorted((*directory.glob("*.crash"), *directory.glob("*.ips"))):
            try:
                before = report.lstat()
                stamp = before.st_mtime
                if stamp < since or (until is not None and stamp >= until):
                    continue
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError("report path is not a regular file")
                contents, copied_stat = _stable_read(report, MAX_REPORT,
                                                      report.suffix.lower())
                if contents is None:
                    continue
                stamp = copied_stat.st_mtime
                if stamp < since or (until is not None and stamp >= until):
                    continue
                digest = hashlib.sha256(contents).hexdigest()
                if digest in seen:
                    continue
                destination = reports_out / f"{digest}{report.suffix.lower()}"
                save_bytes(destination, contents)
                seen.add(digest)
                fingerprint, strength = crash_fingerprint(contents,
                                                          report.suffix.lower())
                reports.append({"source": str(report), "copy": str(destination),
                                "sha256": digest, "fingerprint": fingerprint,
                                "fingerprint_strength": strength,
                                "source_mtime_utc": utc(stamp)})
            except (OSError, ValueError) as exc:
                errors.append(f"{report}: {exc}")
    for case in sorted(run_dir.glob("pending-imageio-*.case")):
        try:
            before = case.lstat()
            stamp = before.st_mtime
            if stamp < since or (until is not None and stamp >= until):
                continue
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("pending case path is not a regular file")
            contents, copied_stat = _stable_read(case, MAX_INPUT)
            if contents is None:
                raise ValueError("pending case has no readable contents")
            stamp = copied_stat.st_mtime
            if stamp < since or (until is not None and stamp >= until):
                continue
            digest = hashlib.sha256(contents).hexdigest()
            destination = inputs_out / f"{digest}.case"
            save_bytes(destination, contents)
            pending.append({"copy": str(destination), "sha256": digest,
                            "source_mtime_utc": utc(stamp),
                            "replay_command": ["./build/odyssey-imageio", "replay",
                                               "--case", str(destination)]})
        except (OSError, ValueError) as exc:
            errors.append(f"{case}: {exc}")
    manifest = {
        "collection_id": collection_id,
        "run_id": hashlib.sha256((str(run_dir) + "\n" +
                                  str(marker_stat.st_mtime_ns) + "\n" +
                                  hashlib.sha256(marker_bytes).hexdigest()).encode()).hexdigest(),
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "process": PROCESS, "run": run_info,
        "environment": {"machine": platform.machine(),
                        "kernel": platform.release(),
                        "macos": command_output("sw_vers")},
        "attribution": {"status": "bounded_time_window" if until is not None else
                        "unbounded_time_window", "start_utc": utc(since),
                        "end_utc": utc(until) if until is not None else None,
                        "basis": "report_file_mtime"},
        "validation_status": "unverified_userland_crash_candidate" if reports else
                             "no_matching_crash_report",
        "reports": reports, "last_pending_cases": pending,
        "collection_errors": errors,
    }
    save_json(collection / "manifest.json", manifest)
    save_json(root / "manifest.json", manifest, replace=True)
    print(json.dumps({"reports": len(reports), "pending_cases": len(pending),
                      "collection_errors": len(errors),
                      "manifest": str(collection / "manifest.json")}, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
