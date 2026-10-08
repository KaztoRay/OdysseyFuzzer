#!/usr/bin/env python3
"""Run a bounded, previously disclosed kernel regression and preserve evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / "known/known_issues.json").read_text(encoding="utf-8"))
BINARIES = {"CVE-2024-44285": ROOT / "build/known-44285"}


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def macos_version() -> str | None:
    try:
        result = subprocess.run(["sw_vers", "-productVersion"], text=True,
                                capture_output=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def assess_run(outcome: str, report_count: int) -> str:
    """A report during a known-path test is not proof of the disclosed bug."""
    if outcome != "completed":
        return outcome
    return "unverified_panic_candidate" if report_count else "not_reproduced_in_this_run"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("list", "run"))
    parser.add_argument("--id", choices=tuple(CATALOG), default="CVE-2024-44285")
    parser.add_argument("--duration", type=int, default=5)
    parser.add_argument("--iterations", type=int, default=200000)
    parser.add_argument("--workdir", type=Path)
    args = parser.parse_args()
    if args.action == "list":
        print(json.dumps(CATALOG, indent=2, ensure_ascii=False))
        return 0
    if not (1 <= args.duration <= 60 and 1 <= args.iterations <= 100000000):
        parser.error("invalid duration or iteration limit")
    binary = BINARIES[args.id]
    if not binary.is_file():
        parser.error(f"build first: {binary}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    workdir = (args.workdir or ROOT / "runs/known" / args.id / f"{stamp}-{os.getpid()}").resolve()
    if workdir.exists() and any(workdir.iterdir()):
        parser.error("workdir must be empty to preserve evidence from earlier runs")
    workdir.mkdir(parents=True, exist_ok=True)
    command = [str(binary), "--duration", str(args.duration), "--iterations",
               str(args.iterations), "--workdir", str(workdir)]
    status = "harness_error"
    stdout = stderr = ""
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = proc.communicate(timeout=args.duration + 10)
        status = "completed" if proc.returncode == 0 else "harness_error"
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=1)
            status = "timed_out"
        except subprocess.TimeoutExpired:
            status = "stuck_after_kill"
    if status != "stuck_after_kill" and (workdir / "run-start").exists():
        with (workdir / "run-end").open("x", encoding="utf-8") as marker:
            marker.write(datetime.now(timezone.utc).isoformat() + "\n")
            marker.flush()
            os.fsync(marker.fileno())
        collected = subprocess.run([sys.executable, str(ROOT / "scripts/collect-panics.py"),
                                    str(workdir)], text=True, capture_output=True,
                                   timeout=30, check=False)
        if collected.returncode:
            print(collected.stderr, file=sys.stderr)
            status = "collector_error"
    manifest_path = workdir / "panics/manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    report_count = len(manifest.get("reports", []))
    triage = None
    if manifest_path.exists():
        triaged = subprocess.run([sys.executable, str(ROOT / "scripts/triage-findings.py"),
                                  str(workdir), "--database", str(ROOT / "runs/findings.sqlite")],
                                 text=True, capture_output=True, timeout=30, check=False)
        if triaged.returncode:
            print(triaged.stderr, file=sys.stderr)
            status = "triage_error"
        else:
            triage = json.loads(triaged.stdout)
    version = macos_version()
    status = assess_run(status, report_count)
    result = {
        "known_issue_id": args.id,
        "classification": "previously_disclosed",
        "status": status,
        "panic_attribution": "unverified" if report_count else "none",
        "report_time_window": (manifest.get("attribution") or {}).get("status"),
        "workdir": str(workdir),
        "macos_version": version,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "binary_sha256": digest(binary),
        "input_sha256": digest(workdir / "input.bin"),
        "reports": report_count,
        "triage": triage,
        "stdout": stdout.strip(),
        "stderr": stderr.strip(),
        "advisory": CATALOG[args.id]["advisory"],
        "reproducer_reference": CATALOG[args.id]["reproducer_reference"],
    }
    (workdir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if status in ("not_reproduced_in_this_run", "unverified_panic_candidate") else 1


if __name__ == "__main__":
    raise SystemExit(main())
