#!/usr/bin/env python3
"""Copy kernel panic reports and the last in-flight inputs into a run directory."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess


def command_output(*args: str) -> str | None:
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--reports-dir", type=Path, action="append")
    args = parser.parse_args()
    run_dir = args.run_dir.resolve()
    if not run_dir.is_dir():
        parser.error(f"run directory does not exist: {run_dir}")

    out_dir = run_dir / "panics"
    out_dir.mkdir(exist_ok=True)
    marker = run_dir / "run-start"
    since = marker.stat().st_mtime if marker.exists() else 0
    run_info = {}
    if marker.exists():
        for line in marker.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                run_info[key] = value
    directories = args.reports_dir or [
        Path("/Library/Logs/DiagnosticReports"),
        Path.home() / "Library/Logs/DiagnosticReports",
    ]
    copied = []
    for directory in directories:
        if not directory.is_dir():
            continue
        reports = set(directory.glob("*.panic"))
        reports.update(report for report in directory.glob("*.ips")
                       if report.name.lower().startswith(("kernel-", "kernel_", "panic-", "panic_")))
        for report in sorted(reports):
            if report.stat().st_mtime < since:
                continue
            digest = hashlib.sha256(report.read_bytes()).hexdigest()
            destination = out_dir / f"{digest[:16]}{report.suffix}"
            if not destination.exists():
                shutil.copy2(report, destination)
            copied.append({"source": str(report), "copy": str(destination), "sha256": digest})

    pending = []
    for case in sorted(run_dir.glob("pending-*.case")):
        if case.stat().st_mtime < since:
            continue
        digest = hashlib.sha256(case.read_bytes()).hexdigest()[:16]
        destination = out_dir / f"{case.stem}-{digest}.case"
        shutil.copy2(case, destination)
        if run_info.get("class") == "IOSurfacePublicAPI":
            replay = ["./build/odyssey-surface", "replay", "--case", str(destination)]
        else:
            replay = ["./build/odyssey-fuzz", "replay", "--class", run_info.get("class", "CLASS"),
                      "--type", run_info.get("type", "0"), "--case", str(destination)]
            if run_info.get("name"):
                replay.extend(["--name", run_info["name"]])
        pending.append({"path": str(destination), "sha256_prefix": digest,
                        "replay_command": replay})

    known_regression = None
    known_input = run_dir / "input.bin"
    if run_info.get("known_issue_id") and known_input.is_file():
        digest = hashlib.sha256(known_input.read_bytes()).hexdigest()
        destination = out_dir / f"known-input-{digest[:16]}.bin"
        if not destination.exists():
            shutil.copy2(known_input, destination)
        known_regression = {
            "id": run_info["known_issue_id"], "input": str(destination),
            "input_sha256": digest,
            "replay_command": ["python3", "scripts/known-regression.py", "run", "--id",
                               run_info["known_issue_id"], "--duration",
                               run_info.get("duration", "5"), "--iterations",
                               run_info.get("iterations", "200000")],
        }

    manifest = {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_status": "unverified_candidate" if copied else "no_panic_report",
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
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"reports={len(copied)} pending_cases={len(pending)} output={out_dir}")


if __name__ == "__main__":
    main()
