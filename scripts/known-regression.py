#!/usr/bin/env python3
"""Run bounded disclosed-issue regressions and preserve per-run evidence.

Catalog membership describes a test path, never a confirmed panic identity.
An interrupted batch resumes without replaying its active case.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = ROOT / "known/known_issues.json"
CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
BINARIES = {issue_id: ROOT / entry["runner"]["binary"]
            for issue_id, entry in CATALOG.items()
            if entry.get("runner", {}).get("status") == "implemented"}
SCHEMA_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def macos_version() -> str | None:
    try:
        result = subprocess.run(["sw_vers", "-productVersion"], text=True,
                                capture_output=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def version_tuple(value: str | None) -> tuple[int, ...] | None:
    if not value or not re.fullmatch(r"\d+(?:\.\d+)*", value):
        return None
    return tuple(int(part) for part in value.split("."))


def compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    padded_left = left + (0,) * (width - len(left))
    padded_right = right + (0,) * (width - len(right))
    return (padded_left > padded_right) - (padded_left < padded_right)


def environment_check(entry: dict, architecture: str,
                      version: str | None) -> dict:
    """Keep an unverified redacted oracle out of automatic batch runs."""
    runner = entry["runner"]
    reasons = []
    supported = runner.get("verified_architectures")
    documented_range = bool(supported or runner.get("verified_macos_min") or
                            runner.get("verified_macos_max"))
    if runner.get("oracle") == "redacted_candidate_v1" and not documented_range:
        reasons.append("verified_environment_not_documented")
    if supported and architecture not in supported:
        reasons.append("architecture_outside_verified_range")
    current = version_tuple(version)
    lower = version_tuple(runner.get("verified_macos_min"))
    upper = version_tuple(runner.get("verified_macos_max"))
    if lower or upper:
        if current is None:
            reasons.append("macos_version_unavailable")
        elif (lower and compare_versions(current, lower) < 0) or (
                upper and compare_versions(current, upper) > 0):
            reasons.append("macos_version_outside_verified_range")
    return {"verified": not reasons, "reasons": reasons,
            "documented_range": documented_range,
            "scope": ("range_not_documented" if not documented_range else
                      "outside_documented_range" if reasons else
                      "within_documented_range"),
            "architecture": architecture, "macos_version": version,
            "verified_architectures": supported,
            "verified_macos_min": runner.get("verified_macos_min"),
            "verified_macos_max": runner.get("verified_macos_max")}


def assess_run(outcome: str, report_count: int,
               oracle: str | None = None) -> str:
    """A report during a known-path test is not proof of the disclosed bug."""
    if outcome != "completed":
        return outcome
    if report_count:
        return "unverified_panic_candidate"
    if oracle == "candidate":
        return "unverified_disclosure_candidate"
    if oracle == "unavailable":
        return "oracle_unavailable"
    return "not_reproduced_in_this_run"


def redacted_oracle(issue_id: str, stdout: str) -> str | None:
    """Accept only a complete known-probe summary, never leaked values."""
    for line in reversed(stdout.splitlines()):
        fields = dict(token.split("=", 1) for token in line.split() if "=" in token)
        if fields.get("known_issue") == issue_id:
            value = fields.get("oracle")
            if value not in ("candidate", "not_observed", "unavailable"):
                return None
            try:
                attempts = int(fields["attempts"])
                aio = int(fields["aio_observed"])
                timer = int(fields["timer_observed"])
                pointers = int(fields["pointer_like"])
            except (KeyError, ValueError):
                return None
            if not (0 <= attempts <= 4 and 0 <= pointers <= aio and
                    0 <= timer and aio >= 0):
                return None
            if value == "candidate" and not (attempts and aio >= 2 and
                                              timer and pointers >= 2):
                return None
            if value == "not_observed" and not (attempts and aio >= 2 and timer):
                return None
            return value
    return None


def write_json(path: Path, value: dict, *, replace: bool = False) -> None:
    payload = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    with temporary.open("xb") as output:
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
    try:
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def workdir_available(path: Path) -> bool:
    return not path.exists() or (path.is_dir() and not any(path.iterdir()))


def limit_iterations(entry: dict, requested: int | None) -> int:
    runner = entry["runner"]
    if requested is not None and requested < 1:
        raise ValueError("iterations must be positive")
    value = runner["default_iterations"] if requested is None else requested
    return min(value, runner["max_iterations"])


def limit_duration(entry: dict, requested: int) -> int:
    return min(requested, entry["runner"].get("max_duration_seconds", 60))


def collect(workdir: Path) -> tuple[dict, dict | None, str | None]:
    """Collect an interrupted run without inventing a bounded end marker."""
    if not (workdir / "run-start").is_file():
        return {}, None, "run-start missing"
    try:
        collected = subprocess.run(
            [sys.executable, str(ROOT / "scripts/collect-panics.py"), str(workdir)],
            text=True, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {}, None, f"collector: {exc}"
    if collected.returncode:
        return {}, None, f"collector: {collected.stderr.strip()}"
    manifest_path = workdir / "panics/manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, None, f"manifest: {exc}"
    if not isinstance(manifest, dict):
        return {}, None, "manifest: expected an object"
    if manifest.get("collection_errors"):
        return manifest, None, "collector: report collection was incomplete"
    if not manifest.get("reports"):
        return manifest, None, None
    try:
        triaged = subprocess.run(
            [sys.executable, str(ROOT / "scripts/triage-findings.py"), str(workdir),
             "--database", str(ROOT / "runs/findings.sqlite")],
            text=True, capture_output=True, timeout=30, check=False)
        if triaged.returncode:
            return manifest, None, f"triage: {triaged.stderr.strip()}"
        triage_result = json.loads(triaged.stdout)
        if not isinstance(triage_result, dict):
            return manifest, None, "triage: expected an object"
        return manifest, triage_result, None
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return manifest, None, f"triage: {exc}"


def result_record(issue_id: str, workdir: Path, status: str, *,
                  binary: Path | None, environment: dict, duration: int,
                  iterations: int, manifest: dict | None = None,
                  triage: dict | None = None, stdout: str = "", stderr: str = "",
                  error: str | None = None,
                  binary_sha256: str | None = None,
                  oracle: str | None = None) -> dict:
    entry = CATALOG[issue_id]
    reports = len((manifest or {}).get("reports") or [])
    collection_id = (manifest or {}).get("collection_id")
    immutable_manifest = (workdir / "panics/collections" / collection_id / "manifest.json"
                          if isinstance(collection_id, str) and
                          re.fullmatch(r"[A-Za-z0-9_-]{8,120}", collection_id)
                          else workdir / "panics/manifest.json")
    return {
        "schema_version": SCHEMA_VERSION, "known_issue_id": issue_id,
        "classification": entry["classification"], "status": status,
        "known_issue_match": "unverified" if reports or oracle == "candidate" else
                             "not_observed" if status == "not_reproduced_in_this_run" else
                             "unavailable",
        "redacted_oracle": oracle,
        "panic_attribution": "unverified" if reports else "none",
        "report_time_window": ((manifest or {}).get("attribution") or {}).get("status"),
        "workdir": str(workdir), "macos_version": environment["macos_version"],
        "environment": environment,
        "outside_verified_environment": not environment["verified"],
        "collected_at_utc": utc_now(), "duration_limit_seconds": duration,
        "iteration_limit": iterations,
        "binary_sha256": binary_sha256 if binary_sha256 else
            (digest(binary) if binary else None),
        "input_sha256": digest(workdir / "input.bin"),
        "collection_id": collection_id,
        "manifest_path": str(immutable_manifest) if immutable_manifest.is_file() else None,
        "manifest_sha256": digest(immutable_manifest),
        "reports": reports,
        "duplicate_reports_suppressed":
            triage.get("duplicate_reports_suppressed") if triage else None,
        "triage": triage, "stdout": stdout.strip(), "stderr": stderr.strip(),
        "error": error, "advisory": entry["advisory"],
        "reproducer_reference": entry["reproducer_reference"],
        "verified_environment_reference": entry.get("verified_environment_reference"),
    }


def run_issue(issue_id: str, workdir: Path, duration: int, iterations: int,
              environment: dict) -> dict:
    """Start one bounded native harness in a fresh directory."""
    binary = BINARIES[issue_id]
    binary_sha256 = digest(binary)
    workdir.mkdir(parents=True, exist_ok=True)
    command = [str(binary), "--duration", str(duration), "--iterations",
               str(iterations), "--workdir", str(workdir)]
    status = "harness_error"
    stdout = stderr = ""
    error = None
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = proc.communicate(timeout=duration + 10)
            status = "completed" if proc.returncode == 0 else "harness_error"
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                stdout, stderr = proc.communicate(timeout=1)
                status = "timed_out"
            except subprocess.TimeoutExpired:
                status = "stuck_after_kill"
    except OSError as exc:
        error = f"harness: {exc}"
    if status == "completed" and not (workdir / "run-start").is_file():
        status = "missing_run_marker"
        error = "harness returned without a run-start marker"
    if status == "completed" and not (workdir / "input.bin").is_file():
        status = "missing_input_evidence"
        error = "harness returned without preserved input"
    if status != "stuck_after_kill" and (workdir / "run-start").is_file():
        with (workdir / "run-end").open("x", encoding="utf-8") as marker:
            marker.write(utc_now() + "\n")
            marker.flush()
            os.fsync(marker.fileno())
    manifest, triage, collection_error = collect(workdir)
    if collection_error and (workdir / "run-start").is_file():
        status = "collector_error" if collection_error.startswith(("collector", "manifest")) \
            else "triage_error"
        error = collection_error
    if status == "completed" and (manifest.get("attribution") or {}).get(
            "status") != "bounded_time_window":
        status = "unbounded_collection"
        error = "collector could not establish a bounded run window"
    oracle = None
    if CATALOG[issue_id]["runner"].get("oracle") == "redacted_candidate_v1" and \
            status == "completed":
        oracle = redacted_oracle(issue_id, stdout) or "unavailable"
    status = assess_run(status, len(manifest.get("reports") or []), oracle)
    result = result_record(issue_id, workdir, status, binary=binary,
                           environment=environment, duration=duration,
                           iterations=iterations, manifest=manifest, triage=triage,
                           stdout=stdout, stderr=stderr, error=error,
                           binary_sha256=binary_sha256, oracle=oracle)
    write_json(workdir / "result.json", result)
    return result


def interrupted_issue(issue_id: str, workdir: Path, duration: int,
                      iterations: int, environment: dict,
                      binary_sha256: str | None = None) -> dict:
    """Resume a batch without replaying the in-flight case after a crash."""
    workdir.mkdir(parents=True, exist_ok=True)
    existing = workdir / "result.json"
    if existing.is_file():
        return json.loads(existing.read_text(encoding="utf-8"))
    manifest, triage, error = collect(workdir)
    status = "interrupted_run_unverified" if (workdir / "run-start").is_file() \
        else "interrupted_before_start"
    result = result_record(issue_id, workdir, status, binary=BINARIES.get(issue_id),
                           environment=environment, duration=duration,
                           iterations=iterations, manifest=manifest, triage=triage,
                           error=error, binary_sha256=binary_sha256)
    write_json(existing, result)
    return result


def batch_summary(workdir: Path, duration: int, iterations: int | None) -> dict:
    return {"schema_version": SCHEMA_VERSION, "state": "in_progress",
            "started_at_utc": utc_now(), "finished_at_utc": None,
            "catalog_sha256": digest(CATALOG_PATH),
            "workdir": str(workdir), "duration_limit_seconds_per_issue": duration,
            "requested_iterations_per_issue": iterations,
            "planned_ids": sorted(CATALOG), "active_id": None,
            "active_environment": None, "active_binary_sha256": None,
            "host_observations": [], "results": [],
            "counts": {}}


def update_counts(summary: dict) -> None:
    counts: dict[str, int] = {}
    for result in summary["results"]:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    summary["counts"] = counts


def run_batch(workdir: Path, duration: int, requested_iterations: int | None,
              *, resume: bool) -> dict:
    summary_path = workdir / "summary.json"
    if resume:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if (not isinstance(summary, dict) or
                summary.get("schema_version") != SCHEMA_VERSION or
                summary.get("catalog_sha256") != digest(CATALOG_PATH) or
                summary.get("state") != "in_progress" or
                summary.get("duration_limit_seconds_per_issue") != duration or
                summary.get("requested_iterations_per_issue") != requested_iterations):
            raise ValueError("batch configuration or catalog changed; cannot resume safely")
    else:
        workdir.mkdir(parents=True, exist_ok=True)
        summary = batch_summary(workdir, duration, requested_iterations)
    with (workdir / "campaign.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("this batch is already running") from exc
        if resume:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            if (not isinstance(summary, dict) or
                    summary.get("schema_version") != SCHEMA_VERSION or
                    summary.get("catalog_sha256") != digest(CATALOG_PATH) or
                    summary.get("state") != "in_progress" or
                    summary.get("duration_limit_seconds_per_issue") != duration or
                    summary.get("requested_iterations_per_issue") != requested_iterations):
                raise ValueError("batch changed before the lock was acquired")
        else:
            write_json(summary_path, summary)
        host_architecture = platform.machine()
        host_version = macos_version()
        summary.setdefault("host_observations", []).append({
            "observed_at_utc": utc_now(),
            "architecture": host_architecture,
            "macos_version": host_version})
        write_json(summary_path, summary, replace=True)
        completed = {item["known_issue_id"] for item in summary["results"]}
        active = summary.get("active_id")
        if active and active not in completed:
            entry = CATALOG[active]
            environment = summary.get("active_environment") or environment_check(
                entry, host_architecture, host_version)
            result = interrupted_issue(active, workdir / active,
                                       limit_duration(entry, duration),
                                       limit_iterations(entry, requested_iterations),
                                       environment,
                                       summary.get("active_binary_sha256"))
            summary["results"].append({
                "known_issue_id": active, "status": result["status"],
                "workdir": result["workdir"], "reports": result["reports"]})
            completed.add(active)
            summary["active_id"] = None
            summary["active_environment"] = None
            summary["active_binary_sha256"] = None
            update_counts(summary)
            write_json(summary_path, summary, replace=True)
        for issue_id in summary["planned_ids"]:
            if issue_id in completed:
                continue
            entry = CATALOG[issue_id]
            runner = entry["runner"]
            environment = environment_check(entry, host_architecture, host_version)
            binary = BINARIES.get(issue_id)
            if runner["status"] != "implemented":
                status = "skipped_" + runner["status"]
            elif runner.get("cli") != "bounded_v1":
                status = "skipped_unsupported_runner"
            elif not environment["verified"]:
                status = "skipped_outside_verified_environment"
            elif not binary or not binary.is_file():
                status = "skipped_missing_binary"
            else:
                status = None
            if status:
                summary["results"].append({
                    "known_issue_id": issue_id, "status": status,
                    "reason": runner.get("reason") or environment["reasons"],
                    "environment": environment,
                    "workdir": None, "reports": 0})
                update_counts(summary)
                write_json(summary_path, summary, replace=True)
                completed.add(issue_id)
                continue
            summary["active_id"] = issue_id
            summary["active_environment"] = environment
            summary["active_binary_sha256"] = digest(binary)
            write_json(summary_path, summary, replace=True)
            result = run_issue(issue_id, workdir / issue_id,
                               limit_duration(entry, duration),
                               limit_iterations(entry, requested_iterations),
                               environment)
            summary["results"].append({
                "known_issue_id": issue_id, "status": result["status"],
                "workdir": result["workdir"], "reports": result["reports"]})
            summary["active_id"] = None
            summary["active_environment"] = None
            summary["active_binary_sha256"] = None
            update_counts(summary)
            write_json(summary_path, summary, replace=True)
            completed.add(issue_id)
        summary["state"] = "completed"
        summary["finished_at_utc"] = utc_now()
        write_json(summary_path, summary, replace=True)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("list", "run", "run-all"))
    parser.add_argument("--id", choices=tuple(CATALOG), default="CVE-2024-44285")
    parser.add_argument("--duration", type=int)
    parser.add_argument("--iterations", type=int)
    parser.add_argument("--workdir", type=Path)
    parser.add_argument("--resume", action="store_true",
                        help="resume a batch without repeating an interrupted case")
    parser.add_argument("--allow-outside-verified-environment", action="store_true",
                        help="explicit single-case attempt outside the public test range")
    args = parser.parse_args()
    if args.resume and (args.action != "run-all" or not args.workdir):
        parser.error("--resume requires run-all and --workdir")
    if args.action == "list":
        print(json.dumps(CATALOG, indent=2, ensure_ascii=False))
        return 0
    saved_batch = None
    if args.resume:
        try:
            saved_batch = json.loads((args.workdir.resolve() / "summary.json").read_text(
                encoding="utf-8"))
        except (OSError, ValueError) as exc:
            parser.error(f"batch summary unavailable: {exc}")
        if not isinstance(saved_batch, dict):
            parser.error("batch summary is not an object")
        if args.duration is None:
            args.duration = saved_batch.get("duration_limit_seconds_per_issue")
        if args.iterations is None:
            args.iterations = saved_batch.get("requested_iterations_per_issue")
    elif args.duration is None:
        args.duration = 5
    if not isinstance(args.duration, int):
        parser.error("batch duration is missing")
    if not 1 <= args.duration <= 60:
        parser.error("duration must be 1..60 seconds")
    if args.iterations is not None and (
            not isinstance(args.iterations, int) or args.iterations < 1):
        parser.error("iterations must be positive")
    if args.allow_outside_verified_environment and args.action != "run":
        parser.error("environment override is only for an explicit single issue")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if args.action == "run-all":
        workdir = (args.workdir or ROOT / "runs/known/batches" /
                   f"{stamp}-{os.getpid()}").resolve()
        if not args.resume and not workdir_available(workdir):
            parser.error("workdir must be empty to preserve earlier evidence")
        if args.resume and not (workdir / "summary.json").is_file():
            parser.error("batch summary is missing")
        try:
            summary = run_batch(workdir, args.duration, args.iterations,
                                resume=args.resume)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(summary, ensure_ascii=False))
        executed = [item for item in summary["results"]
                    if not item["status"].startswith("skipped_")]
        return 0 if executed and all(item["status"] in (
            "not_reproduced_in_this_run", "unverified_panic_candidate",
            "unverified_disclosure_candidate")
            for item in executed) else 1
    entry = CATALOG[args.id]
    runner = entry["runner"]
    if runner["status"] != "implemented":
        parser.error(f"{args.id} has no implemented reproducer: {runner.get('reason')}")
    if runner.get("cli") != "bounded_v1":
        parser.error(f"{args.id} uses an unsupported runner interface")
    environment = environment_check(entry, platform.machine(), macos_version())
    if not environment["verified"] and not args.allow_outside_verified_environment:
        parser.error("outside documented reproducer environment; pass "
                     "--allow-outside-verified-environment for an explicit attempt")
    binary = BINARIES[args.id]
    if not binary.is_file():
        parser.error(f"build first: {binary}")
    workdir = (args.workdir or ROOT / "runs/known" / args.id /
               f"{stamp}-{os.getpid()}").resolve()
    if not workdir_available(workdir):
        parser.error("workdir must be empty to preserve evidence from earlier runs")
    try:
        result = run_issue(args.id, workdir, limit_duration(entry, args.duration),
                           limit_iterations(entry, args.iterations), environment)
    except OSError as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["status"] in ("not_reproduced_in_this_run",
                                     "unverified_panic_candidate",
                                     "unverified_disclosure_candidate") else 1


if __name__ == "__main__":
    raise SystemExit(main())
