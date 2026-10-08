#!/usr/bin/env python3
"""Group repeat panic reports while retaining each run association separately."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
KNOWN = json.loads((ROOT / "known/known_issues.json").read_text(encoding="utf-8"))


def version_numbers(value: str | None) -> tuple[int, ...] | None:
    if not value:
        return None
    match = re.search(r"ProductVersion:\s*(\d+(?:\.\d+)*)", value)
    if not match:
        return None
    return tuple(int(piece) for piece in match.group(1).split("."))


def panic_line(text: str) -> str:
    match = re.search(r'"panicString"\s*:\s*("(?:\\.|[^"\\])*")', text, re.S)
    if match:
        try:
            text = json.loads(match.group(1))
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        if "panic(cpu" in line or "Kernel data abort" in line:
            return line.strip()[:1000]
    return ""


def classify(known_id: str | None, text: str, environment: dict,
             attribution: dict | None = None) -> str:
    # A report written after a reboot may have a later file mtime than the crash.
    # Without an end marker, its association with this run remains unverified.
    bounded = (attribution or {}).get("status") == "bounded_time_window"
    if not bounded:
        return "unattributed_panic_candidate"
    if not known_id:
        return "unverified_new_candidate"
    backtrace = text.split("Kernel Extensions in backtrace:", 1)
    relevant = "IOSurface" in panic_line(text) or (
        len(backtrace) == 2 and "IOSurface" in backtrace[1][:4000])
    if not relevant:
        return "unexpected_panic_during_known_test"
    signature = KNOWN[known_id].get("panic_signature_regex")
    if not signature or not re.search(signature, text, re.I):
        return "known_path_unverified_signature"
    current = version_numbers(environment.get("macos"))
    fixed = tuple(int(piece) for piece in KNOWN[known_id]["fixed_macos_version"].split("."))
    if current is None:
        return "known_path_unverified_version"
    return "possible_post_fix_regression" if current >= fixed else "previously_disclosed_candidate"


def fingerprint(text: str, report_hash: str, run: dict, pending: list) -> tuple[str, str]:
    """Only merge nonidentical reports with a distinctive, stable panic message.

    Generic traps and address-bearing messages use the exact report digest, so a
    distinct fault site in the same extension cannot disappear as a duplicate.
    Run metadata and pending inputs do not establish the cause of a panic.
    """
    del run, pending
    line = panic_line(text)
    if not line or len(line) >= 1000:
        return report_hash, "exact_report"
    normalized = re.sub(r"panic\(cpu \d+ caller 0x[0-9a-fA-F]+\)",
                        "panic(cpu # caller ADDR)", line)
    body = normalized.split("):", 1)[-1].strip()
    if (len(body) < 32 or re.search(r"0x[0-9a-fA-F]+|\b\d{7,}\b", body) or
            re.search(r"\b(Kernel data abort|Kernel trap|page fault|general protection)\b",
                      body, re.I)):
        return report_hash, "exact_report"
    kext_section = text.split("Kernel Extensions in backtrace:", 1)
    if len(kext_section) != 2:
        return report_hash, "exact_report"
    kexts = re.findall(r"com\.apple\.[A-Za-z0-9_.-]+", kext_section[1][:4000])[:4]
    if not kexts:
        return report_hash, "exact_report"
    identity = ["distinct_panic_text_v2", body, kexts]
    key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return key, "distinct_panic_text_and_kext"


def manifests(paths: list[Path]) -> list[Path]:
    found = set()
    for path in paths:
        if path.is_file() and path.name == "manifest.json":
            found.add(path.resolve())
        elif path.is_dir():
            for item in path.rglob("manifest.json"):
                # New collectors keep an immutable copy under collections.
                if item.parent.parent.name == "collections" and \
                        item.parent.parent.parent.name == "panics":
                    found.add(item.resolve())
                elif item.parent.name == "panics":
                    if not any((item.parent / "collections").glob("*/manifest.json")):
                        found.add(item.resolve())
    return sorted(found)


def panic_root(manifest_path: Path) -> Path:
    if manifest_path.parent.name == "panics":
        return manifest_path.parent
    return manifest_path.parent.parent.parent


def report_path(item: dict, manifest_path: Path) -> Path | None:
    reported = Path(item.get("copy", ""))
    if reported.is_file():
        return reported
    root = panic_root(manifest_path)
    for candidate in (root / "reports" / reported.name, root / reported.name):
        if candidate.is_file():
            return candidate
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", type=Path, nargs="*")
    parser.add_argument("--database", type=Path, default=Path("runs/findings.sqlite"))
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    args.database.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(args.database)
    db.execute("CREATE TABLE IF NOT EXISTS findings (fingerprint TEXT PRIMARY KEY, "
               "first_seen TEXT, last_seen TEXT, occurrences INTEGER, classification TEXT, "
               "known_issue_id TEXT, signature TEXT, strength TEXT, representative_report TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS reports (sha256 TEXT PRIMARY KEY, "
               "fingerprint TEXT, path TEXT, seen_at TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS report_observations ("
               "report_sha256 TEXT, collection_id TEXT, run_id TEXT, manifest_path TEXT, "
               "attribution_status TEXT, known_issue_id TEXT, "
               "PRIMARY KEY (report_sha256, collection_id))")
    newly_grouped = []
    duplicate_reports = 0
    new_observations = 0
    skipped_reports = 0
    for manifest_path in manifests(args.paths or [Path("runs")]):
        try:
            manifest_bytes = manifest_path.read_bytes()
            data = json.loads(manifest_bytes)
        except (OSError, ValueError):
            skipped_reports += 1
            continue
        run = data.get("run") or {}
        pending = data.get("last_pending_cases") or []
        attribution = data.get("attribution") or {}
        known_id = run.get("known_issue_id") if run.get("known_issue_id") in KNOWN else None
        collection_id = data.get("collection_id") or hashlib.sha256(
            str(manifest_path).encode() + manifest_bytes).hexdigest()
        run_id = data.get("run_id") or hashlib.sha256(
            (str(panic_root(manifest_path).parent) +
             json.dumps(run, sort_keys=True) +
             str(data.get("collected_at_utc", ""))).encode()).hexdigest()
        for item in data.get("reports") or []:
            report = report_path(item, manifest_path)
            if report is None:
                skipped_reports += 1
                continue
            raw = report.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if item.get("sha256") and item["sha256"] != digest:
                skipped_reports += 1
                continue
            timestamp = datetime.now(timezone.utc).isoformat()
            observation = db.execute(
                "INSERT OR IGNORE INTO report_observations VALUES (?,?,?,?,?,?)",
                (digest, collection_id, run_id, str(manifest_path),
                 attribution.get("status", "unknown_time_window"), known_id))
            new_observations += observation.rowcount
            if db.execute("SELECT 1 FROM reports WHERE sha256=?", (digest,)).fetchone():
                duplicate_reports += 1
                continue
            text = raw.decode("utf-8", errors="replace")
            key, strength = fingerprint(text, digest, run, pending)
            classification = classify(known_id, text, data.get("environment") or {}, attribution)
            existing = db.execute("SELECT 1 FROM findings WHERE fingerprint=?", (key,)).fetchone()
            if existing:
                db.execute("UPDATE findings SET last_seen=?, occurrences=occurrences+1 WHERE fingerprint=?",
                           (timestamp, key))
                duplicate_reports += 1
            else:
                db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                           (key, timestamp, timestamp, 1, classification, known_id,
                            panic_line(text), strength, str(report)))
                newly_grouped.append({"fingerprint": key, "classification": classification,
                                      "known_issue_id": known_id, "strength": strength,
                                      "report": str(report)})
            db.execute("INSERT INTO reports VALUES (?,?,?,?)", (digest, key, str(report), timestamp))
    db.commit()
    if args.list:
        rows = db.execute("SELECT fingerprint, classification, known_issue_id, occurrences, "
                          "strength, representative_report FROM findings ORDER BY first_seen").fetchall()
        print(json.dumps([dict(zip(("fingerprint", "classification", "known_issue_id",
                                    "occurrences", "strength", "report"), row)) for row in rows]))
    else:
        print(json.dumps({"new_findings": newly_grouped,
                          "duplicate_reports_suppressed": duplicate_reports,
                          "new_run_observations": new_observations,
                          "skipped_reports": skipped_reports,
                          "database": str(args.database)}, ensure_ascii=False))
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
