#!/usr/bin/env python3
"""Group repeat panic reports and separate disclosed regressions from new leads."""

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


def classify(known_id: str | None, text: str, environment: dict) -> str:
    if not known_id:
        return "unverified_new_candidate"
    backtrace = text.split("Kernel Extensions in backtrace:", 1)
    relevant = "IOSurface" in panic_line(text) or (
        len(backtrace) == 2 and "IOSurface" in backtrace[1][:4000])
    if not relevant:
        return "unexpected_panic_during_known_test"
    current = version_numbers(environment.get("macos"))
    fixed = tuple(int(piece) for piece in KNOWN[known_id]["fixed_macos_version"].split("."))
    if current is None:
        return "known_path_unverified_version"
    return "possible_post_fix_regression" if current >= fixed else "previously_disclosed_candidate"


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


def fingerprint(text: str, report_hash: str, run: dict, pending: list) -> tuple[str, str]:
    line = panic_line(text)
    if not line:
        return report_hash, "exact_report"
    line = re.sub(r"panic\(cpu \d+ caller 0x[0-9a-fA-F]+\)",
                  "panic(cpu # caller ADDR)", line)
    line = re.sub(r"0x[0-9a-fA-F]+", "ADDR", line)
    line = re.sub(r"\b\d{7,}\b", "NUM", line)
    kext_section = text.split("Kernel Extensions in backtrace:", 1)
    kexts = re.findall(r"com\.apple\.[A-Za-z0-9_.-]+", kext_section[1][:4000])[:4] \
        if len(kext_section) == 2 else []
    known_id = run.get("known_issue_id") if run.get("known_issue_id") in KNOWN else None
    if known_id:
        identity = ["known", known_id, line, kexts]
        strength = "known_reproducer_panic"
    elif kexts:
        identity = ["symbolized", run.get("class", ""), line, kexts]
        strength = "panic_and_kext"
    elif len(pending) == 1:
        identity = ["single_input", run.get("class", ""), line,
                    pending[0].get("sha256_prefix", "")]
        strength = "panic_and_input"
    else:
        return report_hash, "exact_report"
    key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return key, strength


def manifests(paths: list[Path]) -> list[Path]:
    found = set()
    for path in paths:
        if path.is_file() and path.name == "manifest.json":
            found.add(path.resolve())
        elif path.is_dir():
            found.update(item.resolve() for item in path.rglob("panics/manifest.json"))
    return sorted(found)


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
    newly_grouped = []
    duplicate_reports = 0
    for manifest_path in manifests(args.paths or [Path("runs")]):
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        run = data.get("run") or {}
        pending = data.get("last_pending_cases") or []
        for item in data.get("reports") or []:
            report = Path(item.get("copy", ""))
            if not report.is_file():
                report = manifest_path.parent / report.name
            if not report.is_file():
                continue
            raw = report.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if db.execute("SELECT 1 FROM reports WHERE sha256=?", (digest,)).fetchone():
                duplicate_reports += 1
                continue
            text = raw.decode("utf-8", errors="replace")
            key, strength = fingerprint(text, digest, run, pending)
            known_id = run.get("known_issue_id") if run.get("known_issue_id") in KNOWN else None
            classification = classify(known_id, text, data.get("environment") or {})
            timestamp = datetime.now(timezone.utc).isoformat()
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
                          "database": str(args.database)}, ensure_ascii=False))
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
