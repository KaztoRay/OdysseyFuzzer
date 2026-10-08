#!/usr/bin/env python3
"""Group repeat panic reports while retaining each run association separately."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
KNOWN = json.loads((ROOT / "known/known_issues.json").read_text(encoding="utf-8"))
INTERNAL = json.loads((ROOT / "known/internal_findings.json").read_text(encoding="utf-8"))
INTERNAL_KEYS = {
    hashlib.sha256(f"internal_finding_v1:{cluster_id}".encode()).hexdigest(): cluster_id
    for cluster_id in INTERNAL
}
REVIEWED_REPORTS = {
    report_hash: cluster_id
    for cluster_id, finding in INTERNAL.items()
    for report_hash in finding["reviewed_report_sha256"]
}


def version_numbers(value: str | None) -> tuple[int, ...] | None:
    if not value:
        return None
    match = re.search(r"ProductVersion:\s*(\d+(?:\.\d+)*)", value)
    if not match:
        return None
    return tuple(int(piece) for piece in match.group(1).split("."))


def decoded_panic_text(text: str) -> str:
    match = re.search(r'"panicString"\s*:\s*("(?:\\.|[^"\\])*")', text, re.S)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass
    return text


def panic_line(text: str) -> str:
    text = decoded_panic_text(text)
    for line in text.splitlines():
        if "panic(cpu" in line or "Kernel data abort" in line:
            return line.strip()[:1000]
    return ""


def panic_message(text: str) -> str:
    """Return the complete panic message, excluding only the volatile CPU header."""
    line = panic_line(text)
    match = re.match(r"panic\(cpu \d+ caller 0x[0-9a-fA-F]+\):\s*(.*)", line)
    return match.group(1).strip() if match else line.strip()


def exact_known_signature(text: str) -> tuple[str, str] | None:
    """Match reviewed catalog entries only when the entire panic message agrees.

    Run markers and the presence of a kernel extension are contextual evidence,
    not proof of a disclosed issue. An ambiguous match is not classified.
    """
    line = panic_line(text)
    message = panic_message(text)
    if not message or len(line) >= 1000:
        return None
    panic = decoded_panic_text(text)
    backtrace = panic.split("Kernel Extensions in backtrace:", 1)
    extensions = backtrace[1] if len(backtrace) == 2 else ""
    matches = set()
    for issue_id, issue in KNOWN.items():
        for signature in issue.get("panic_signatures", []):
            required_kext = signature.get("required_kext") if isinstance(signature, dict) else None
            if required_kext is not None:
                if (not isinstance(required_kext, str) or
                        not required_kext.startswith("com.apple.") or
                        not re.search(r"(?<![A-Za-z0-9_.-])" + re.escape(required_kext) +
                                      r"(?![A-Za-z0-9_.-])", extensions)):
                    continue
            if (isinstance(signature, dict) and signature.get("type") == "exact" and
                    isinstance(signature.get("value"), str) and
                    len(signature["value"].strip()) >= 32 and
                    isinstance(signature.get("evidence_url"), str) and
                    signature["evidence_url"].startswith("https://") and
                    message == signature["value"].strip()):
                matches.add((issue_id, signature["value"].strip()))
    return next(iter(matches)) if len({item[0] for item in matches}) == 1 and matches else None


def classify_details(known_id: str | None, text: str, environment: dict,
                     attribution: dict | None = None) -> tuple[str, str | None, str | None]:
    """Return classification and validated issue identity, if any."""
    # A report written after a reboot may have a later file mtime than the crash.
    # Without an end marker, its association with this run remains unverified.
    if (attribution or {}).get("status") != "bounded_time_window":
        return "unattributed_panic_candidate", None, None
    matched = exact_known_signature(text)
    if matched:
        matched_id, signature = matched
        current = version_numbers(environment.get("macos"))
        fixed_version = KNOWN[matched_id].get("fixed_macos_version")
        if (current is None or not isinstance(fixed_version, str) or
                not re.fullmatch(r"\d+(?:\.\d+)*", fixed_version)):
            return "known_path_unverified_version", matched_id, signature
        fixed = tuple(int(piece) for piece in fixed_version.split("."))
        width = max(len(current), len(fixed))
        current = current + (0,) * (width - len(current))
        fixed = fixed + (0,) * (width - len(fixed))
        classification = ("possible_post_fix_regression" if current >= fixed else
                          "previously_disclosed_candidate")
        return classification, matched_id, signature
    if known_id not in KNOWN:
        return "unverified_new_candidate", None, None
    issue = KNOWN[known_id]
    component = issue.get("component", "")
    hints = issue.get("panic_component_hints") or (
        [component.removesuffix("Root")] if component else [])
    hints = [hint.lower() for hint in hints if isinstance(hint, str) and len(hint) >= 4]
    backtrace = decoded_panic_text(text).split("Kernel Extensions in backtrace:", 1)
    context = panic_line(text).lower() + (backtrace[1][:4000].lower()
                                          if len(backtrace) == 2 else "")
    relevant = any(hint in context for hint in hints)
    if not relevant:
        return "unexpected_panic_during_known_test", None, None
    return "known_path_unverified_signature", None, None


def classify(known_id: str | None, text: str, environment: dict,
             attribution: dict | None = None) -> str:
    return classify_details(known_id, text, environment, attribution)[0]


def normalized_kernel_stack(text: str) -> tuple[int, ...] | None:
    """Return panicked-thread LR offsets from the kernel text execution base.

    The final low-address user-space return is excluded. Every other LR must
    be in the kernel text range; an unrecognized kernel or kext frame fails
    closed instead of being silently dropped from the identity.
    """
    panic = decoded_panic_text(text)
    base_match = re.search(r"^Kernel text exec base:\s*0x([0-9a-fA-F]+)\s*$",
                           panic, re.M)
    if not base_match or "Panicked thread:" not in panic:
        return None
    base = int(base_match.group(1), 16)
    thread_section = panic.split("Panicked thread:", 1)[1].split("\n\n", 1)[0]
    addresses = []
    for line in thread_section.splitlines():
        if not re.match(r"^\s*lr\b", line):
            continue
        match = re.match(r"^\s*lr:\s*0x([0-9a-fA-F]+)\b", line)
        if not match:
            return None
        addresses.append(int(match.group(1), 16))
    if len(addresses) < 2 or not 0 < addresses[-1] < (1 << 48):
        return None
    offsets = tuple(address - base for address in addresses[:-1])
    if any(offset < 0 or offset >= 0x10000000 for offset in offsets):
        return None
    return offsets


def internal_cluster(text: str, report_hash: str) -> tuple[str, str] | None:
    """Match reviewed report bytes or the complete stack on the same build.

    Both reviewed 22-frame stacks match exactly on the same build. A merely
    similar assertion or an extra frame must not become a duplicate.
    """
    reviewed = REVIEWED_REPORTS.get(report_hash)
    if reviewed:
        return reviewed, "reviewed_report_hash"
    panic = decoded_panic_text(text)
    message = panic_message(text)
    if not re.fullmatch(
        r"Mutex 0x[0-9a-fA-F]+ is unexpectedly owned by thread "
        r"0x[0-9a-fA-F]+ @lock_mtx\.c:165", message
    ):
        return None
    uuid_match = re.search(r"^Kernel UUID:\s*([0-9a-fA-F-]+)\s*$", panic, re.M)
    build_match = re.search(r"^OS version:\s*(\S+)\s*$", panic, re.M)
    version_match = re.search(r"^Kernel version:\s*(.+)$", panic, re.M)
    stack = normalized_kernel_stack(text)
    if not (uuid_match and build_match and version_match and stack):
        return None
    stack_hash = hashlib.sha256(
        ",".join(f"{offset:x}" for offset in stack).encode("ascii")
    ).hexdigest()
    for cluster_id, finding in INTERNAL.items():
        if (finding["assertion"] == "mutex_unexpected_owner_lock_mtx_165" and
                uuid_match.group(1).upper() == finding["kernel_uuid"] and
                build_match.group(1) == finding["os_build"] and
                finding["kernel_version_marker"] in version_match.group(1) and
                len(stack) == finding["normalized_kernel_frame_count"] and
                stack_hash in finding["normalized_kernel_stack_sha256"]):
            return cluster_id, "exact_normalized_kernel_stack"
    return None


def internal_details(key: str) -> dict:
    cluster_id = INTERNAL_KEYS.get(key)
    if cluster_id is None:
        return {}
    finding = INTERNAL[cluster_id]
    return {
        "internal_cluster_id": cluster_id,
        "public_known_status": finding["public_known_status"],
        "security_impact": finding["security_impact"],
        "positive_isolated_replay_cases": finding["positive_isolated_replay_cases"],
        "positive_standalone_reproducer": finding.get("positive_standalone_reproducer"),
        "positive_non_admin_standalone_reproducer": finding.get(
            "positive_non_admin_standalone_reproducer"),
    }


def fingerprint(text: str, report_hash: str, run: dict, pending: list) -> tuple[str, str]:
    """Merge reviewed internal stacks or distinctive, stable panic messages.

    Generic traps and address-bearing messages use the exact report digest, so a
    distinct fault site in the same extension cannot disappear as a duplicate.
    Run metadata and pending inputs do not establish the cause of a panic.
    """
    del run, pending
    reviewed = internal_cluster(text, report_hash)
    if reviewed:
        cluster_id, strength = reviewed
        key = hashlib.sha256(f"internal_finding_v1:{cluster_id}".encode()).hexdigest()
        return key, strength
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
    kext_section = decoded_panic_text(text).split("Kernel Extensions in backtrace:", 1)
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


CLASSIFICATION_STRENGTH = {
    "unattributed_panic_candidate": 0,
    "unverified_new_candidate": 1,
    "unverified_panic_candidate": 1,
    "unexpected_panic_during_known_test": 1,
    "known_path_unverified_signature": 1,
    "known_path_unverified_version": 2,
    "previously_disclosed_candidate": 3,
    "possible_post_fix_regression": 4,
}


def add_column_if_missing(db: sqlite3.Connection, table: str, name: str,
                          declaration: str) -> None:
    existing = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
    if name not in existing:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")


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
    add_column_if_missing(db, "report_observations", "classification", "TEXT")
    add_column_if_missing(db, "report_observations", "matched_known_issue_id", "TEXT")
    add_column_if_missing(db, "report_observations", "matched_signature", "TEXT")
    add_column_if_missing(db, "findings", "known_signature_verified", "INTEGER NOT NULL DEFAULT 0")
    # Older versions attached run metadata to findings even without a validated
    # signature. Preserve the report while removing that unsupported identity.
    db.execute("UPDATE findings SET known_issue_id=NULL WHERE known_signature_verified=0")
    db.execute("UPDATE findings SET classification='unverified_new_candidate' "
               "WHERE known_signature_verified=0 AND classification IN "
               "('previously_disclosed_candidate', 'possible_post_fix_regression')")
    newly_grouped = []
    updated_findings = []
    affected_keys = set()
    new_keys = set()
    duplicate_reports = 0
    new_observations = 0
    skipped_reports = 0
    incomplete_collections = 0
    for manifest_path in manifests(args.paths or [Path("runs")]):
        try:
            manifest_bytes = manifest_path.read_bytes()
            data = json.loads(manifest_bytes)
        except (OSError, ValueError):
            skipped_reports += 1
            continue
        if not isinstance(data, dict):
            skipped_reports += 1
            continue
        collection_errors = data.get("collection_errors", [])
        if not isinstance(collection_errors, list) or collection_errors:
            incomplete_collections += 1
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
            text = raw.decode("utf-8", errors="replace")
            key, strength = fingerprint(text, digest, run, pending)
            classification, matched_id, matched_signature = classify_details(
                known_id, text, data.get("environment") or {}, attribution)
            if key in INTERNAL_KEYS and classification == "unverified_new_candidate":
                # A reviewed panic cluster is reproducible, but its public
                # duplicate status and novelty are still unconfirmed.
                classification = "unverified_panic_candidate"
            observation = db.execute(
                "INSERT OR IGNORE INTO report_observations "
                "(report_sha256, collection_id, run_id, manifest_path, "
                "attribution_status, known_issue_id, classification, "
                "matched_known_issue_id, matched_signature) VALUES (?,?,?,?,?,?,?,?,?)",
                (digest, collection_id, run_id, str(manifest_path),
                 attribution.get("status", "unknown_time_window"), known_id,
                 classification, matched_id, matched_signature))
            new_observations += observation.rowcount
            if not observation.rowcount:
                # Reconcile old databases and newly curated signatures against
                # stored observations without counting them as new evidence.
                db.execute("UPDATE report_observations SET run_id=?, manifest_path=?, "
                           "attribution_status=?, known_issue_id=?, classification=?, "
                           "matched_known_issue_id=?, matched_signature=? "
                           "WHERE report_sha256=? AND collection_id=?",
                           (run_id, str(manifest_path),
                            attribution.get("status", "unknown_time_window"), known_id,
                            classification, matched_id, matched_signature,
                            digest, collection_id))
            previous_report = db.execute(
                "SELECT fingerprint FROM reports WHERE sha256=?", (digest,)).fetchone()
            if previous_report and previous_report[0] == key:
                affected_keys.add(key)
                duplicate_reports += 1
                continue
            existing = db.execute("SELECT 1 FROM findings WHERE fingerprint=?", (key,)).fetchone()
            if existing:
                db.execute("UPDATE findings SET last_seen=?, occurrences=occurrences+1 WHERE fingerprint=?",
                           (timestamp, key))
                if not previous_report:
                    duplicate_reports += 1
            else:
                db.execute("INSERT INTO findings "
                           "(fingerprint, first_seen, last_seen, occurrences, classification, "
                           "known_issue_id, signature, strength, representative_report, "
                           "known_signature_verified) VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (key, timestamp, timestamp, 1, classification, matched_id,
                            panic_line(text), strength, str(report),
                            int(bool(matched_signature))))
                newly_grouped.append({"fingerprint": key, "classification": classification,
                                      "known_issue_id": matched_id, "strength": strength,
                                      "report": str(report), **internal_details(key)})
                new_keys.add(key)
            if previous_report:
                # Reclassify reports already stored by an older exact-byte-only
                # triager. Report identity and observations remain unchanged.
                db.execute("UPDATE reports SET fingerprint=? WHERE sha256=?", (key, digest))
                affected_keys.add(previous_report[0])
                duplicate_reports += 1
            else:
                db.execute("INSERT INTO reports VALUES (?,?,?,?)",
                           (digest, key, str(report), timestamp))
            affected_keys.add(key)
    # A report may migrate from its former exact digest to a reviewed internal
    # cluster. Recount from report identities so old and new findings agree.
    db.execute("UPDATE findings SET occurrences=(SELECT COUNT(*) FROM reports "
               "WHERE reports.fingerprint=findings.fingerprint)")
    db.execute("DELETE FROM findings WHERE occurrences=0")
    for key in sorted(affected_keys):
        evidence = db.execute(
            "SELECT o.classification, o.matched_known_issue_id, o.matched_signature "
            "FROM report_observations o JOIN reports r ON r.sha256=o.report_sha256 "
            "WHERE r.fingerprint=?", (key,)).fetchall()
        candidates = [row for row in evidence if row[0] in CLASSIFICATION_STRENGTH]
        if not candidates:
            continue
        highest = max(CLASSIFICATION_STRENGTH[row[0]] for row in candidates)
        strongest = [row for row in candidates
                     if CLASSIFICATION_STRENGTH[row[0]] == highest]
        known_ids = {row[1] for row in strongest if row[1]}
        if len(known_ids) > 1:
            # Grouping collisions must not pick a disclosed issue arbitrarily.
            best = ("unverified_new_candidate", None, None)
        else:
            best = sorted(strongest, key=lambda row: (row[0], row[1] or ""))[-1]
        prior = db.execute("SELECT classification, known_issue_id, known_signature_verified "
                           "FROM findings WHERE fingerprint=?", (key,)).fetchone()
        next_state = (best[0], best[1], int(bool(best[2])))
        if prior != next_state:
            db.execute("UPDATE findings SET classification=?, known_issue_id=?, "
                       "known_signature_verified=? WHERE fingerprint=?",
                       (*next_state, key))
            update = {"fingerprint": key, "classification": best[0],
                      "known_issue_id": best[1], **internal_details(key)}
            if key in new_keys:
                for item in newly_grouped:
                    if item["fingerprint"] == key:
                        item.update(update)
                        break
            else:
                updated_findings.append(update)
    db.commit()
    if args.list:
        rows = db.execute("SELECT fingerprint, classification, known_issue_id, occurrences, "
                          "strength, representative_report FROM findings ORDER BY first_seen").fetchall()
        print(json.dumps([
            {**dict(zip(("fingerprint", "classification", "known_issue_id",
                         "occurrences", "strength", "report"), row)),
             **internal_details(row[0])}
            for row in rows
        ]))
    else:
        print(json.dumps({"new_findings": newly_grouped,
                          "updated_findings": updated_findings,
                          "duplicate_reports_suppressed": duplicate_reports,
                          "new_run_observations": new_observations,
                          "skipped_reports": skipped_reports,
                          "incomplete_collections": incomplete_collections,
                          "database": str(args.database)}, ensure_ascii=False))
    if incomplete_collections:
        print(f"{incomplete_collections} panic evidence collection(s) were incomplete; "
              "inspect their immutable manifests", file=sys.stderr)
    db.close()
    return 1 if incomplete_collections else 0


if __name__ == "__main__":
    raise SystemExit(main())
