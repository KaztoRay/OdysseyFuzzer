#!/usr/bin/env python3
"""Conservatively deduplicate preserved ImageIO crash reports across runs.

A matching report or stack is a crash candidate, not evidence of a security
vulnerability. Every collection/run observation remains separately recorded.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sqlite3


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "odyssey_collect_userland_crashes", HERE / "collect-userland-crashes.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load ImageIO crash collector")
COLLECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COLLECTOR)

MAX_MANIFEST = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
COLLECTION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SUFFIXES = frozenset((".crash", ".ips"))


def userland_root(path: Path) -> Path | None:
    if path.name != "manifest.json":
        return None
    if path.parent.name == "userland-crashes":
        return path.parent
    if (path.parent.parent.name == "collections" and
            path.parent.parent.parent.name == "userland-crashes"):
        return path.parent.parent.parent
    return None


def manifest_paths(paths: list[Path]) -> list[Path]:
    """Prefer immutable collection manifests over each root's mutable alias."""
    found: set[Path] = set()
    for path in paths:
        if path.is_file() and userland_root(path) is not None:
            found.add(path.resolve())
        elif path.is_dir():
            found.update(item.resolve() for item in path.rglob("manifest.json")
                         if userland_root(item) is not None)
    roots_with_collections = {userland_root(path) for path in found
                              if path.parent.name != "userland-crashes"}
    return sorted(path for path in found
                  if path.parent.name != "userland-crashes" or
                  userland_root(path) not in roots_with_collections)


def preserved_report(item: dict, root: Path) -> tuple[Path, bytes, str, str]:
    """Load only the content-addressed report inside the collection's store."""
    digest = item.get("sha256")
    copy = item.get("copy")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest) or \
            not isinstance(copy, str):
        raise ValueError("missing or invalid preserved report digest/copy")
    suffix = Path(copy).suffix.lower()
    if suffix not in SUFFIXES:
        raise ValueError("preserved report must have .crash or .ips suffix")
    directory = (root / "reports").resolve()
    report = directory / f"{digest}{suffix}"
    try:
        if not report.resolve().is_relative_to(directory):
            raise ValueError("preserved report path escapes evidence directory")
        raw = COLLECTOR.stable_read(report, COLLECTOR.MAX_REPORT)
    except OSError as exc:
        raise ValueError(f"preserved report missing or unreadable: {report}: {exc}") from exc
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"preserved report sha256 mismatch: {report}")
    if COLLECTOR.process_name(raw, suffix) != COLLECTOR.PROCESS:
        raise ValueError(f"preserved report process is not {COLLECTOR.PROCESS}: {report}")
    try:
        fingerprint, strength = COLLECTOR.crash_fingerprint(raw, suffix)
    except (IndexError, KeyError):
        # A malformed .ips body must remain evidence, without unsafe grouping.
        fingerprint, strength = digest, "exact_report"
    return report, raw, fingerprint, strength


def note_error(errors: list[str], message: str) -> None:
    if len(errors) < 32:
        errors.append(message)


def database_schema(db: sqlite3.Connection) -> None:
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("CREATE TABLE IF NOT EXISTS collections ("
               "collection_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, "
               "manifest_sha256 TEXT NOT NULL, manifest_path TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS findings ("
               "fingerprint TEXT PRIMARY KEY, strength TEXT NOT NULL, "
               "first_seen_utc TEXT NOT NULL, last_seen_utc TEXT NOT NULL, "
               "representative_report_sha256 TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS reports ("
               "sha256 TEXT PRIMARY KEY, fingerprint TEXT NOT NULL "
               "REFERENCES findings(fingerprint), path TEXT NOT NULL, "
               "suffix TEXT NOT NULL, first_seen_utc TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS observations ("
               "report_sha256 TEXT NOT NULL REFERENCES reports(sha256), "
               "collection_id TEXT NOT NULL REFERENCES collections(collection_id), "
               "run_id TEXT NOT NULL, manifest_path TEXT NOT NULL, "
               "attribution_status TEXT NOT NULL, source_mtime_utc TEXT, "
               "PRIMARY KEY (report_sha256, collection_id))")
    db.execute("CREATE INDEX IF NOT EXISTS reports_by_fingerprint "
               "ON reports(fingerprint)")
    db.execute("CREATE INDEX IF NOT EXISTS observations_by_run "
               "ON observations(run_id)")
    db.commit()


def list_findings(db: sqlite3.Connection) -> list[dict]:
    rows = db.execute(
        "SELECT f.fingerprint, f.strength, f.first_seen_utc, f.last_seen_utc, "
        "f.representative_report_sha256, COUNT(DISTINCT r.sha256), "
        "COUNT(o.collection_id) FROM findings f "
        "JOIN reports r ON r.fingerprint=f.fingerprint "
        "LEFT JOIN observations o ON o.report_sha256=r.sha256 "
        "GROUP BY f.fingerprint ORDER BY f.first_seen_utc, f.fingerprint").fetchall()
    names = ("fingerprint", "strength", "first_seen_utc", "last_seen_utc",
             "representative_report_sha256", "distinct_reports", "run_observations")
    return [dict(zip(names, row)) for row in rows]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="*",
                        help="run directories or userland-crashes manifests (default: runs)")
    parser.add_argument("--database", type=Path,
                        default=Path("runs/userland-findings.sqlite"))
    parser.add_argument("--list", action="store_true",
                        help="include every persisted crash group")
    args = parser.parse_args()
    args.database.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(args.database, timeout=30)
    database_schema(db)
    new_groups: dict[str, dict] = {}
    repeat_groups: dict[str, dict] = {}
    duplicate_reports = new_observations = skipped_reports = skipped_manifests = 0
    incomplete_collections = 0
    errors: list[str] = []

    for manifest_path in manifest_paths(args.paths or [Path("runs")]):
        root = userland_root(manifest_path)
        if root is None:
            continue
        try:
            raw_manifest = COLLECTOR.stable_read(manifest_path, MAX_MANIFEST)
            manifest = json.loads(raw_manifest)
        except (OSError, ValueError) as exc:
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: {exc}")
            continue
        if not isinstance(manifest, dict):
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: manifest is not an object")
            continue
        run = manifest.get("run")
        reports = manifest.get("reports")
        collection_id = manifest.get("collection_id")
        run_id = manifest.get("run_id")
        if (manifest.get("process") != COLLECTOR.PROCESS or
                not isinstance(run, dict) or run.get("harness") != "imageio" or
                not isinstance(reports, list) or
                not isinstance(collection_id, str) or
                not COLLECTION_ID.fullmatch(collection_id) or
                not isinstance(run_id, str) or not SHA256.fullmatch(run_id)):
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: invalid ImageIO manifest identity")
            continue
        if (manifest_path.parent.name != "userland-crashes" and
                manifest_path.parent.name != collection_id):
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: collection directory and ID disagree")
            continue
        collection_errors = manifest.get("collection_errors", [])
        if not isinstance(collection_errors, list):
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: invalid collection error list")
            continue
        if collection_errors:
            incomplete_collections += 1
            note_error(errors, f"{manifest_path}: report collection was incomplete")
        manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute(
            "SELECT run_id, manifest_sha256 FROM collections WHERE collection_id=?",
            (collection_id,)).fetchone()
        if previous and previous != (run_id, manifest_digest):
            db.rollback()
            skipped_manifests += 1
            note_error(errors, f"{manifest_path}: collection identity reused with different evidence")
            continue
        if not previous:
            db.execute("INSERT INTO collections VALUES (?,?,?,?)",
                       (collection_id, run_id, manifest_digest, str(manifest_path)))
        attribution = manifest.get("attribution")
        attribution_status = (attribution.get("status", "unknown_time_window")
                              if isinstance(attribution, dict) else "unknown_time_window")
        if not isinstance(attribution_status, str):
            attribution_status = "unknown_time_window"

        for item in reports:
            if not isinstance(item, dict):
                skipped_reports += 1
                note_error(errors, f"{manifest_path}: report entry is not an object")
                continue
            try:
                preserved = preserved_report(item, root)
            except ValueError as exc:
                skipped_reports += 1
                note_error(errors, f"{manifest_path}: {exc}")
                continue
            report, _, fingerprint, strength = preserved
            digest = item["sha256"]
            timestamp = datetime.now(timezone.utc).isoformat()
            known_report = db.execute(
                "SELECT fingerprint, path FROM reports WHERE sha256=?", (digest,)).fetchone()
            known_group = db.execute(
                "SELECT strength, representative_report_sha256 FROM findings "
                "WHERE fingerprint=?", (fingerprint,)).fetchone()
            if ((known_report and known_report[0] != fingerprint) or
                    (known_group and known_group[0] != strength)):
                skipped_reports += 1
                note_error(errors, f"{manifest_path}: stored fingerprint conflicts with report")
                continue
            if known_report and not known_group:
                skipped_reports += 1
                note_error(errors, f"{manifest_path}: missing stored crash group")
                continue

            if not known_group:
                db.execute("INSERT INTO findings VALUES (?,?,?,?,?)",
                           (fingerprint, strength, timestamp, timestamp, digest))
                new_groups[fingerprint] = {
                    "fingerprint": fingerprint, "strength": strength,
                    "representative_report_sha256": digest,
                    "distinct_reports": 0, "run_observations": 0}
            if not known_report:
                db.execute("INSERT INTO reports VALUES (?,?,?,?,?)",
                           (digest, fingerprint, str(report), report.suffix.lower(),
                            timestamp))
            elif not Path(known_report[1]).is_file():
                db.execute("UPDATE reports SET path=? WHERE sha256=?",
                           (str(report), digest))
            source_mtime = item.get("source_mtime_utc")
            if not isinstance(source_mtime, str):
                source_mtime = None
            observation = db.execute(
                "INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?)",
                (digest, collection_id, run_id, str(manifest_path),
                 attribution_status, source_mtime))
            if observation.rowcount:
                db.execute("UPDATE findings SET last_seen_utc=? WHERE fingerprint=?",
                           (timestamp, fingerprint))

            if known_report and observation.rowcount:
                duplicate_reports += 1
            if observation.rowcount:
                new_observations += 1
            if fingerprint in new_groups:
                if not known_report:
                    new_groups[fingerprint]["distinct_reports"] += 1
                if observation.rowcount:
                    new_groups[fingerprint]["run_observations"] += 1
            elif not known_report or observation.rowcount:
                repeated = repeat_groups.setdefault(fingerprint, {
                    "fingerprint": fingerprint, "strength": strength,
                    "representative_report_sha256": known_group[1],
                    "distinct_reports": 0, "run_observations": 0})
                if not known_report:
                    repeated["distinct_reports"] += 1
                if observation.rowcount:
                    repeated["run_observations"] += 1
        db.commit()

    result = {
        "new_groups": list(new_groups.values()),
        "repeat_groups": list(repeat_groups.values()),
        "duplicate_reports_suppressed": duplicate_reports,
        "new_run_observations": new_observations,
        "skipped_reports": skipped_reports,
        "skipped_manifests": skipped_manifests,
        "incomplete_collections": incomplete_collections,
        "database": str(args.database),
    }
    if errors:
        result["errors"] = errors[:32]
    if args.list:
        result["findings"] = list_findings(db)
    print(json.dumps(result, ensure_ascii=False))
    db.close()
    return 1 if skipped_reports or skipped_manifests or incomplete_collections else 0


if __name__ == "__main__":
    raise SystemExit(main())
