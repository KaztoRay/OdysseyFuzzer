#!/usr/bin/env python3
"""Summarize profile-sweep.py TSVs without treating bad arguments as hits.

This is read-only triage. A non-bad-argument return merits manual inspection;
it does not prove that a selector is valid or that a vulnerability exists.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import sys


BAD_ARGUMENT = 0xE00002C2
FIELDS = {"class", "type", "name", "selector", "status", "return",
          "out_scalars", "out_bytes"}


def read_profiles(paths: list[Path]) -> tuple[dict, int]:
    """Merge profiles by target and selector, preserving conflicting outcomes."""
    profiles: dict[tuple[str, int, str], dict[int, set[tuple]]] = defaultdict(
        lambda: defaultdict(set))
    duplicates = 0
    for path in paths:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if not reader.fieldnames or not FIELDS.issubset(reader.fieldnames):
                raise ValueError(f"{path}: missing profile-sweep.py TSV columns")
            for line_number, row in enumerate(reader, 2):
                location = f"{path}:{line_number}"
                if None in row or any(row.get(field) is None for field in FIELDS):
                    raise ValueError(f"{location}: malformed TSV row")
                try:
                    class_name = row["class"]
                    connection_type = int(row["type"], 10)
                    selector = int(row["selector"], 10)
                    status = row["status"]
                    if not class_name or not 0 <= connection_type <= 255 or not 0 <= selector < 65536:
                        raise ValueError("invalid target or selector")
                    if status not in {"unsupported", "non_unsupported", "timeout",
                                      "process_error"} and not status.startswith("stuck_pid_"):
                        raise ValueError(f"unknown status {status!r}")
                    return_code = int(row["return"], 0) if row["return"] else None
                    if (status == "non_unsupported") != (return_code is not None):
                        raise ValueError("return code does not match status")
                    output_scalars = int(row["out_scalars"], 10) if row["out_scalars"] else None
                    output_bytes = int(row["out_bytes"], 10) if row["out_bytes"] else None
                    if any(n is not None and n < 0 for n in (output_scalars, output_bytes)):
                        raise ValueError("negative output size")
                except ValueError as exc:
                    raise ValueError(f"{location}: {exc}") from exc
                target = (class_name, connection_type, row["name"])
                outcome = (status, return_code, output_scalars, output_bytes)
                observations = profiles[target][selector]
                if outcome in observations:
                    duplicates += 1
                observations.add(outcome)
    if not profiles:
        raise ValueError("no profile rows found")
    return profiles, duplicates


def summarize(profiles: dict) -> list[dict]:
    summaries = []
    for (class_name, connection_type, name), selectors in sorted(profiles.items()):
        counts = {key: 0 for key in ("unsupported", "bad_argument", "distinct_return",
                                      "inconclusive", "variable")}
        distinct_returns: dict[str, list[int]] = defaultdict(list)
        inconclusive: dict[str, list[int]] = defaultdict(list)
        variable = []
        for selector, outcomes in sorted(selectors.items()):
            if len(outcomes) != 1:
                counts["variable"] += 1
                variable.append(selector)
                continue
            status, return_code, _, _ = next(iter(outcomes))
            if status == "unsupported":
                counts["unsupported"] += 1
            elif status == "non_unsupported" and return_code == BAD_ARGUMENT:
                counts["bad_argument"] += 1
            elif status == "non_unsupported":
                counts["distinct_return"] += 1
                distinct_returns[f"0x{return_code:08x}"].append(selector)
            else:
                counts["inconclusive"] += 1
                inconclusive[status].append(selector)
        if counts["distinct_return"]:
            assessment = "distinct_returns_need_manual_review"
        elif counts["variable"] or counts["inconclusive"]:
            assessment = "inconclusive"
        elif counts["bad_argument"] == len(selectors):
            assessment = "uniform_bad_argument_uninformative"
        else:
            assessment = "unsupported_or_bad_argument_only_uninformative"
        summaries.append({
            "class": class_name,
            "type": connection_type,
            "name": name,
            "selectors_scanned": len(selectors),
            "counts": counts,
            "assessment": assessment,
            "distinct_returns": dict(sorted(distinct_returns.items())),
            "inconclusive": dict(sorted(inconclusive.items())),
            "variable_selectors": variable,
        })
    return summaries


def ranges(selectors: list[int]) -> str:
    """Render sorted selector numbers compactly without hiding their identities."""
    if not selectors:
        return "-"
    chunks = []
    start = previous = selectors[0]
    for selector in selectors[1:]:
        if selector == previous + 1:
            previous = selector
            continue
        chunks.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = selector
    chunks.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(chunks)


def print_text(summaries: list[dict], duplicates: int) -> None:
    print("Return-code triage only; no selector validity or vulnerability is confirmed.")
    print(f"Targets: {len(summaries)}; repeated identical observations ignored: {duplicates}")
    for item in summaries:
        name = item["name"] or "<any>"
        counts = item["counts"]
        print(f"\n{item['class']}  type={item['type']}  name={name}"
              f"  scanned={item['selectors_scanned']}")
        print("  unsupported={unsupported}  bad_argument={bad_argument}"
              "  distinct_return={distinct_return}  inconclusive={inconclusive}"
              "  variable={variable}".format(**counts))
        print(f"  assessment={item['assessment']}")
        for code, selectors in item["distinct_returns"].items():
            print(f"  review return={code}: selectors={ranges(selectors)}")
        for status, selectors in item["inconclusive"].items():
            print(f"  inconclusive status={status}: selectors={ranges(selectors)}")
        if item["variable_selectors"]:
            print(f"  variable outcomes: selectors={ranges(item['variable_selectors'])}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="profile-sweep.py TSV files")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    try:
        profiles, duplicates = read_profiles(args.files)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(str(exc))
    summaries = summarize(profiles)
    if args.format == "json":
        json.dump({"targets": summaries, "duplicate_observations_ignored": duplicates},
                  sys.stdout, indent=2)
        print()
    else:
        print_text(summaries, duplicates)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
