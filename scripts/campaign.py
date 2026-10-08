#!/usr/bin/env python3
"""Rotate through openable IOKit clients and reuse each target's saved corpus."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
import uuid


def run_dir(root: Path, cls: str, kind: int, name: str) -> Path:
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{cls}-{kind}-{name}")[:80]
    digest = hashlib.sha256(f"{cls}\0{kind}\0{name}".encode()).hexdigest()[:10]
    return root / f"{label}-{digest}"


def new_evidence_dir(target_dir: Path, cycle: int) -> Path:
    parent = target_dir / "runs"
    parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    directory = parent / f"cycle-{cycle:06d}-{stamp}-{uuid.uuid4().hex[:12]}"
    directory.mkdir()
    return directory


def close_run_window(directory: Path, status: int) -> None:
    if not (directory / "run-start").exists() or (directory / "run-end").exists():
        return
    with (directory / "run-end").open("x", encoding="utf-8") as marker:
        marker.write(f"ended={int(datetime.now(timezone.utc).timestamp())}\nstatus={status}\n")
        marker.flush()
        os.fsync(marker.fileno())
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def read_log_tail(path: Path, limit: int = 128 * 1024) -> str:
    """Bound scheduler memory even if a failing target writes a large log."""
    with path.open("rb") as log:
        log.seek(0, os.SEEK_END)
        size = log.tell()
        log.seek(max(0, size - limit))
        tail = log.read()
    if size > limit:
        tail = tail.partition(b"\n")[2]
    return tail.decode("utf-8", errors="replace")


def feedback_observation(log: str, duration_limit: int) -> tuple[int, float] | None:
    """Read the fuzzer's final summary as a scheduling hint, not coverage."""
    output_new = 0
    for line in reversed(log.splitlines()):
        if line.startswith(("output_mode=all ", "output_selector=")):
            fields = dict(token.split("=", 1) for token in line.split() if "=" in token)
            try:
                output_new = int(fields["output_new"])
            except (KeyError, ValueError):
                return None
            if output_new < 0:
                return None
            continue
        if not line.startswith("executions="):
            continue
        fields = dict(token.split("=", 1) for token in line.split() if "=" in token)
        try:
            executions = int(fields["executions"])
            discoveries = int(fields["new"])
            rate = float(fields["rate"].removesuffix("/s"))
        except (KeyError, ValueError):
            return None
        # `new` includes output discoveries; one call can add both a status
        # case and an output case, so `new` can exceed executions.
        if (executions < 0 or discoveries < output_new or
                output_new > executions or
                discoveries > executions + output_new or
                not math.isfinite(rate) or rate < 0):
            return None
        observed_seconds = executions / rate if rate > 0 else duration_limit
        return discoveries, max(1.0, observed_seconds)
    return None


def recent_history(root: Path, targets: list[tuple[str, int, str]],
                   duration_limit: int) -> dict[tuple[str, int, str], list[tuple[int, float]]]:
    history = {target: [] for target in targets}
    for target in targets:
        runs = run_dir(root, *target) / "runs"
        if not runs.is_dir():
            continue
        for directory in sorted(runs.iterdir(), reverse=True):
            if len(history[target]) >= 4:
                break
            if not directory.is_dir():
                continue
            marker, log = directory / "run-end", directory / "campaign.log"
            if not marker.is_file() or not log.is_file():
                continue
            try:
                ended = marker.read_text(encoding="utf-8")
                if not re.search(r"(?m)^status=0$", ended):
                    continue
                observation = feedback_observation(read_log_tail(log),
                                                   duration_limit)
            except (OSError, UnicodeError):
                continue
            if observation is not None:
                history[target].append(observation)
        history[target].reverse()
    return history


def novelty_score(observations: list[tuple[int, float]]) -> float:
    recent = observations[-4:]
    return sum(new for new, _ in recent) / max(
        1.0, sum(seconds for _, seconds in recent))


def adaptive_schedule(targets: list[tuple[str, int, str]],
                      history: dict[tuple[str, int, str], list[tuple[int, float]]],
                      cycle: int) -> list[tuple[str, int, str]]:
    """Spend at least a quarter of slots exploring while favoring recent novelty."""
    if len(targets) < 5:
        return targets.copy()
    score = {target: novelty_score(history.get(target, [])) for target in targets}
    if not any(score.values()):
        return targets.copy()
    budget = len(targets)
    explore_count = (budget + 3) // 4
    start = ((cycle - 1) * explore_count) % budget
    schedule = [targets[(start + index) % budget] for index in range(explore_count)]
    counts = {target: schedule.count(target) for target in targets}
    cap = max(2, explore_count)
    order = {target: index for index, target in enumerate(targets)}
    while len(schedule) < budget:
        eligible = [target for target in targets if counts[target] < cap]
        chosen = max(eligible, key=lambda target: (
            score[target] / (1 + counts[target]), -counts[target], -order[target]))
        schedule.append(chosen)
        counts[chosen] += 1
    return schedule


def record_selection(directory: Path, target: tuple[str, int, str], cycle: int,
                     slot: int, role: str, score: float,
                     observed_runs: int) -> None:
    """Keep the scheduler decision beside this run's panic evidence."""
    payload = {
        "class": target[0], "open_type": target[1], "name": target[2],
        "cycle": cycle, "slot": slot, "role": role,
        "recent_new_feedback_per_second": score,
        "recent_completed_runs": observed_runs,
        "metric_warning": "status novelty is not kernel coverage or a vulnerability",
    }
    with (directory / "selection.json").open("x", encoding="utf-8") as output:
        json.dump(payload, output, indent=2, ensure_ascii=False)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("build/odyssey-fuzz"))
    parser.add_argument("--class", dest="class_name")
    parser.add_argument("--targets", type=Path, help="TSV: class, open type, registry name, optional selector file")
    parser.add_argument("--all", action="store_true", help="scan every IOKit service")
    parser.add_argument("--type-max", type=int, default=4)
    parser.add_argument("--per-target-seconds", type=int, default=60)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--cycles", type=int, default=1, help="0 repeats until interrupted")
    parser.add_argument("--root", type=Path, default=Path("runs/campaign"))
    parser.add_argument("--checkpoint-every", type=int, default=1)
    parser.add_argument("--adaptive-selectors", action="store_true",
                        help="give more calls to selectors with useful observed feedback")
    parser.add_argument("--adaptive-targets", action="store_true",
                        help="allocate later target slots using recent novelty, with an exploration floor")
    parser.add_argument("--output-feedback-all", action="store_true",
                        help="confirm and retain bounded output feedback across selectors")
    args = parser.parse_args()
    if not (args.targets or args.class_name or args.all):
        parser.error("select --targets, --class, or --all")
    if (args.type_max < 0 or args.type_max > 255 or args.per_target_seconds < 1 or
            args.workers < 1 or args.workers > 64 or args.cycles < 0 or
            args.checkpoint_every < 1):
        parser.error("invalid range")

    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"binary not found: {binary}")
    targets = {}
    if args.targets:
        base = args.targets.resolve().parent
        for line in args.targets.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) not in (3, 4) or not fields[1].isdecimal():
                parser.error(f"invalid target line: {line}")
            cls, kind, name = fields[:3]
            selector_file = (base / fields[3]).resolve() if len(fields) == 4 and fields[3] else None
            if selector_file and not selector_file.is_file():
                parser.error(f"selector file not found: {selector_file}")
            targets[(cls, int(kind), name)] = selector_file
        scan_summary = "from target file"
    else:
        command = [str(binary), "scan", "--type-max", str(args.type_max)]
        if args.class_name:
            command.extend(["--class", args.class_name])
        scan = subprocess.run(command, capture_output=True, text=True, check=False)
        if scan.returncode:
            print(scan.stderr, file=sys.stderr)
            return scan.returncode
        for line in scan.stdout.splitlines():
            fields = line.split("\t", 2)
            if len(fields) != 3:
                continue
            cls, kind, name = fields
            if kind.isdecimal():
                targets[(cls, int(kind), name)] = None
        scan_summary = scan.stderr.strip()
    if not targets:
        print("No openable targets found", file=sys.stderr)
        return 1

    args.root.mkdir(parents=True, exist_ok=True)
    print(f"targets={len(targets)} {scan_summary}", flush=True)
    ordered_targets = sorted(targets)
    history = recent_history(args.root, ordered_targets, args.per_target_seconds) \
        if args.adaptive_targets else {}
    cycle = 0
    had_failure = False
    try:
        while args.cycles == 0 or cycle < args.cycles:
            cycle += 1
            cycle_score = {target: novelty_score(history.get(target, []))
                           for target in ordered_targets} if args.adaptive_targets else {}
            guided = (args.adaptive_targets and len(ordered_targets) >= 5 and
                      any(cycle_score.values()))
            schedule = (adaptive_schedule(ordered_targets, history, cycle)
                        if args.adaptive_targets else ordered_targets)
            explore_count = (len(ordered_targets) + 3) // 4
            for slot, (cls, kind, name) in enumerate(schedule):
                target_dir = run_dir(args.root, cls, kind, name)
                directory = new_evidence_dir(target_dir, cycle)
                if args.adaptive_targets:
                    target = cls, kind, name
                    role = "explore" if guided and slot < explore_count else \
                        "guided" if guided else "broad"
                    record_selection(directory, target, cycle, slot, role,
                                     cycle_score[target], len(history[target]))
                corpus_dir = target_dir / "corpus"
                command = [str(binary), "fuzz", "--class", cls, "--name", name,
                           "--type", str(kind), "--duration", str(args.per_target_seconds),
                           "--workers", str(args.workers), "--checkpoint-every",
                           str(args.checkpoint_every), "--workdir", str(directory),
                           "--corpus-dir", str(corpus_dir)]
                selector_file = targets[(cls, kind, name)]
                if selector_file:
                    command.extend(["--selector-file", str(selector_file)])
                if args.adaptive_selectors:
                    command.append("--adaptive-selectors")
                if args.output_feedback_all:
                    command.append("--output-feedback-all")
                print(f"cycle={cycle} target={cls}/{kind}/{name} run={directory}", flush=True)
                timed_out = False
                with (directory / "campaign.log").open("x", encoding="utf-8") as log:
                    proc = subprocess.Popen(command, stdout=log, stderr=log)
                    try:
                        status = proc.wait(timeout=args.per_target_seconds + 15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            status = proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            log.write(f"STUCK: pid={proc.pid} remained after SIGKILL; "
                                      "run-end intentionally absent\n")
                            print(f"Target process {proc.pid} is still running after SIGKILL; "
                                  f"stop campaign and inspect {directory}", file=sys.stderr)
                            return 1
                        timed_out = True
                        log.write("TIMEOUT: process did not finish; inspect pending cases and stop campaign\n")
                    except KeyboardInterrupt:
                        proc.terminate()
                        try:
                            status = proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            try:
                                status = proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                print(f"Target process {proc.pid} is still running after SIGKILL; "
                                      f"inspect {directory}", file=sys.stderr)
                        raise
                    finally:
                        if proc.returncode is not None:
                            close_run_window(directory, proc.returncode)
                if timed_out:
                    print(f"Timed out at {directory}; stopped to preserve evidence", file=sys.stderr)
                    return 1
                if status:
                    had_failure = True
                    print(f"target failed with status {status}: {directory}", file=sys.stderr)
                elif args.adaptive_targets:
                    try:
                        observation = feedback_observation(
                            read_log_tail(directory / "campaign.log"),
                            args.per_target_seconds)
                    except (OSError, UnicodeError):
                        observation = None
                    if observation is not None:
                        recent = history[(cls, kind, name)]
                        recent.append(observation)
                        del recent[:-4]
    except KeyboardInterrupt:
        print("Stopped", file=sys.stderr)
        return 130
    return 1 if had_failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
