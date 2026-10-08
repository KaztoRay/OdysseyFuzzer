#!/usr/bin/env python3
"""Run several IOSurface fuzzers with separate checkpoints and shared corpus."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import time


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("build/odyssey-surface"))
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--workdir", type=Path, default=Path("runs/IOSurface-structured"))
    parser.add_argument("--checkpoint-every", type=int, default=1)
    parser.add_argument("--race-percent", type=int, default=0)
    args = parser.parse_args()
    if not (1 <= args.workers <= 64 and args.duration >= 1 and
            args.checkpoint_every >= 1 and 0 <= args.race_percent <= 100):
        parser.error("invalid range")
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"binary not found: {binary}")
    args.workdir.mkdir(parents=True, exist_ok=True)
    marker = args.workdir / "run-start"
    if marker.exists() or (args.workdir / "run-end").exists():
        parser.error("run directory was already used; choose a new workdir")
    with marker.open("x", encoding="utf-8") as start_file:
        start_file.write("class=IOSurfacePublicAPI\nname=IOSurface\ntype=0\n"
                         f"started={int(time.time())}\n")
        start_file.flush()
        os.fsync(start_file.fileno())
    sync_directory(args.workdir)
    procs = []
    logs = []
    seed_base = int.from_bytes(os.urandom(8), "little")
    started = time.monotonic()
    timed_out = False
    interrupted = False
    try:
        for worker_id in range(args.workers):
            log = (args.workdir / f"worker-{worker_id}.log").open("a", encoding="utf-8")
            logs.append(log)
            seed = (seed_base + worker_id) & ((1 << 64) - 1)
            log.write(f"seed={seed} race_percent={args.race_percent} "
                      f"checkpoint_every={args.checkpoint_every}\n")
            log.flush()
            os.fsync(log.fileno())
            command = [str(binary), "fuzz", "--worker-id", str(worker_id),
                       "--duration", str(args.duration), "--workdir", str(args.workdir),
                       "--checkpoint-every", str(args.checkpoint_every),
                       "--race-percent", str(args.race_percent),
                       "--seed", str(seed)]
            procs.append(subprocess.Popen(command, stdout=log, stderr=log))
        deadline = started + args.duration + 15
        while any(proc.poll() is None for proc in procs):
            if time.monotonic() >= deadline:
                for proc in procs:
                    if proc.poll() is None:
                        proc.kill()
                timed_out = True
                break
            time.sleep(0.25)
    except KeyboardInterrupt:
        interrupted = True
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
    finally:
        for log in logs:
            log.close()
    stuck_pids = []
    for proc in procs:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                stuck_pids.append(proc.pid)
    if stuck_pids:
        print(f"Workers still running after SIGKILL: {stuck_pids}; "
              "run-end intentionally absent", file=sys.stderr)
        return 1
    with (args.workdir / "run-end").open("x", encoding="utf-8") as end_file:
        end_file.write(f"ended={int(time.time())}\n"
                       f"worker_statuses={','.join(str(proc.returncode) for proc in procs)}\n")
        end_file.flush()
        os.fsync(end_file.fileno())
    sync_directory(args.workdir)
    if timed_out:
        print("Worker timeout; inspect pending cases and stop this campaign", file=sys.stderr)
        return 1
    if interrupted:
        return 130
    for worker_id, proc in enumerate(procs):
        tail = (args.workdir / f"worker-{worker_id}.log").read_text(errors="replace").splitlines()
        print(f"worker={worker_id} status={proc.returncode} {tail[-1] if tail else ''}")
    return 0 if all(proc.returncode == 0 for proc in procs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
