#!/usr/bin/env python3
"""Profile IOKit selectors in separate processes with a per-call deadline."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("build/odyssey-fuzz"))
    parser.add_argument("--class", dest="class_name", required=True)
    parser.add_argument("--name")
    parser.add_argument("--type", type=int, default=0)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--end", type=int, default=64)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not (0 <= args.start < args.end <= 65536 and 0 <= args.type <= 255
            and math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("invalid range")
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"binary not found: {binary}")
    output = args.output.open("w", encoding="utf-8") if args.output else sys.stdout
    try:
        output.write("class\ttype\tname\tselector\tstatus\treturn\tout_scalars\tout_bytes\n")
        output.flush()
        for selector in range(args.start, args.end):
            command = [str(binary), "profile", "--class", args.class_name,
                       "--type", str(args.type), "--selector-start", str(selector),
                       "--selector-max", str(selector + 1)]
            if args.name:
                command.extend(["--name", args.name])
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True)
            try:
                stdout, stderr = proc.communicate(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=1)
                    status = "timeout"
                except subprocess.TimeoutExpired:
                    status = f"stuck_pid_{proc.pid}"
                output.write(f"{args.class_name}\t{args.type}\t{args.name or ''}\t"
                             f"{selector}\t{status}\t\t\t\n")
                output.flush()
                if status.startswith("stuck_"):
                    print(f"selector {selector} still running after SIGKILL; stop sweep", file=sys.stderr)
                    return 1
                continue
            if proc.returncode:
                status, result = "process_error", ""
                print(f"selector {selector}: {stderr.strip()}", file=sys.stderr)
                scalars = byte_count = ""
            else:
                fields = stdout.strip().split("\t")
                if len(fields) == 4 and fields[0] == str(selector):
                    status, result, scalars, byte_count = "non_unsupported", *fields[1:]
                else:
                    status, result, scalars, byte_count = "unsupported", "", "", ""
            output.write(f"{args.class_name}\t{args.type}\t{args.name or ''}\t"
                         f"{selector}\t{status}\t{result}\t{scalars}\t{byte_count}\n")
            output.flush()
    finally:
        if args.output:
            output.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
