#!/usr/bin/env python3
"""Durably capture each remote UNIX-socket fuzz case before acknowledging it.

Only the SSH process runs the fuzzer. This local process receives framed case
bytes, synchronizes an append-only journal, and then acknowledges execution.
The journal keeps every case, including cases completed before a delayed panic.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import struct
import subprocess
import sys
from typing import Dict, Optional, Tuple


MAGIC = b"ODG1"
HEADER = struct.Struct("!4sBBHQI")
CASE_BYTES = 256
CASE_MAGIC = 0x4F445955
MAX_STEPS = 24
MAX_U64 = (1 << 64) - 1
JOURNAL = "cases.journal"
MANIFEST = "manifest.json"


class EvidenceError(Exception):
    pass


def durable_sync(fd: int, full_sync: bool = False) -> None:
    # Remote panics do not reset the receiver host. fsync precedes every ACK;
    # optional F_FULLFSYNC also asks local storage to flush its write cache.
    if full_sync and sys.platform == "darwin":
        fcntl.fcntl(fd, getattr(fcntl, "F_FULLFSYNC", 51))
    else:
        os.fsync(fd)


def sync_directory(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_missing_directories(path: Path) -> None:
    missing = []
    current = path
    while not current.exists():
        missing.append(current)
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        sync_directory(directory.parent)


def read_exact(fd: int, count: int, allow_eof: bool = False,
               idle_timeout: Optional[int] = None) -> Optional[bytes]:
    chunks = []
    left = count
    while left:
        if idle_timeout is not None and not select.select([fd], [], [], idle_timeout)[0]:
            raise EvidenceError("remote case gate idle timeout")
        chunk = os.read(fd, left)
        if not chunk:
            if allow_eof and left == count:
                return None
            raise EvidenceError("truncated protocol or journal record")
        chunks.append(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def write_exact(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise EvidenceError("short write")
        view = view[written:]


def pread_exact(fd: int, count: int, offset: int) -> bytes:
    chunks = []
    left = count
    while left:
        chunk = os.pread(fd, left, offset)
        if not chunk:
            raise EvidenceError("case record was truncated after journal scan")
        chunks.append(chunk)
        offset += len(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def validate_case(data: bytes) -> None:
    if len(data) != CASE_BYTES:
        raise EvidenceError("case is not 256 bytes")
    magic, version, steps, reserved = struct.unpack_from("<IIII", data)
    if (magic != CASE_MAGIC or version not in (1, 2) or
            not 1 <= steps <= MAX_STEPS or
            (version == 1 and reserved != 0) or
            (version == 2 and reserved not in (0, 1, 3))):
        raise EvidenceError("invalid UNIX-socket case header")
    for index in range(steps):
        if data[24 + index * 8] >= 8:
            raise EvidenceError("invalid UNIX-socket case action")


def unpack_header(raw: bytes) -> Tuple[int, int, int, int]:
    magic, kind, flags, reserved, sequence, length = HEADER.unpack(raw)
    if magic != MAGIC or reserved != 0:
        raise EvidenceError("invalid case-gate frame header")
    return kind, flags, sequence, length


class SequenceState:
    def __init__(self) -> None:
        self.last_recorded = 0
        self.last_ack_sent = 0
        self.last_completed = 0
        self.awaiting_completion: Optional[int] = None
        self.terminal_status: Optional[int] = None
        self.case_offsets: Dict[int, int] = {}
        self.case_hashes: Dict[int, str] = {}
        self.completion_status: Dict[int, int] = {}
        self.journal_error: Optional[str] = None

    def accept(self, kind: int, flags: int, sequence: int,
               payload: bytes, payload_offset: int,
               commit: bool = True) -> None:
        if self.terminal_status is not None:
            raise EvidenceError("frame after terminal marker")
        if kind == ord("C"):
            if flags != 0 or len(payload) != CASE_BYTES:
                raise EvidenceError("invalid case frame")
            if self.awaiting_completion is not None or sequence != self.last_recorded + 1:
                raise EvidenceError("case sequence gap or missing completion")
            validate_case(payload)
            if commit:
                self.last_recorded = sequence
                self.awaiting_completion = sequence
                self.case_offsets[sequence] = payload_offset
                self.case_hashes[sequence] = hashlib.sha256(payload).hexdigest()
        elif kind == ord("A"):
            if (flags != 0 or payload or sequence != self.awaiting_completion or
                    sequence != self.last_ack_sent + 1):
                raise EvidenceError("invalid local ACK record")
            if commit:
                self.last_ack_sent = sequence
        elif kind == ord("D"):
            if (flags not in (0, 1) or payload or
                    sequence != self.awaiting_completion or
                    sequence != self.last_ack_sent):
                raise EvidenceError("invalid case completion")
            if commit:
                self.last_completed = sequence
                self.awaiting_completion = None
                self.completion_status[sequence] = flags
        elif kind == ord("E"):
            if payload or sequence != self.last_recorded:
                raise EvidenceError("invalid terminal marker")
            if flags == 0 and self.awaiting_completion is not None:
                raise EvidenceError("successful run has an incomplete case")
            if commit:
                self.terminal_status = flags
        else:
            raise EvidenceError("unknown case-gate frame type")

    def summary(self) -> dict:
        return {
            "last_recorded_seq": self.last_recorded,
            "last_ack_sent_seq": self.last_ack_sent,
            "last_completed_seq": self.last_completed,
            "incomplete_seq": self.awaiting_completion,
            "terminal_status": self.terminal_status,
            "journal_error": self.journal_error,
            "case_count": len(self.case_offsets),
            "interpretation": "ACK sent does not prove delivery; recorded cases are candidates, not proven triggers.",
        }


def make_evidence(directory: Path, manifest: dict) -> int:
    create_missing_directories(directory.parent)
    directory.mkdir(mode=0o700)
    sync_directory(directory.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    manifest_fd = os.open(str(directory / MANIFEST), flags, 0o600)
    try:
        content = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        write_exact(manifest_fd, content)
        durable_sync(manifest_fd)
    finally:
        os.close(manifest_fd)
    journal_fd = os.open(str(directory / JOURNAL), flags | os.O_APPEND, 0o600)
    sync_directory(directory)
    return journal_fd


def append_record(fd: int, raw_header: bytes, payload: bytes,
                  sync: bool = False, full_sync: bool = False) -> None:
    frame = raw_header + payload
    write_exact(fd, frame + hashlib.sha256(frame).digest())
    if sync:
        durable_sync(fd, full_sync)


def scan_journal(directory: Path) -> SequenceState:
    state = SequenceState()
    fd = os.open(str(directory / JOURNAL), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        while True:
            record_offset = os.lseek(fd, 0, os.SEEK_CUR)
            try:
                raw_header = read_exact(fd, HEADER.size, allow_eof=True)
                if raw_header is None:
                    break
                kind, flags, sequence, length = unpack_header(raw_header)
                if length not in (0, CASE_BYTES):
                    raise EvidenceError("invalid journal payload length")
                payload = read_exact(fd, length)
                digest = read_exact(fd, hashlib.sha256().digest_size)
                if hashlib.sha256(raw_header + payload).digest() != digest:
                    raise EvidenceError("journal record digest mismatch")
                state.accept(kind, flags, sequence, payload,
                             record_offset + HEADER.size)
            except EvidenceError as exc:
                state.journal_error = str(exc)
                break
    finally:
        os.close(fd)
    return state


def remote_command(args: argparse.Namespace) -> str:
    if args.remote_repo.startswith("-") or "\x00" in args.remote_repo:
        raise EvidenceError("invalid remote repository directory")
    command = ["./build/odyssey-unixsock", "fuzz",
               "--workdir", args.workdir, "--seed", str(args.seed),
               "--iterations", str(args.iterations), "--case-gate-stdio"]
    if args.socket_rights:
        command.append("--socket-rights")
    if args.fd_audit:
        command.append("--fd-audit")
    if args.skip_known_spin:
        command.append("--skip-known-spin")
    if args.skip_known_panic:
        command.append("--skip-known-panic")
    return "cd " + shlex.quote(args.remote_repo) + " && exec " + shlex.join(command)


def receive(args: argparse.Namespace) -> int:
    if args.host.startswith("-") or any(c.isspace() for c in args.host):
        raise EvidenceError("invalid SSH host")
    if not args.control_socket.is_socket():
        raise EvidenceError("SSH control socket does not exist")
    if args.seed < 0 or args.seed > MAX_U64 or args.iterations <= 0 or args.iterations > MAX_U64:
        raise EvidenceError("seed or iterations outside uint64 range")
    if (args.remote_binary_sha256 is not None and
            not re.fullmatch(r"[0-9a-fA-F]{64}", args.remote_binary_sha256)):
        raise EvidenceError("remote binary SHA-256 must have 64 hex digits")
    if (args.remote_commit is not None and
            not re.fullmatch(r"[0-9a-fA-F]{7,40}", args.remote_commit)):
        raise EvidenceError("remote commit must be a Git hex identifier")
    command = remote_command(args)
    ssh_argv = ["ssh", "-T", "-o", "BatchMode=yes",
                "-o", "ClearAllForwardings=yes",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=4",
                "-S", str(args.control_socket),
                "--", args.host, command]
    manifest = {
        "format": "odyssey-unixsock-case-gate-v1",
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": args.host,
        "remote_repo": args.remote_repo,
        "remote_workdir": args.workdir,
        "seed": args.seed,
        "iterations": args.iterations,
        "socket_rights": args.socket_rights,
        "fd_audit": args.fd_audit,
        "skip_known_spin": args.skip_known_spin,
        "skip_known_panic": args.skip_known_panic,
        "case_bytes": CASE_BYTES,
        "journal": JOURNAL,
        "remote_binary_sha256": args.remote_binary_sha256,
        "remote_commit": args.remote_commit,
        "local_case_sync_mode": "fullfsync" if args.full_sync else "fsync",
        "idle_timeout_seconds": args.idle_timeout,
    }
    journal_fd = make_evidence(args.evidence_dir, manifest)
    state = SequenceState()
    process = None
    error = None
    exit_code = 1
    try:
        process = subprocess.Popen(ssh_argv, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=None,
                                   bufsize=0)
        assert process.stdin is not None and process.stdout is not None
        input_fd = process.stdin.fileno()
        output_fd = process.stdout.fileno()
        while True:
            raw_header = read_exact(output_fd, HEADER.size, allow_eof=True,
                                    idle_timeout=args.idle_timeout)
            if raw_header is None:
                break
            kind, flags, sequence, length = unpack_header(raw_header)
            if length not in (0, CASE_BYTES):
                raise EvidenceError("invalid payload length")
            if kind not in (ord("C"), ord("D"), ord("E")):
                raise EvidenceError("unexpected frame from remote fuzzer")
            payload = read_exact(output_fd, length,
                                 idle_timeout=args.idle_timeout)
            state.accept(kind, flags, sequence, payload, 0, commit=False)
            append_record(journal_fd, raw_header, payload,
                          sync=kind == ord("C"), full_sync=args.full_sync)
            state.accept(kind, flags, sequence, payload, 0)
            if kind == ord("C"):
                ack = HEADER.pack(MAGIC, ord("A"), 0, 0, sequence, 0)
                write_exact(input_fd, ack)
                state.accept(ord("A"), 0, sequence, b"", 0, commit=False)
                append_record(journal_fd, ack, b"")
                state.accept(ord("A"), 0, sequence, b"", 0)
            elif kind == ord("E"):
                break
        if state.terminal_status is not None:
            process.stdin.close()
            exit_code = process.wait(timeout=30)
            if os.read(output_fd, 1):
                raise EvidenceError("unexpected data after terminal marker")
            if exit_code != state.terminal_status:
                raise EvidenceError("SSH exit status and terminal marker disagree")
        else:
            exit_code = process.wait(timeout=30)
            raise EvidenceError("SSH ended without a terminal marker")
    except (EvidenceError, OSError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        error = str(exc)
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process is not None and process.returncode is not None:
            exit_code = process.returncode
        try:
            durable_sync(journal_fd, args.full_sync)
        except OSError as exc:
            if error is None:
                error = "final evidence sync failed: " + str(exc)
        os.close(journal_fd)
    result = state.summary()
    result["ssh_exit_status"] = exit_code
    result["receiver_error"] = error
    result["evidence_dir"] = str(args.evidence_dir)
    print(json.dumps(result, sort_keys=True))
    return 0 if error is None and exit_code == 0 else 1


def inspect(args: argparse.Namespace) -> int:
    state = scan_journal(args.evidence_dir)
    try:
        with (args.evidence_dir / MANIFEST).open("r", encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, ValueError) as exc:
        raise EvidenceError("cannot read evidence identity: " + str(exc)) from exc
    result = state.summary()
    result["identity"] = manifest
    result["recent_cases"] = [
        {"seq": seq, "sha256": state.case_hashes[seq],
         "completed": seq in state.completion_status}
        for seq in list(state.case_offsets)[-args.recent:]
    ]
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if state.journal_error else 0


def extract(args: argparse.Namespace) -> int:
    state = scan_journal(args.evidence_dir)
    if state.journal_error:
        print("warning: journal scan stopped at " + state.journal_error, file=sys.stderr)
    if args.seq is not None:
        sequences = [args.seq]
        if args.output is None:
            raise EvidenceError("--output is required with --seq")
        destinations = [args.output]
    else:
        if args.output_dir is None:
            raise EvidenceError("--output-dir is required with --recent")
        sequences = list(state.case_offsets)[-args.recent:]
        create_missing_directories(args.output_dir.parent)
        args.output_dir.mkdir(mode=0o700)
        sync_directory(args.output_dir.parent)
        destinations = [args.output_dir /
                        ("seq-%020d-%s.case" % (seq, state.case_hashes[seq][:16]))
                        for seq in sequences]
    fd = os.open(str(args.evidence_dir / JOURNAL),
                 os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        for seq, destination in zip(sequences, destinations):
            if seq not in state.case_offsets:
                raise EvidenceError("sequence not in validated journal: " + str(seq))
            data = pread_exact(fd, CASE_BYTES, state.case_offsets[seq])
            validate_case(data)
            if hashlib.sha256(data).hexdigest() != state.case_hashes[seq]:
                raise EvidenceError("case changed after journal scan")
            out = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                write_exact(out, data)
                durable_sync(out)
            finally:
                os.close(out)
            sync_directory(destination.parent)
            print(json.dumps({"seq": seq, "path": str(destination),
                              "sha256": state.case_hashes[seq]}, sort_keys=True))
    finally:
        os.close(fd)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    run_parser = sub.add_parser("run", help="capture cases and run the fuzzer only over SSH")
    run_parser.add_argument("--host", required=True)
    run_parser.add_argument("--ssh-control-socket", dest="control_socket",
                            type=Path, required=True)
    run_parser.add_argument("--remote-repo", default="OdysseyFuzzer")
    run_parser.add_argument("--workdir", required=True)
    run_parser.add_argument("--seed", type=int, required=True)
    run_parser.add_argument("--iterations", type=int, required=True)
    run_parser.add_argument("--socket-rights", action="store_true")
    run_parser.add_argument("--fd-audit", action="store_true")
    run_parser.add_argument("--skip-known-spin", action="store_true",
                            help="omit one internal AF_UNIX spin input shape from remote fuzzing")
    run_parser.add_argument("--skip-known-panic", action="store_true",
                            help="omit the observed AF_UNIX mutex panic input shape from remote fuzzing")
    run_parser.add_argument("--evidence-dir", type=Path, required=True)
    run_parser.add_argument("--remote-binary-sha256")
    run_parser.add_argument("--remote-commit")
    run_parser.add_argument("--full-sync", action="store_true",
                            help="flush local storage cache before each ACK (slower)")
    run_parser.add_argument("--idle-timeout", type=int, default=120,
                            help="abort if remote sends no bytes for this many seconds")
    run_parser.set_defaults(handler=receive)

    inspect_parser = sub.add_parser("inspect", help="show stored and completed sequences")
    inspect_parser.add_argument("--evidence-dir", type=Path, required=True)
    inspect_parser.add_argument("--recent", type=int, default=10)
    inspect_parser.set_defaults(handler=inspect)

    extract_parser = sub.add_parser("extract", help="extract exact cases from the journal")
    extract_parser.add_argument("--evidence-dir", type=Path, required=True)
    group = extract_parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--seq", type=int)
    group.add_argument("--recent", type=int)
    extract_parser.add_argument("--output", type=Path)
    extract_parser.add_argument("--output-dir", type=Path)
    extract_parser.set_defaults(handler=extract)

    args = parser.parse_args()
    if getattr(args, "recent", None) is not None and args.recent < 1:
        parser.error("--recent must be positive")
    if getattr(args, "idle_timeout", 1) < 1:
        parser.error("--idle-timeout must be positive")
    try:
        return args.handler(args)
    except (EvidenceError, OSError) as exc:
        print("case gate: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
