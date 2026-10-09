#!/usr/bin/env python3
"""Bounded, single-shot impact validation on the dedicated Mac mini only.

The --preflight mode only checks the host and the nobody credential drop.
The --run mode can leave a process spinning in recvmsg and may reboot the Mac.
Raw output is written under /Users/kaztoray/OdysseyFuzzer/evidence, outside Git.
"""

from __future__ import annotations

import argparse
import datetime as dt
import grp
import hashlib
import json
import os
import pathlib
import platform
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any


TARGET_BUILD = "26A434"
TARGET_IP = "100.90.14.7"
EXPECTED_BINARY_SHA256 = (
    "77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576"
)
EVIDENCE_ROOT = pathlib.Path("/Users/kaztoray/OdysseyFuzzer/evidence")
STAGE_ROOT = pathlib.Path("/Users/Shared")
BASELINE_SECONDS = 20
ACTIVE_SECONDS = 60
POST_KILL_SECONDS = (10, 30)
EXEC_TIMEOUT_SECONDS = 0.5
PS_TIMEOUT_SECONDS = 3


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def fsync_directory(path: pathlib.Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short evidence write")
        view = view[written:]


def open_owned_file(path: pathlib.Path, owner: pwd.struct_passwd) -> int:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.fchown(fd, owner.pw_uid, owner.pw_gid)
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def atomic_json(
    path: pathlib.Path, value: dict[str, Any], owner: pwd.struct_passwd
) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = open_owned_file(temporary, owner)
    try:
        data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    fsync_directory(path.parent)


class Evidence:
    def __init__(self, owner: pwd.struct_passwd) -> None:
        if not EVIDENCE_ROOT.is_dir():
            raise RuntimeError(f"evidence parent does not exist: {EVIDENCE_ROOT}")
        self.owner = owner
        self.path = pathlib.Path(
            tempfile.mkdtemp(prefix="recvmsg-impact-", dir=EVIDENCE_ROOT)
        )
        os.chown(self.path, owner.pw_uid, owner.pw_gid)
        os.chmod(self.path, 0o700)
        fsync_directory(EVIDENCE_ROOT)
        self.events_fd = open_owned_file(self.path / "events.jsonl", owner)
        self.metrics_fd = open_owned_file(self.path / "measurements.jsonl", owner)
        self.process_fd = open_owned_file(self.path / "process.jsonl", owner)
        self.stdout_fd = open_owned_file(self.path / "standalone.stdout", owner)
        self.stderr_fd = open_owned_file(self.path / "standalone.stderr", owner)
        fsync_directory(self.path)

    @staticmethod
    def append(fd: int, item: dict[str, Any]) -> None:
        record = {"utc": utc_now(), "monotonic_ns": time.monotonic_ns(), **item}
        write_all(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)

    def event(self, name: str, **details: Any) -> None:
        self.append(self.events_fd, {"event": name, **details})

    def metric(self, **details: Any) -> None:
        self.append(self.metrics_fd, details)

    def process(self, **details: Any) -> None:
        self.append(self.process_fd, details)

    def sync(self) -> None:
        for fd in (
            self.events_fd,
            self.metrics_fd,
            self.process_fd,
            self.stdout_fd,
            self.stderr_fd,
        ):
            os.fsync(fd)
        fsync_directory(self.path)

    def close(self) -> None:
        for fd in (
            self.events_fd,
            self.metrics_fd,
            self.process_fd,
            self.stdout_fd,
            self.stderr_fd,
        ):
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def command_output(argv: list[str], timeout: float = 5) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=True)
    return result.stdout.strip()


def verify_host() -> str:
    if platform.system() != "Darwin":
        raise RuntimeError("refusing to run outside macOS")
    if os.geteuid() != 0:
        raise RuntimeError("root effective UID is required")
    build = command_output(["/usr/sbin/sysctl", "-n", "kern.osversion"])
    if build != TARGET_BUILD:
        raise RuntimeError(f"refusing OS build {build!r}; expected {TARGET_BUILD}")
    interfaces = command_output(["/sbin/ifconfig", "-a"])
    if not re.search(r"\binet\s+" + re.escape(TARGET_IP) + r"\b", interfaces):
        raise RuntimeError(f"refusing host without interface address {TARGET_IP}")
    return build


def nobody_account() -> pwd.struct_passwd:
    account = pwd.getpwnam("nobody")
    if (int(account.pw_uid) & 0xFFFFFFFF) == 0 or (int(account.pw_gid) & 0xFFFFFFFF) == 0:
        raise RuntimeError("nobody unexpectedly maps to a root UID or GID")
    return account


def evidence_owner() -> pwd.struct_passwd:
    owner = pwd.getpwnam("kaztoray")
    expected_home = pathlib.Path("/Users/kaztoray")
    if pathlib.Path(owner.pw_dir) != expected_home:
        raise RuntimeError(f"unexpected evidence owner home: {owner.pw_dir}")
    if EVIDENCE_ROOT != expected_home / "OdysseyFuzzer" / "evidence":
        raise RuntimeError("evidence destination is outside the validated home")
    if (int(owner.pw_uid) & 0xFFFFFFFF) == 0:
        raise RuntimeError("evidence owner unexpectedly has root UID")
    if grp.getgrgid(owner.pw_gid).gr_name != "staff":
        raise RuntimeError("evidence owner primary group is not staff")
    return owner


def drop_to_nobody(account: pwd.struct_passwd) -> None:
    # Darwin may expose nobody as -2 in the password database, while setuid(2)
    # receives the same 32-bit uid_t as 4294967294. Python rejects negative
    # IDs on some versions, so normalize before crossing the Python/OS boundary.
    os.setgroups([])
    os.setgid(int(account.pw_gid) & 0xFFFFFFFF)
    os.setuid(int(account.pw_uid) & 0xFFFFFFFF)


def credential_preflight(account: pwd.struct_passwd) -> dict[str, Any]:
    def identity(option: str) -> str:
        return subprocess.run(
            ["/usr/bin/id", option],
            preexec_fn=lambda: drop_to_nobody(account),
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout.strip()

    uid_text = identity("-u")
    gid_text = identity("-g")
    groups_text = identity("-G")
    uid = int(uid_text)
    gid = int(gid_text)
    id_groups = [int(item) for item in groups_text.split()]
    canonical = lambda value: value & 0xFFFFFFFF
    if canonical(uid) != canonical(int(account.pw_uid)):
        raise RuntimeError(f"nobody UID preflight failed: {uid_text}")
    if canonical(gid) != canonical(int(account.pw_gid)):
        raise RuntimeError(f"nobody GID preflight failed: {gid_text}")
    # On Darwin, id -G can include directory-service membership (for example
    # everyone/localaccounts) even after setgroups([]). Inspect getgroups() in
    # a separate child after the exact same credential drop as the trigger.
    probe_code = (
        "import json,os; print(json.dumps({"
        "'uid':os.getuid(),'euid':os.geteuid(),"
        "'gid':os.getgid(),'egid':os.getegid(),"
        "'supplementary_groups':os.getgroups()}))"
    )
    probe = subprocess.run(
        [sys.executable, "-I", "-c", probe_code],
        preexec_fn=lambda: drop_to_nobody(account),
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    effective = json.loads(probe.stdout)
    for key, expected in (
        ("uid", account.pw_uid), ("euid", account.pw_uid),
        ("gid", account.pw_gid), ("egid", account.pw_gid),
    ):
        if canonical(int(effective[key])) != canonical(int(expected)):
            raise RuntimeError(f"nobody effective credential mismatch: {key}")
    effective_groups = [int(item) for item in effective["supplementary_groups"]]
    prohibited = {0, 80}  # wheel/root and admin on macOS
    if any(canonical(item) in prohibited for item in id_groups + effective_groups):
        raise RuntimeError("nobody child retains root, wheel, or admin group membership")
    return {
        "account": account.pw_name,
        "uid": uid,
        "gid": gid,
        "id_groups": id_groups,
        "effective_uid": int(effective["euid"]),
        "effective_gid": int(effective["egid"]),
        "effective_supplementary_groups": effective_groups,
    }


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_binary(path: pathlib.Path) -> pathlib.Path:
    if path.is_symlink():
        raise RuntimeError("refusing a symlink as the staged input binary")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise RuntimeError("input binary is not a regular file")
    actual = sha256_file(path)
    if actual != EXPECTED_BINARY_SHA256:
        raise RuntimeError(f"standalone binary hash mismatch: {actual}")
    return path


def existing_trigger_processes() -> list[str]:
    output = command_output(["/bin/ps", "-A", "-o", "pid=,comm="], timeout=5)
    found = []
    for line in output.splitlines():
        fields = line.strip().split(maxsplit=1)
        if len(fields) != 2:
            continue
        name = pathlib.PurePath(fields[1]).name
        if name.startswith("standalone-cand") or name.startswith("odyssey-unix"):
            found.append(line.strip())
    return found


def stage_binary(source: pathlib.Path) -> pathlib.Path:
    if not STAGE_ROOT.is_dir():
        raise RuntimeError(f"staging parent does not exist: {STAGE_ROOT}")
    stage_dir = pathlib.Path(tempfile.mkdtemp(prefix="odyssey-recvmsg-", dir=STAGE_ROOT))
    destination = stage_dir / "standalone-candidate"
    with source.open("rb") as input_file, destination.open("xb") as output_file:
        shutil.copyfileobj(input_file, output_file, 1024 * 1024)
        output_file.flush()
        os.fsync(output_file.fileno())
    if sha256_file(destination) != EXPECTED_BINARY_SHA256:
        raise RuntimeError("copied binary hash mismatch; trigger was not launched")
    os.chmod(destination, 0o755)
    os.chmod(stage_dir, 0o755)
    fsync_directory(stage_dir)
    fsync_directory(STAGE_ROOT)
    return destination


def record_heartbeat(evidence: Evidence, phase: str, duration: int) -> None:
    start = time.monotonic()
    previous = None
    for index in range(duration):
        scheduled = start + index
        delay = scheduled - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        observed = time.monotonic()
        launch = time.monotonic()
        result: dict[str, Any] = {
            "phase": phase,
            "index": index,
            "scheduled_monotonic": scheduled,
            "observed_monotonic": observed,
            "lateness_ms": (observed - scheduled) * 1000,
            "gap_ms": None if previous is None else (observed - previous) * 1000,
        }
        try:
            probe = subprocess.run(
                ["/usr/bin/true"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=EXEC_TIMEOUT_SECONDS,
                check=False,
            )
            result["true_returncode"] = probe.returncode
        except subprocess.TimeoutExpired:
            result["true_timeout"] = True
        except OSError as error:
            result["true_errno"] = error.errno
        result["true_latency_ms"] = (time.monotonic() - launch) * 1000
        evidence.metric(**result)
        previous = observed
    remaining = start + duration - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)


def parse_cpu_seconds(value: str) -> float | None:
    try:
        day_count = 0
        if "-" in value:
            day_text, value = value.split("-", 1)
            day_count = int(day_text)
        seconds = 0.0
        for part in value.split(":"):
            seconds = seconds * 60 + float(part)
        return day_count * 86400 + seconds
    except ValueError:
        return None


def snapshot(evidence: Evidence, process: subprocess.Popen[bytes], label: str) -> dict[str, Any]:
    record: dict[str, Any] = {"label": label, "pid": process.pid}
    exit_code = process.poll()
    if exit_code is not None:
        record.update({"exited": True, "exit_code": exit_code})
        evidence.process(**record)
        return record
    record["exited"] = False
    try:
        output = command_output(
            [
                "/bin/ps", "-p", str(process.pid), "-o",
                "pid=,ppid=,uid=,gid=,state=,%cpu=,time=,etime=,lstart=,comm=",
            ],
            timeout=PS_TIMEOUT_SECONDS,
        )
        record["ps_raw"] = output
        fields = output.split()
        if len(fields) >= 8:
            record.update({
                "ps_pid": int(fields[0]),
                "ppid": int(fields[1]),
                "uid": int(fields[2]),
                "gid": int(fields[3]),
                "state": fields[4],
                "cpu_percent": float(fields[5]),
                "cpu_time": fields[6],
                "cpu_seconds": parse_cpu_seconds(fields[6]),
                "elapsed": fields[7],
                "start_time": " ".join(fields[8:-1]) if len(fields) > 9 else None,
                "command": fields[-1] if len(fields) > 8 else None,
            })
        else:
            record["parse_error"] = f"expected at least 8 fields, got {len(fields)}"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        record["ps_error"] = repr(error)
    evidence.process(**record)
    return record


def kill_and_persist(evidence: Evidence, process: subprocess.Popen[bytes]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "pid": process.pid,
        "utc": utc_now(),
        "monotonic_ns": time.monotonic_ns(),
        "root_euid": os.geteuid(),
        "success": False,
        "errno": None,
    }
    if process.poll() is not None:
        result["not_attempted_reason"] = "process_already_exited"
    else:
        try:
            os.kill(process.pid, signal.SIGKILL)
            result["success"] = True
        except OSError as error:
            result["errno"] = error.errno
            result["error"] = error.strerror
    result["completed_utc"] = utc_now()
    result["completed_monotonic_ns"] = time.monotonic_ns()
    atomic_json(evidence.path / "kill-result.json", result, evidence.owner)
    evidence.event("kill_result_persisted", **result)
    return result


def wait_and_snapshot(
    evidence: Evidence, process: subprocess.Popen[bytes], label: str, target: float
) -> dict[str, Any]:
    delay = target - time.monotonic()
    if delay > 0:
        time.sleep(delay)
    return snapshot(evidence, process, label)


def request_reboot(evidence: Evidence, process: subprocess.Popen[bytes]) -> bool:
    if process.poll() is not None:
        evidence.event("reboot_skipped_process_exited", pid=process.pid)
        return False
    try:
        evidence.event(
            "recovery_reboot_requested",
            pid=process.pid,
            reason="same child still alive 30 seconds after root SIGKILL",
            expected_report_class="intentional_shutdown_watchdog_if_generated",
        )
        evidence.sync()
    except OSError as log_error:
        print(f"evidence sync failed before reboot: {log_error!r}", file=sys.stderr, flush=True)
    print(f"PID {process.pid} remains alive; requesting authorized reboot", file=sys.stderr, flush=True)
    reboot = subprocess.Popen(
        ["/sbin/shutdown", "-r", "now"],
        stdin=subprocess.DEVNULL,
        stdout=evidence.stdout_fd,
        stderr=evidence.stderr_fd,
        start_new_session=True,
        close_fds=True,
    )
    try:
        return_code = reboot.wait(timeout=10)
        if return_code != 0:
            raise RuntimeError(f"shutdown command failed: {return_code}")
        try:
            evidence.event("reboot_command_exit", return_code=return_code)
        except OSError as log_error:
            print(f"reboot exit logging failed: {log_error!r}", file=sys.stderr, flush=True)
    except subprocess.TimeoutExpired:
        try:
            evidence.event("reboot_command_wait_timeout", pid=reboot.pid)
        except OSError as log_error:
            print(f"reboot wait logging failed: {log_error!r}", file=sys.stderr, flush=True)
    try:
        evidence.sync()
    except OSError as log_error:
        print(f"reboot evidence sync failed: {log_error!r}", file=sys.stderr, flush=True)
    return True


def run(binary_path: pathlib.Path, account: pwd.struct_passwd, build: str) -> int:
    source = verify_binary(binary_path)
    identity = credential_preflight(account)
    owner = evidence_owner()
    previous = existing_trigger_processes()
    if previous:
        raise RuntimeError(f"refusing while an earlier trigger process exists: {previous}")
    boot_time = command_output(["/usr/sbin/sysctl", "-n", "kern.boottime"])
    logical_cpus = command_output(["/usr/sbin/sysctl", "-n", "hw.logicalcpu"])
    uptime = command_output(["/usr/bin/uptime"])
    evidence = Evidence(owner)
    process: subprocess.Popen[bytes] | None = None
    kill_recorded = False
    reboot_requested = False
    error: BaseException | None = None
    result: dict[str, Any] = {}
    try:
        staged = stage_binary(source)
        atomic_json(evidence.path / "manifest.json", {
            "utc": utc_now(),
            "os_build": build,
            "os_version": platform.mac_ver()[0],
            "boot_time": boot_time,
            "uptime_before_trigger": uptime,
            "logical_cpus": logical_cpus,
            "preexisting_trigger_processes": previous,
            "target_ip": TARGET_IP,
            "root_euid": os.geteuid(),
            "trigger_identity": identity,
            "source_binary": str(source),
            "staged_binary": str(staged),
            "binary_sha256": EXPECTED_BINARY_SHA256,
            "baseline_seconds": BASELINE_SECONDS,
            "active_seconds": ACTIVE_SECONDS,
            "post_kill_seconds": POST_KILL_SECONDS,
            "evidence_owner": {"name": owner.pw_name, "uid": owner.pw_uid,
                               "gid": owner.pw_gid, "home": owner.pw_dir},
        }, evidence.owner)
        evidence.event("baseline_start")
        record_heartbeat(evidence, "baseline", BASELINE_SECONDS)
        evidence.event("baseline_end")
        verify_binary(staged)
        evidence.event("trigger_launch_intent", binary=str(staged), argv=[str(staged), "--run"])
        environment = {
            "PATH": "/usr/bin:/bin",
            "HOME": account.pw_dir,
            "TMPDIR": "/tmp",
            "LANG": "C",
        }
        process = subprocess.Popen(
            [str(staged), "--run"],
            stdin=subprocess.DEVNULL,
            stdout=evidence.stdout_fd,
            stderr=evidence.stderr_fd,
            cwd=staged.parent,
            env=environment,
            preexec_fn=lambda: drop_to_nobody(account),
            start_new_session=True,
            close_fds=True,
        )
        evidence.event("trigger_launched", pid=process.pid)
        first = snapshot(evidence, process, "launch")
        if first.get("exited") is False:
            canonical = lambda value: int(value) & 0xFFFFFFFF
            if "uid" not in first or "gid" not in first:
                raise RuntimeError("could not verify the trigger process UID/GID")
            if canonical(first["uid"]) != canonical(account.pw_uid) or canonical(
                first["gid"]
            ) != canonical(account.pw_gid):
                raise RuntimeError("trigger process did not run with nobody credentials")
        evidence.event("active_measurement_start")
        record_heartbeat(evidence, "active", ACTIVE_SECONDS)
        evidence.event("active_measurement_end")
        before_kill = snapshot(evidence, process, "before_kill")
        kill_result = kill_and_persist(evidence, process)
        kill_recorded = True
        kill_completed = time.monotonic()
        after_10 = wait_and_snapshot(
            evidence, process, "after_kill_10s", kill_completed + POST_KILL_SECONDS[0]
        )
        after_30 = wait_and_snapshot(
            evidence, process, "after_kill_30s", kill_completed + POST_KILL_SECONDS[1]
        )
        cpu_10 = after_10.get("cpu_seconds")
        cpu_30 = after_30.get("cpu_seconds")
        result = {
            "utc": utc_now(),
            "pid": process.pid,
            "before_kill": before_kill,
            "kill": kill_result,
            "after_kill_10s": after_10,
            "after_kill_30s": after_30,
            "cpu_time_grew_10_to_30s": (
                cpu_30 > cpu_10 if isinstance(cpu_10, (int, float)) and
                isinstance(cpu_30, (int, float)) else None
            ),
            "alive_30s_after_kill": process.poll() is None,
        }
        atomic_json(evidence.path / "result.json", result, evidence.owner)
        evidence.event("impact_measurement_complete", alive=result["alive_30s_after_kill"])
    except BaseException as caught:
        error = caught
        print(f"impact validation error: {caught!r}", file=sys.stderr, flush=True)
        try:
            evidence.event("validation_error", error=repr(caught))
        except OSError as log_error:
            print(f"evidence logging also failed: {log_error!r}", file=sys.stderr, flush=True)
    finally:
        if process is not None:
            try:
                if process.poll() is None and not kill_recorded:
                    kill_and_persist(evidence, process)
                    kill_recorded = True
                    deadline = time.monotonic() + POST_KILL_SECONDS[1]
                    wait_and_snapshot(evidence, process, "error_recovery_30s", deadline)
                if process.poll() is None:
                    reboot_requested = request_reboot(evidence, process)
            except BaseException as recovery_error:
                print(
                    f"URGENT: PID {process.pid} may remain; recovery failed: {recovery_error!r}",
                    file=sys.stderr,
                    flush=True,
                )
                try:
                    evidence.event("recovery_error", error=repr(recovery_error), pid=process.pid)
                except OSError:
                    pass
                error = error or recovery_error
                if process.poll() is None:
                    try:
                        # Recovery takes priority if evidence logging failed.
                        subprocess.Popen(
                            ["/sbin/shutdown", "-r", "now"],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            start_new_session=True,
                            close_fds=True,
                        )
                        reboot_requested = True
                        print("fallback reboot requested", file=sys.stderr, flush=True)
                    except BaseException as fallback_error:
                        print(
                            f"URGENT: fallback reboot failed: {fallback_error!r}",
                            file=sys.stderr,
                            flush=True,
                        )
        try:
            evidence.close()
        except OSError as close_error:
            print(f"evidence sync/close failed: {close_error!r}", file=sys.stderr, flush=True)
            error = error or close_error
    print(f"Evidence: {evidence.path}", flush=True)
    if error is not None:
        return 1
    if reboot_requested:
        return 3
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true", help="only check host and nobody drop")
    mode.add_argument(
        "--run", action="store_true",
        help="verify nobody drop, then run the one-shot impact validation",
    )
    parser.add_argument("--binary", type=pathlib.Path, help="previously compiled standalone binary")
    parser.add_argument(
        "--reboot-if-stuck", action="store_true",
        help="required with --run; reboot if the child survives root SIGKILL",
    )
    arguments = parser.parse_args()
    if arguments.preflight and (arguments.binary is not None or arguments.reboot_if_stuck):
        parser.error("--preflight takes neither --binary nor --reboot-if-stuck")
    if arguments.run and (arguments.binary is None or not arguments.reboot_if_stuck):
        parser.error("--run requires --binary and --reboot-if-stuck")
    os.umask(0o077)
    build = verify_host()
    account = nobody_account()
    if arguments.preflight:
        print(json.dumps({"preflight": "ok", "os_build": build,
                          "nobody": credential_preflight(account)}, sort_keys=True))
        return 0
    return run(arguments.binary, account, build)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as failure:
        print(f"validation refused or failed: {failure}", file=sys.stderr, flush=True)
        sys.exit(1)
