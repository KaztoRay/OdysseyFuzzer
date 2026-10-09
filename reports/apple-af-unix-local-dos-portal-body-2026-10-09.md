# Apple Security Research portal body — private draft

**Title:** Unprivileged AF_UNIX descriptor self-reference causes XNU mutex assertion and reboot

**Summary and impact:** On a Mac mini running macOS 27.0.1 (26A434), a process running as `nobody` can trigger an XNU panic at `lock_mtx.c:165` using ordinary AF_UNIX socket operations. The Mac reboots, interrupting all sessions. An actor able to run unprivileged local code could use this behavior to interrupt other users or services on the Mac. This demonstrates local, system-wide denial of service. The process had no special entitlement; SIP was enabled. No privilege escalation, code execution, sandbox escape, memory corruption, or remote entry point has been demonstrated.

**Reproduction:**

1. On a dedicated Mac that may safely reboot, compile the attached `standalone-shutdown.c` using `xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror standalone-shutdown.c -o /Users/Shared/af-unix-shutdown-poc`, then run `chmod 755 /Users/Shared/af-unix-shutdown-poc`.
2. From an administrator shell, run `sudo -u nobody /Users/Shared/af-unix-shutdown-poc`. The launcher selects the unprivileged identity; the PoC process itself runs as `nobody`.
3. The PoC creates an AF_UNIX stream socket pair, sends its own socket descriptor and `/dev/null` through `SCM_RIGHTS` with 23 data bytes, closes the sending endpoint, and calls `shutdown(SHUT_RDWR)` on the peer. The call does not return before the kernel panic and reboot.
4. After reboot, inspect the attached original `panic-original.panic`. It records macOS build 26A434, `Mutex ... unexpectedly owned by thread ... @lock_mtx.c:165`, panicked PID 1626, and UID/GID 4294967294 (`nobody`). Its SHA-256 is `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`.

**Expected:** `shutdown` returns success or an error without panicking the kernel.

**Attachments:** PoC source, tested binary, original panic report, preflight record, and post-event screenshots of an extracted report excerpt and the preflight record. The original panic report is authoritative. A separate standalone run also panicked on this build.

**Scope:** Only macOS 27.0.1 (26A434) on this Mac mini has been tested; macOS 27.2 beta 3 has not been tested. Exact root cause, other affected versions, and duplicate status are unknown. Apple's historical CVE-2009-2194 advisory describes a local-socket descriptor issue with a similar availability impact; whether it shares this root cause is unknown.
