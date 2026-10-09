# Apple Security Research portal body — private draft

**Title:** Unprivileged AF_UNIX descriptor self-reference causes XNU mutex assertion and reboot

**Summary and impact:** On a Mac mini running macOS 27.0.1 (26A434) and macOS 27.2 beta 3 (26B5101f), the same standalone process running as `nobody` triggered an XNU panic at `lock_mtx.c:165` using ordinary AF_UNIX socket operations. The Mac rebooted, interrupting all sessions. On the beta build, a separate signed app with only the App Sandbox entitlement also triggered a matching panic and reboot. An actor already able to run unprivileged local code, including inside the tested App Sandbox, could interrupt other users or services. This demonstrates local, system-wide denial of service. SIP was enabled in the preflight checks. No privilege escalation, code execution obtained through the bug, sandbox escape, memory corruption, or unauthenticated remote entry point has been demonstrated.

**Reproduction:**

1. On a dedicated Mac that may safely reboot, compile the attached `standalone-shutdown.c` using `xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror standalone-shutdown.c -o /Users/Shared/af-unix-shutdown-poc`, then run `chmod 755 /Users/Shared/af-unix-shutdown-poc`.
2. From an administrator shell, run `sudo -u nobody /Users/Shared/af-unix-shutdown-poc`. The launcher selects the unprivileged identity; the PoC process itself runs as `nobody`.
3. The PoC creates an AF_UNIX stream socket pair, sends its own socket descriptor and `/dev/null` through `SCM_RIGHTS` with 23 data bytes, closes the sending endpoint, and calls `shutdown(SHUT_RDWR)` on the peer. The call does not return before the kernel panic and reboot.
4. After reboot, inspect the original `.panic` for the tested build. On 26A434, it records panicked PID 1626, UID/GID 4294967294 (`nobody`), and SHA-256 `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`. On 26B5101f, the new original records PID 3571, the same UID/GID, `Mutex ... unexpectedly owned by thread ... @lock_mtx.c:165`, and SHA-256 `45b294dc7691ead4e522465eae175ac58349ab047d7aaa51d30d2bd1b5fcff90`.

**Additional App Sandbox scope test:** A separately compiled bundle with only `com.apple.security.app-sandbox=true` was signed and verified on 26B5101f. An unsigned same-UID control read a mode-0600 marker; the signed app was denied reading the same marker with `EPERM`. Its gated trigger then produced a new `lock_mtx.c:165` panic at 17:39:23.294529 KST, with panicked PID 1574 (`sandboxed-shutdown`, UID 501), followed by reboot. The original report SHA-256 is `bc2e6aeebe0dca643dbe74ccca1e07766fced2581679d72f9261446acc7a8784`. The trigger's stderr did not survive reboot, so its same-PID marker-denial line was not directly captured. See the separate scope record for sources, hashes, controls, and limits.

**Expected:** `shutdown` returns success or an error without panicking the kernel.

**Attachments when submitting:** Standalone PoC source and tested binary, the release and beta `nobody` original panic reports, the signed App Sandbox wrapper sources and bundle signing record, the sandbox original panic report, preflight controls, and post-event screenshots of extracted report excerpts. The original panic reports are authoritative. The beta and sandbox evidence are recorded separately in `reports/af-unix-beta3-local-dos-2026-10-09.md` and `reports/af-unix-beta3-sandbox-scope-2026-10-09.md`.

**Scope:** The two named builds were tested on one Mac mini. The sandbox observation applies to the tested minimal bundle on the beta build; browser renderers, other sandbox profiles, and remote input paths were not tested. The exact root cause, other affected versions, reproducibility rate, and duplicate status are unknown. Apple's historical CVE-2009-2194 advisory describes a local-socket descriptor issue with a similar availability impact; whether it shares this root cause is unknown. This is a private draft, not a submitted report.
