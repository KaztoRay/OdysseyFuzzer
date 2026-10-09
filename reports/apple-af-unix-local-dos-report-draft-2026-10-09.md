# Private draft for Apple Security Research — AF_UNIX local denial of service

**Status:** Internal human review only. This report has **not been submitted** to Apple or publicly disclosed.

**Suggested title:** Non-administrator AF_UNIX `SCM_RIGHTS` self-reference and peer `shutdown` cause an XNU kernel panic on macOS 27.0.1

## Summary and impact

A local process running as `nobody` can panic and reboot a Mac mini by sending its own AF_UNIX stream-socket descriptor through `SCM_RIGHTS`, closing that descriptor, and calling `shutdown(SHUT_RDWR)` on the peer. The observed impact is a **system-wide local denial of service**: active sessions are interrupted when the kernel panics and the machine reboots. The trigger uses ordinary local socket operations; no special entitlement was used by the triggering process. This report does not claim privilege escalation, code execution, memory corruption, sandbox escape, or remote reachability.

**Expected behavior:** `shutdown` should return success or an error without panicking the kernel. **Observed behavior:** it did not return before a `Mutex ... unexpectedly owned by thread ... @lock_mtx.c:165` kernel panic and reboot.

## Tested environment

- Dedicated Mac mini, arm64, macOS **27.0.1**, build **26A434**; XNU `xnu-13432.1.9~1/RELEASE_ARM64_T8112`; kernel UUID `95D4D299-EB6D-3F85-8B6D-B9F00605F492`.
- A pre-run `csrutil status` check reported System Integrity Protection enabled. The independent non-administrator run was launched with `sudo -u nobody` solely to set the test process's identity. Its original panic report records the panicked process, PID 1626, as UID/GID `4294967294` (`nobody`) with `sudo` as parent.
- Only this OS build and hardware configuration are claimed here. As of 2026-10-09, Apple has published [macOS 27.2 beta 3 (26B5101f)](https://developer.apple.com/news/releases/?id=10052026c), which has **not** been tested. The finding's effect on the latest public beta and its bounty eligibility remain unconfirmed.

## Numbered reproduction steps

**Use a dedicated Mac that may safely reboot; the PoC can immediately panic it.** The source is [`standalone-shutdown.c`](../reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c) (SHA-256 `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa`).

1. Copy the source to the test Mac and compile it there:

   ```sh
   xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror standalone-shutdown.c -o /Users/Shared/af-unix-shutdown-poc
   chmod 755 /Users/Shared/af-unix-shutdown-poc
   ```

2. From an administrator shell, start the **PoC process** with non-administrator credentials:

   ```sh
   sudo -u nobody /Users/Shared/af-unix-shutdown-poc
   ```

3. The single-threaded PoC creates an AF_UNIX `SOCK_STREAM` pair, sends 23 bytes with two `SCM_RIGHTS` descriptors (the sending endpoint itself and `/dev/null`), confirms that a nonblocking receive on the sending endpoint returns `EAGAIN`, closes that endpoint, then calls `shutdown(peer, SHUT_RDWR)` once.
4. After the reboot, preserve the original `.panic` report and check for the `lock_mtx.c:165` mutex assertion, the tested kernel UUID/build, and the panicked process identity. In the non-administrator run, the panic occurred at **2026-10-08 22:21:00.417981 KST**; the report was generated later at 22:21:36.86 KST. The call did not yield a return status.

## Reproduction evidence to attach

| Artifact | Preserved location | SHA-256 |
| --- | --- | --- |
| Non-administrator run's **original** panic report | Test Mac: `~/OdysseyFuzzer/evidence/unixsock-nobody-2026-10-08-xle2x433/panic-original.panic`; ignored local copy: `runs/unixsock-nobody-2026-10-08-xle2x433-evidence/panic-original.panic` | `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb` |
| Independent standalone run's original panic report | Test Mac: `~/OdysseyFuzzer/evidence/unixsock-standalone-2026-10-08-2153/panic-original.panic`; ignored local copy: `runs/gated-unixsock-smoke-fast-20261008-2022-evidence/standalone-shutdown/panic-original.panic` | `85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f` |
| Tested standalone binary | Test Mac evidence: `~/OdysseyFuzzer/evidence/unixsock-standalone-2026-10-08-2153/standalone-binary` | `10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1` |
| Exact three-step fuzzer input, independently positive twice | [`minimized-3-steps.case`](../reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case) | `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39` |

The first standalone run panicked at 2026-10-08 21:56:08.772408 KST. The non-administrator report has the same kernel UUID and assertion, and its first 22 slide-normalized kernel return-address frames match the earlier standalone report. Sixteen reviewed panic reports, including [the later gated-run recurrence](af-unix-mutex-panic-variant-2026-10-09.md), are treated as **one internal finding**, not sixteen vulnerabilities. The original reports remain outside Git because they may include device information; attach the original panic log and PoC files directly through Apple's portal after human review, as described in Apple's [report guidelines](https://security.apple.com/bounty/guidelines/).

The mutex owner address in the non-administrator report's first panic line equals its `Panicked thread` address. This is consistent with a lock re-entry failure, but the exact XNU cause has not been established. The original panic report, rather than this interpretation, is the primary evidence.

Two supplemental JPEGs are preserved privately under `runs/apple-submission-20261009-evidence/`: `panic-excerpt-window-capture.jpg` (SHA-256 `3f2ffe6cb7ffa060c66b552c617f0ba280cca44ddf5b20e6e70b3a2f9ccb2463`) and `preflight-window-capture.jpg` (SHA-256 `66e9cc262e32f33e71d713f0774da78a1632ef2fdd8649bd6eca84357adaafae`). These are **post-event screen captures of evidence opened in a text viewer**, not photographs of the live kernel panic. The readable excerpt was parsed from the original `.panic` and is included alongside it; the unmodified original `.panic` remains authoritative. A private attachment ZIP at `runs/apple-submission-20261009-evidence/apple-af-unix-panic-packet-20261009.zip` has SHA-256 `69ac8ce00ce746f0687c33ac1e7e3bf3ca6e987abe415201cb09ddf4c496a5f0`.

## Limits and duplicate status

The precise XNU root cause, reproduction probability, impact on other builds, and any impact beyond local availability loss remain undetermined. A bounded public comparison did not establish a matching disclosed issue, but **public and private duplicate status are unconfirmed**. No CVE, zero-day status, [bounty category](https://security.apple.com/bounty/categories/), reward amount, or Apple determination is claimed.
