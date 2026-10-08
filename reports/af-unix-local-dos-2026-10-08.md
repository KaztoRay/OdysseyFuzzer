# Private security assessment draft: AF_UNIX self-rights shutdown panic

**Status (2026-10-08):** Confirmed XNU kernel panic and **local system-wide availability impact from a non-administrator process** on the tested build. One internally deduplicated finding, with 14 reviewed panic reports. Public duplicate status, root cause, impact on other builds, exploitability beyond denial of service, and Apple Security Bounty eligibility remain unconfirmed. This document is for private review, not a CVE assignment, zero-day declaration, or submission to Apple.

## Observed facts

| Item | Evidence |
| --- | --- |
| Test system | Dedicated Mac mini, macOS 27.0.1 build `26A434`, arm64, XNU `xnu-13432.1.9~1/RELEASE_ARM64_T8112`, kernel UUID `95D4D299-EB6D-3F85-8B6D-B9F00605F492`. The tested kernel binary UUID matched the panic reports. |
| System protection | `csrutil status` reported `System Integrity Protection status: enabled.` at about 22:12:56 KST. The remote preflight record is `~/OdysseyFuzzer/evidence/unixsock-nobody-2026-10-08-xle2x433/preflight.json`. This check was made before the separate non-administrator run; it is not that run's outcome. |
| Process context | The first standalone reproduction ran without `sudo` from UID 501 (`kaztoray`), an `admin` group member. A separate run launched the same binary via `sudo -u nobody`; the new panic report's `processByPid` records the panic task, PID 1626, with UID/GID `4294967294` (`nobody`) and parent PID 1578 (`sudo`). `sudo` started the test process; the recorded panic task itself ran with the `nobody` UID/GID. |
| Trigger | A single-threaded program creates an AF_UNIX `SOCK_STREAM` socket pair, sends 23 payload bytes with `SCM_RIGHTS` containing its **own sending socket endpoint** and `/dev/null`, observes `EAGAIN` on a nonblocking sender-side `recvmsg` probe, closes the sending endpoint, then calls `shutdown(peer, SHUT_RDWR)`. See [`standalone-shutdown.c`](../reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c) and the exact three-step [fuzzer case](../reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case). |
| Result | The first one-shot standalone run began at 21:56:06 KST and the kernel panicked at **21:56:08.772408 KST**. The report was generated at 21:56:55 KST and names PID 2031. In the separate `nobody` run, the kernel panicked at **22:21:00.417981 KST** and the report was generated at 22:21:36.86 KST. Both reports contain the `Mutex ... unexpectedly owned by thread ... @lock_mtx.c:165` assertion, and the machine rebooted. No `shutdown` return status was obtained. |
| Duplicate handling | The non-administrator report has the same kernel UUID and assertion as the earlier reports, and its first 22 slide-normalized LR frames match the prior standalone report exactly. Across all 14 reviewed reports, two closely related normalized stack hashes occur. They are cataloged as **one** internal cluster, not 14 vulnerabilities, in [`known/internal_findings.json`](../known/internal_findings.json). |
| Independent reproduction | The exact three-step 256-byte input, SHA-256 `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39`, also caused the same panic in two isolated fuzzer replays, including a clean-boot replay. The standalone C program reproduced the path without the fuzzer framework. The positive samples do not establish a reproduction probability. |

The matching on-device kernel image maps panic LR #7 to `_lck_mtx_lock+0x86c`. Nearby disassembly refers to `unp_lock`, `unp_conn`, and `uipc_usrreq.c`; lower frames show `shutdown` argument handling. This supports a failure in the `shutdown(fd, SHUT_RDWR)` path before it returned, but does not identify the precise internal function or defect without matching symbols. See [RESULTS.md](../RESULTS.md) and the [reproducer record](../reproducers/unixsock-mutex-panic-20261008/README.md) for the investigation chronology.

## Security impact assessment

The observed effect is loss of availability of the entire dedicated Mac through a kernel panic and reboot after a local process invokes ordinary AF_UNIX socket operations. The second standalone panic report identifies the triggering process as UID/GID `4294967294` (`nobody`), with `sudo` as its parent. SIP was enabled in the preflight check. This confirms a **local system-wide denial-of-service impact reachable by a non-administrator process** on macOS 27.0.1 build `26A434`. One such run does not establish a reproduction probability. The current evidence does **not** establish code execution, privilege escalation, memory corruption, sandbox escape, remote reachability, or an exploitable chain.

Apple's [Security Bounty Guidelines](https://security.apple.com/bounty/guidelines/) say that issues with demonstrated security impact may be considered and that reports must be actionable and validated; [Bounty Categories](https://security.apple.com/bounty/categories/) describe outcomes rather than treating every kernel panic as a named reward category. An availability failure may be security relevant, but these observations alone do not establish Apple bounty eligibility or any reward level. This assessment is not an Apple determination.

## Working XNU mechanism hypothesis — unproved

In Apple's **older public source tag `xnu-12377.121.6`**, [`sorflush()`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_socket.c#L4209-L4303) disposes queued socket rights, [`unp_discard()`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_usrreq.c#L2626-L2716) drops their file references, and [`unp_disconnect()`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_usrreq.c#L1527-L1582) handles peer disconnection. One possible sequence is that disposing the queued **self-right** during shutdown releases the sending socket's final reference, disconnects its peer, and attempts to acquire an already-held peer mutex again on the same thread. The public [`lock_mtx.c` assertion](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/kern/lock_mtx.c#L688-L700) is consistent with that idea.

The public source tag is **not** the tested `xnu-13432.1.9` build. Matching release source, KDK, or dSYM data and controlled comparisons are needed before assigning this causal mechanism. The panic assertion could reflect a different path with a similar stack.

## Evidence and custody

Raw panic files may contain device information. They remain **outside Git** on the dedicated Mac; copies under local `runs/` are ignored by Git. Preserve originals and use their SHA-256 values for later comparison.

| Artifact | Location | SHA-256 |
| --- | --- | --- |
| Standalone panic report | Dedicated Mac: `~/OdysseyFuzzer/evidence/unixsock-standalone-2026-10-08-2153/panic-original.panic`; ignored local copy: `runs/gated-unixsock-smoke-fast-20261008-2022-evidence/standalone-shutdown/panic-original.panic` | `85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f` |
| Non-administrator panic report | Dedicated Mac: `~/OdysseyFuzzer/evidence/unixsock-nobody-2026-10-08-xle2x433/panic-original.panic`; ignored local copy: `runs/unixsock-nobody-2026-10-08-xle2x433-evidence/panic-original.panic` | `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb` |
| Non-administrator process and SIP records | Same remote and ignored local evidence directory: `process-summary.json`, `preflight.json` | The process summary records the panic report's UID/GID and the preflight records SIP as enabled. |
| Standalone source | [`reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c`](../reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c); preserved remote `source.c` in the same evidence directory | `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa` |
| Tested standalone binary | Dedicated Mac evidence directory: `standalone-binary` | `10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1` |
| First isolated three-step replay report | Preserved in the dedicated Mac's AF_UNIX panic evidence collection | `79ec74920a6c1389222d775a843d4e395583c465ad05224978f416ee15ee085a` |
| Clean-boot three-step replay report | Preserved in the dedicated Mac's AF_UNIX panic evidence collection | `45c820e281af5219768c4f3e573856f47cf0093493d3d7363dd2ee041f5b0aec` |

The full set of **14 distinct raw report hashes** is in [`known/internal_findings.json`](../known/internal_findings.json) under `reviewed_report_sha256`, alongside the two normalized-stack hashes. Report generation time and actual panic time are distinct; use the panic timestamp in the report when reconstructing the sequence. The `nobody` run's stdout/stderr files were empty and the reboot left no process exit status. The report's `processByPid` identity is the decisive record of the panic task's UID/GID; the temporary UID marker was not retained after reboot.

## Remaining validation for a security determination

1. Preserve the non-administrator process context and compare `SHUT_RD` and `SHUT_WR` with `SHUT_RDWR`, remove the self-right, and vary closure of the sending endpoint **one factor at a time**, preserving both positive and negative observations. A normal return in one trial does not prove safety.
2. Obtain symbols or source matching the tested kernel build and check the hypothesized reference-release/lock path. Determine whether there is evidence of corruption or only a deliberate mutex assertion.
3. Continue a bounded private duplicate check. Public [CVE-2024-27815](https://support.apple.com/en-us/120903) and [CVE-2017-2501](https://support.apple.com/en-us/103450) describe AF_UNIX paths with materially different published triggers, but that difference does not prove a new underlying bug. No CVE, zero-day status, or public-known status is assigned here.

No external disclosure or submission is implied by this draft.
