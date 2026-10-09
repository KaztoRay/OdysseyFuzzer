# Private draft — macOS AF_UNIX `recvmsg` local CPU spin persists after root `SIGKILL`

**Status:** Internal draft, not submitted to Apple or publicly disclosed. Public duplicate status and bounty eligibility are unconfirmed. This draft follows Apple's [report criteria](https://security.apple.com/bounty/guidelines/); the preserved source, binary, and raw evidence should be attached through Apple's private portal if submitted.

## Summary and security impact

On a dedicated Mac mini running macOS 27.0.1 (build `26A434`, Darwin/XNU `xnu-13432.1.9~1`), a process running as `nobody` (UID/GID `-2/-2`) creates an `AF_UNIX` stream socket pair, sends zero data bytes with an `SCM_RIGHTS` reference to `/dev/null`, receives zero data bytes without `MSG_PEEK`, then calls a positive-length `recvmsg` with `MSG_DONTWAIT|MSG_PEEK`. The final call did not return during observation. The process consumed approximately one CPU core and remained present with increasing CPU time 30 seconds after a root-initiated `SIGKILL` returned success. Earlier independent replays of the same three-operation sequence showed the same spin after clean boots.

Expected behavior is for this nonblocking receive to return or otherwise make progress and for `SIGKILL` to terminate the process. The observed failure lets a local unprivileged process persistently consume a CPU core until the tested Mac is rebooted. This is a **local availability impact** on the tested build. No privilege escalation, remote entry point, arbitrary code execution, measured system-wide outage, or demonstrated slowdown of other work is claimed. A 20-second baseline and 60-second active-phase measurement ran `/usr/bin/true` once per second: all 20 baseline and 60 active probes returned successfully, with no measured slowdown during the active phase. The finding is therefore stronger as an unkillable single-core resource consumption issue than as a claim that the entire machine becomes unavailable.

## Reliable reproduction

Use a disposable Mac with the stated OS build and a recovery path. The attached [`standalone-candidate.c`](../reproducers/unixsock-recvmsg-spin-20261008/standalone-candidate.c) is a one-shot reproducer independent of the fuzzer. Its SHA-256 is `1422dd77751914d30bd2a054b3d90aae956d35d3e702c90d784274751767037d`; the tested Mac binary SHA-256 is `77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576`. Recompilation can produce a different binary hash.

1. After a clean boot, compile the source on the Mac and make the executable accessible to `nobody`: `xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror standalone-candidate.c -o /Users/Shared/standalone-candidate` followed by `chmod 755 /Users/Shared/standalone-candidate`. This is a proposed reproducible build command; the preserved run used a separately staged binary at `/Users/Shared/odyssey-recvmsg-siokbfci/standalone-candidate`, so its binary hash may differ from a new compilation.
2. Launch the executable with argument `--run` as `nobody`: `sudo -u nobody /Users/Shared/standalone-candidate --run`. The administrator command selects the unprivileged identity; the reproducer itself ran as `nobody`. In the preserved run, `ps` showed PID 1783 with UID/GID `-2/-2`.
3. Observe stderr: it records one received `SCM_RIGHTS` descriptor and then `before positive-length MSG_DONTWAIT|MSG_PEEK recvmsg`, with no subsequent return marker. Observe that PID 1783 remains in `Rs` with CPU time increasing at approximately one second per second.
4. As root, send `SIGKILL` to that PID and record the command's result and process state. In the preserved run, the root `kill` operation returned success at 2026-10-09 11:28:04 KST; PID 1783 was still `Rs` at 11:28:14 and 11:28:34 KST, with CPU time increasing from `0:59.54` immediately before kill to `1:09.55` and `1:29.54` at those observations.
5. Recover the test Mac by an intentional reboot if the process remains stuck. A watchdog panic was recorded during this recovery reboot; it is **not** presented as a direct input-triggered kernel panic.

The fuzzer's exact original case and reduced three-step case are preserved separately in the [candidate reproducer directory](../reproducers/unixsock-recvmsg-spin-20261008/README.md). Three two-step leave-one-out controls and five one-field variants each completed in their single observed runs; these controls support input specificity but do not prove absolute minimality or safety across repeated runs. The exact cause in the tested XNU build remains unknown.

## Preserved observations and attachments

All raw files below are outside Git in ignored `runs/recvmsg-impact-20261009-evidence/`; the Mac retains its evidence under `~/OdysseyFuzzer/evidence/`. The run manifest records an eight-logical-CPU Mac, build `26A434`, an empty preexisting-trigger-process list, the staged binary hash, and the `nobody` identity. Timestamps in JSON are UTC; the reproduction time above is KST.

| Evidence | SHA-256 | Relevance |
| --- | --- | --- |
| `manifest.json` | `04fb719a62c2437e35ebb0120ac2d9e0ca4d0addb9e074a656aeb7f549b1cb7f` | Build, identity, binary, and test setup |
| `standalone.stderr` | `967d4833a18f67ce8aadc323c657969fe7f98a415865ec8811272f1a848eae15` | Final receive entry marker without a return marker |
| `process.jsonl` | `a591736db14867f9a4dfc605d5d18e78d164ea7898796f92d23f5061aeaad6c9` | UID/GID, state, CPU time before and after kill |
| `kill-result.json` | `200f8c50277c468df9ff864d30965dd1b9928a256bafd0c36f2e7ee537fac118` | Durably saved root `SIGKILL` success and timestamp |
| `measurements.jsonl` | `16d148c31538dbfa13470638e020fe0009681ad3836a065f3aa6c02c65b21696` | 20 baseline and 60 active `/usr/bin/true` latency probes |
| `result.json` | `deb56f22219d765e42923e2f8217098600ca5717bfabb94d867b4199b39f3792` | Structured 10- and 30-second post-kill result |
| `events.jsonl` | `5de5f95b1f6715cd1002997e684dd0a9e8a388de74c8cd28ede2d62e0c92166d` | Sequence of launch, measurements, kill, and intentional reboot |
| `recovery-panic-original.panic` | `1c682f4fff9e6fa341766a051c664c49dbc76947ac003e7d6294256a3f162b79` | Watchdog panic during intentional shutdown, classified separately |

The panic text says `watchdog timeout: no checkins from watchdogd in 185 seconds ..., shutdown in progress, vfs shutdown not yet started`. The recovery command had already been accepted; this report does not infer that the three socket operations themselves directly panicked the kernel. No sysdiagnose was captured for this run; Apple's guidelines request one for issues other than process crashes. Public advisory and XNU-source checks have not identified an exact duplicate, but unpublished reports or an existing fix may overlap. This candidate has not been submitted and is not asserted to be a zero-day.
