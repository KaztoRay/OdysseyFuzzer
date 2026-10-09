# AF_UNIX `recvmsg` CPU spin candidate — 2026-10-08

**Status:** Reproduced process-level availability failure; security impact remains under assessment. This is a separate observation from the confirmed AF_UNIX mutex-panic cluster. The exact kernel operation, minimum trigger, affected privilege level, system-wide effect, public-issue overlap, and root cause have not been established.

## Test and preserved evidence

The gated run executed only on the dedicated Mac mini running macOS 27.0.1 (build `26A434`, XNU `xnu-13432.1.9`). It used seed `20261008224000`, at most 256 cases, and **did not enable** `--socket-rights`. The manifest records fuzzer binary SHA-256 `cf78a39d0f6cb2f35b8f20fb6e73ab3ea4018b0d9610bcc300ff1e27ec0b9f33`. The local PC received and synchronized case evidence; it did not execute the fuzzer.

The case journal contains 142 case records (`C`), 142 acknowledgments (`A`), and 141 completion records (`D`). Case 142 is the sole incomplete case in this run. No terminal marker arrived, and the receiver stopped after its 120-second idle timeout. Acknowledgment establishes that the receiver recorded the bytes before allowing execution; it does not prove which operation executed or where execution stopped.

Case 142 is a 256-byte v2 input with `reserved=0` and 21 steps. Its SHA-256 is `060ec98a13a2bf5bea1411fbe37717cb6d44ae7e5aa2e82c95e78ae691f805de`. Static inspection found only `/dev/null` file descriptors in its `SCM_RIGHTS` sends; it does not exercise the opt-in live-socket-rights mode. A clean-boot isolated replay reproduced the spin and narrowed it to the step 16 execution interval; the exact internal cause is not established.

| Evidence | Location | SHA-256 |
| --- | --- | --- |
| Case 142 | [Preserved candidate input](../reproducers/unixsock-recvmsg-spin-20261008/case-142.case); ignored original extraction: `runs/unixsock-file-rights-gate-20261008-2240-evidence/case-142.case` | `060ec98a13a2bf5bea1411fbe37717cb6d44ae7e5aa2e82c95e78ae691f805de` |
| Process sample | `runs/unixsock-file-rights-gate-20261008-2240-evidence/sample-pid1625.txt` | `a6bfa4bf92438dc9960b07c73d881e5616b3907709e9492d4567ea40474e9962` |
| Isolated replay step trace | `runs/unixsock-file-rights-gate-20261008-2240-evidence/case142-isolated-trace.steps`; remote: `~/OdysseyFuzzer/evidence/unixsock-file-rights-gate-2026-10-08-2240/case142-isolated-trace.steps` | `b828a3836dc7df3f1aa3854761d814c959d14496d196e2adba823bc4e3b09731` |
| Isolated replay process sample | `runs/unixsock-file-rights-gate-20261008-2240-evidence/case142-isolated-sample.txt` | `63ba3783930c3e8845f069d2ec34ff442a687226d207456f98c89e8c23f8bc51` |
| Reboot watchdog panic | `runs/unixsock-file-rights-gate-20261008-2240-evidence/reboot-panic-original.panic`; remote: `~/OdysseyFuzzer/evidence/unixsock-file-rights-gate-2026-10-08-2240/reboot-panic-original.panic` | `9da7dc286003a9b21f65139f5f3e9966c3251c9613f08c31ab0b32e31476ed04` |

The ignored local evidence directory also contains `cases.journal` and `manifest.json`. The dedicated Mac copy is under `~/OdysseyFuzzer/evidence/unixsock-file-rights-gate-2026-10-08-2240/`. These raw evidence files are intentionally outside Git.

## Runtime observation

The `odyssey-unixsock` process, PID 1625, remained in `Rs` state at approximately 100% CPU for more than five minutes. One process listing showed CPU time `5:21.45` at elapsed time `5:23`. A `SIGKILL` command returned success at 2026-10-08 22:44:30 KST, yet the process was subsequently still present.

At 2026-10-09 10:19 KST, the same dedicated Mac had uptime `11:51`, so it had not rebooted since this run. PID 1625 was still in `Rs` state, with elapsed time `11:38:52`, CPU time `698:50.12`, and approximately 100% CPU utilization. Load averages were `1.88`, `1.98`, and `1.96`. No new panic report was present. These measurements confirm sustained consumption of approximately one CPU core and failure of the earlier `SIGKILL` to terminate the process throughout the observed interval. They do not establish that other applications or the whole system were unavailable.

For user-authorized recovery, `sudo /sbin/shutdown -r now` was accepted at approximately 10:19 KST. SSH went offline, and the dedicated Mac had rebooted by approximately 10:24 KST; PID 1625 was gone. The newly preserved `panic-full-2026-10-09-102246.0002.panic` says `watchdog timeout: no checkins from watchdogd in 181 seconds ..., shutdown in progress, vfs shutdown not yet started` and names PID 1625 `odyssey-unixsock` as the panicked task. This is a **shutdown watchdog panic after the intentional reboot command**. Its panic message and path differ from the `lock_mtx.c:165` mutex assertion. The watchdog report does not show that case 142 directly panicked the kernel or establish a second vulnerability.

The saved `/usr/bin/sample` report taken at 22:42:59 KST has five of five main-thread samples in `__recvmsg` through `execute_case` at `src/unixsock.c:876`. The report identifies the target as a live macOS task and records a 22:40:08 KST launch. This supports a stuck `recvmsg` path during the incomplete case. Five stack samples do not establish the precise kernel instruction, a particular input step, or whether the loop is in kernel code rather than a related syscall path.

## Clean-boot isolated replay — 2026-10-09

On the dedicated Mac, the step-tracing fuzzer source SHA-256 was `af1f083124e76ce64c565a9bac9aa5a4945e5b2f4e0c27fa466923092ff7e47f`, and its binary SHA-256 was `a2468f42d06e131c583802f8594d4693748400fc66a590e8d1f13f1037011469`. The remote `-Werror` build, self-test, and a one-step `poll` trace smoke check passed. No build or runtime test ran on the local PC.

After a clean boot, the exact preserved case 142 was replayed alone with `--trace-steps`. The process was PID 1440, launched at 10:27:40.818 KST. The trace records completion of step 15, followed by `phase=before step=16 action=recv(1) target=1 option=3 length=54`, with no corresponding `phase=after`. This narrows the stall to the step 16 interval. The trace alone cannot prove which kernel instruction loops or exclude an unrecorded event after the before marker.

The isolated process was `Rs` at 99.1% CPU with CPU time `1:54.01` at elapsed `1:54`. Its sample report contains 12 of 12 samples in `__recvmsg` through `execute_case_traced`. A `SIGKILL` returned success at 10:29:16 KST, but the process remained present for more than ten seconds afterward. The exact case therefore reproduced the single-core consumption and failure to terminate promptly after `SIGKILL` without the preceding 141 gated cases. No case-triggered panic was observed in this isolated replay. The evidence narrows the observed syscall to step 16 `recvmsg`; it does not establish the precise XNU internal path.

The **older public** XNU `xnu-12377.121.6` implementation provides a conditional mechanism hypothesis. A zero-byte `sendmsg` with control data can [queue a zero-length data mbuf](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_socket.c#L2187-L2238). A zero-length non-PEEK `recvmsg` can [remove the control data without consuming that mbuf](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_socket.c#L3358-L3407). A later positive-length `MSG_PEEK` may repeatedly inspect the remaining empty mbuf through the [receive restart condition](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/uipc_socket.c#L3706-L3710). Case 142 has this operation order at steps 6, 10, and 16. The older source sets `orig_resid` to zero for the call that handles controls; that does not necessarily apply to the later separate PEEK call. The tested system uses XNU `xnu-13432.1.9`; its matching path and the actual cause remain unknown.

## Assessment and next checks

Treat this as a **reproducible candidate process-level availability issue**, not a confirmed zero-day, bounty finding, or second instance of the mutex-panic defect. The same complete input reproduces the spin after a clean boot, but there is no tested minimized reproducer, confirmed non-admin trigger, measured system-wide impact, or established root cause. The overnight observation and isolated replay rule out a merely brief delay after successful-return `SIGKILL`. The later shutdown watchdog panic followed an intentional reboot and does not independently establish a case-triggered kernel panic.

Test the three-step and four-step reduction candidates, plus the 17-step prefix, on the dedicated Mac only, with recovery available. They have **not** yet been tested and must not be called positive reproducers. Establish whether a non-admin process can trigger the condition, whether other workloads are affected, and whether the mechanism overlaps a public issue. Keep the shutdown watchdog report separate from any case-triggered kernel panic classification.
