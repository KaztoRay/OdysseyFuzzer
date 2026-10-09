# AF_UNIX mutex panic investigation

These 256-byte version 2 UNIX-socket cases use rights mode. `input.case` is
the exact input preserved by the case gate during a `--socket-rights` run on a
dedicated Mac mini. The smaller cases were derived by retaining selected
steps from that input; none is proven minimal.

| Case | Retained original steps, zero-based | SHA-256 | Isolated replay result on macOS 27.0.1 (`26A434`) |
| --- | --- | --- | --- |
| [`input.case`](input.case) | 0–10 | `900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc` | Same mutex panic twice, at 20:25:14.653 and 20:29:31.822 KST |
| [`prefix-8-steps.case`](prefix-8-steps.case) | 0–7 | `7c035cbab3483097445eade7706608cda5f2a13261b75bb668e1d168286e8b06` | Same mutex panic at 20:50:07.835 KST |
| [`minimized-5-steps.case`](minimized-5-steps.case) | 0, 2, 5, 6, 7 | `c1b38a4546063478772329b2d2316b41ff5ade6762ff7f86ce55c0a8db079f25` | Same mutex panic at 20:54:14.306 KST |
| [`minimized-4-steps.case`](minimized-4-steps.case) | 0, 2, 6, 7 | `b44cf751864f30b8731ca013d9b653ffb6ad065b0dcbe40d0a3392613d595ce1` | Same mutex panic twice, at 20:59:38.340 and 21:04:14.372999 KST |
| [`minimized-3-steps.case`](minimized-3-steps.case) | 0, 2, 6 | `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39` | Same mutex panic twice, at 21:09:10.760355 and 21:18:31.467596 KST |

All eight positive isolated replays were run in fresh work directories on the dedicated
Mac, not on the local PC. Each produced `Mutex ... unexpectedly owned ...
@lock_mtx.c:165`. The original input's first replay involved
`odyssey-unixsock` PID 1417, process uptime 0.653 seconds, and report SHA-256
`9b40fac5664818c5f0f70172dd13fc8f02a2dbbb5315a49a6f9e8f50a5f32ed4`.
Its second replay involved PID 1427, uptime 1.8222 seconds, and report SHA-256
`1f0414e87674a3f85666e797378667f43a2ccb9bc18f3467116d570cf3dec88d`.
Those two reports share the kernel UUID and all 19 compared slide-normalized
kernel frames match.

The eight-step replay involved PID 1653, process uptime 1.8355 seconds, and
report SHA-256
`ed4bba0c6b8c9f409436a8c7f8278af28da3a799fa51d8b431591092d2d6e1b9`.
The five-step replay involved PID 1425, uptime 0.3067 seconds, and report
SHA-256
`8055b5600fec7bde4e5a6df26cae93e668f1215cb59d2b51236bee527991dec6`.
These two reports have the same kernel UUID as the earlier reports, and all 22
compared slide-normalized LR frames match. A single positive replay of each
smaller case does not establish its reproduction rate or prove that all five
retained steps are required.

A two-step variant retaining original steps 0 and 2 (SHA-256
`bcad16c89a10fb162a0206a63fc4dea1263a87e0201f9a0fd6d8f01c095b6996`)
returned normally in one isolated remote replay with feedback
`723e2606cee132f4`. That observation does not establish that it cannot
trigger the panic in another run. The four-step replay involved PID 1421,
process uptime 2.34105 seconds, and panic at 20:59:38.340 KST. Its report was
generated at 21:00:54 KST and has SHA-256
`0725967a5a0ac27e6f6cbbd674465ca28f136244a612971a7bb4d26f0f3340ea`.
All 22 compared slide-normalized LR frames match the previous replay report.
After a clean boot, with no preceding candidate on that boot, the same
four-step case produced the same panic again at 21:04:14.372999 KST. The
second replay involved PID 1443, process uptime 1.373084 seconds, and a report
generated at 21:04:46 KST with SHA-256
`9bd5a187b89c2d6b648b792175887a97d1130f35f396707391b7318914bbacb5`.
The kernel UUID and assertion match; all 22 compared slide-normalized kernel
LR frames match the first four-step report. The original report is retained
outside Git under `evidence/unixsock-panic-2026-10-08-drop-peer-repeat` on the
dedicated Mac. Two positive direct replays are still too few to establish a
reproduction rate or minimum case size.

A three-step case retaining original steps 0, 2, and 6 caused the same mutex
panic in its first isolated replay at 21:09:10.760355 KST. The task was PID
1416 with process uptime 0.760428 seconds. The report SHA-256 is
`79ec74920a6c1389222d775a843d4e395583c465ad05224978f416ee15ee085a`.
It has the same kernel UUID and assertion as the earlier reports. Its 22
slide-normalized LR frames exactly match the earlier 19:06:53 KST report; one
frame differs by 0x68 from the canonical nine-report variant. This remains
one internal cluster. A three-step variant retaining steps 0, 2, and 7
returned normally once with feedback `8448f611af1e7b0e`; that single result
does not rule out a panic on another run. The same positive three-step case
was replayed after a clean boot with no preceding candidate on that boot.
The second replay started at 21:18:30 KST and caused the same panic at
21:18:31.467596 KST; the task was PID 1477 with process uptime 1.467658
seconds. The report was generated later at 21:39:10 KST and has SHA-256
`45c820e281af5219768c4f3e573856f47cf0093493d3d7363dd2ee041f5b0aec`.
The kernel UUID and assertion match. Its first 22 slide-normalized LR frames
exactly match the canonical tenth report, while one frame differs by 0x68
from the first three-step report. Two positive direct replays remain too few
to establish a reproduction rate or minimum case size.

Remote decoding of the exact version 2 case (`reserved=1`, socket-rights mode)
gives this sequence:

1. `sendmsg` on stream socket endpoint 0 with 23 payload bytes and two
   `SCM_RIGHTS` descriptors: endpoint 0 itself, then `/dev/null`.
2. Close endpoint 0.
3. Call `shutdown(..., SHUT_RDWR)` on peer endpoint 1.

The input permits one live socket endpoint in its rights payload. On the
dedicated Mac, `kernel.release.t8112` and the boot KernelCache identify the
same kernel UUID as the panic reports,
`95D4D299-EB6D-3F85-8B6D-B9F00605F492`. After subtracting the KernelCache
slide `0x3ccbc000`, panicked-thread LR #7 resolves to `_lck_mtx_lock+0x86c`.
Disassembly of the exact function addressed by LR #8 references `unp_lock`
and `uipc_usrreq.c`; LR #9 and #10 also reference `xnu/bsd/kern/uipc_usrreq.c`
and `unp_conn`. Lower syscall frames show extraction of `fd` and `how`,
`file_socket`, and validation of `how <= 2`. This on-device, UUID-matched
evidence supports a panic inside `shutdown(fd, SHUT_RDWR)` before that call
returned. Socket cleanup or garbage collection may be involved, but no
KDK/dSYM is available to establish the exact internal function names or
causal defect. Exploitability, public-issue matching, and novelty remain
unconfirmed; this case is not labelled a CVE or a confirmed zero-day.

The original panic reports are retained outside Git because they may contain
device information. Sync a case to the dedicated Mac before replaying it,
then use a fresh work directory on hardware that may safely reboot:

```sh
./build/odyssey-unixsock replay \
  --case reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case \
  --workdir runs/unixsock-mutex-replay-new
```

The gated fuzzing panic and isolated replays initially formed one internally
deduplicated cluster. Later standalone, non-administrator, and lifecycle gate
reports bring the reviewed total to fifteen reports, not fifteen vulnerabilities.
The gated run's last completion marker was for case 96; case 97 was
acknowledged, and a different next input survived in the remote pending file.
The gated run alone does not identify its exact trigger. Isolated replays show
that the original and four smaller inputs can each produce this panic. The
essential step or steps, root cause, impact beyond denial of service, public duplicate status,
and novelty remain unconfirmed. This is not labelled as a CVE or a confirmed
zero-day.

## Standalone C reproducer

[`standalone-shutdown.c`](standalone-shutdown.c) translates the three-step
input into one C program. It also preserves the fuzzer's nonblocking
`recvmsg` probe of the sending endpoint, which must return `EAGAIN` before
that endpoint is closed. The source SHA-256 is
`0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa`.
It was compiled on the dedicated Mac using `xcrun clang -std=c11 -O2 -g
-Wall -Wextra -Werror`; the tested binary SHA-256 was
`10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1`.
Build and run it only on a dedicated Mac that may safely reboot:

```sh
xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror \
  reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c \
  -o standalone-shutdown
./standalone-shutdown
```

The one-shot run began at 21:56:06 KST and caused the same mutex panic at
21:56:08.772408 KST. The task was `odyssey-unixsock-standalone-shut` (PID
2031), with process uptime 2.772636 seconds. The report was generated at
21:56:55 KST and has SHA-256
`85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f`.
The kernel UUID and assertion match, and all 22 slide-normalized LR frames
match report 12. Original evidence is retained on the Mac at
`evidence/unixsock-standalone-2026-10-08-2153/`; local evidence is excluded
from Git. The stdout/stderr files did not survive reboot, and the panic
prevented a return status. This confirms that the fuzzer framework is not
required to observe the panic. A later run of the same binary as `nobody`
confirmed local system-wide availability impact on build `26A434`; impact
beyond denial of service remains unconfirmed.

## Beta build and App Sandbox scope

The same standalone binary caused the `lock_mtx.c:165` panic and reboot as
`nobody` on macOS 27.2 beta 3 (`26B5101f`). The [beta run
record](../../reports/af-unix-beta3-local-dos-2026-10-09.md) preserves its
original report and hash. A separate [`sandboxed-shutdown.c`](sandboxed-shutdown.c)
wrapper includes the original trigger source and runs it only after an
outside-container marker is denied. The associated
[`SandboxedShutdown.entitlements`](SandboxedShutdown.entitlements) requests
only App Sandbox, and [`SandboxedShutdown-Info.plist`](SandboxedShutdown-Info.plist)
defines the test bundle. On the dedicated Mac, a same-UID unsigned control
read that marker while the signed app received `EPERM`; the signed app then
caused a matching panic and reboot. Its original panic report is kept outside
Git. The [attack-scope record](../../reports/af-unix-beta3-sandbox-scope-2026-10-09.md)
gives the hashes, process identity, control results, and limits. This proves
reachability for the tested App Sandbox bundle and a local system-wide denial
of service; it does not prove sandbox escape or a remote entry point.

## Privilege and kernel-control boundary checks

The existing [`standalone-shutdown-controls.c`](standalone-shutdown-controls.c)
was run one factor at a time on beta build `26B5101f`. A queued self-socket
right, closed sender endpoint, and `SHUT_RD` reproduced the exact 22-frame
normalized beta `nobody` panic stack. `SHUT_WR` with that right, `SHUT_RD`
with the sender still open, and `SHUT_RD` with a regular-file right did not
panic in their single observed runs. See the [impact-boundary
record](../../reports/af-unix-impact-boundary-2026-10-09.md) for the original
panic hash and limits.

[`afunix-boundary-oracle.c`](afunix-boundary-oracle.c) checks that a bounded
AF_UNIX receive yields only the file descriptor intentionally sent and not a
separate never-sent canary. Its second mode follows the original self-rights
sequence until just before the fatal shutdown, then receives the queued
rights. [`sandbox-boundary-check.c`](sandbox-boundary-check.c) runs that
nonfatal mode in a signed App Sandbox bundle with
[`SandboxBoundaryCheck-Info.plist`](SandboxBoundaryCheck-Info.plist) and checks
the same-UID outside-container marker and credentials before and after. The
single dedicated-Mac runs returned their expected results. Receiving rights
or omitting shutdown changes the known panic condition, so these controls do
not establish what would happen after the fatal path. No privilege escalation,
sandbox escape, kernel memory control, or kernel code execution was observed.

## Public duplicate comparison

As of 2026-10-08, the reviewed [macOS 27 security advisory](https://support.apple.com/en-us/149035)
and [27.0.1 release list](https://support.apple.com/en-us/100100) do not identify
this exact stack and input sequence. The published [CVE-2024-27815
PoC](https://github.com/jprx/CVE-2024-27815/blob/main/TURPENTINE.c) uses a
datagram socket, long `bind()` address, and zero-length write; the [Apple
advisory](https://support.apple.com/en-us/120903) describes that kernel issue.
The [Project Zero CVE-2017-2501 record](https://project-zero.issues.chromium.org/issues/42450134)
describes a multithreaded `unp_externalize`/`recvmsg` and FD-close race on
macOS 10.12.3, with an [Apple fix advisory](https://support.apple.com/en-us/103450).
Both disclosed paths differ from this single-threaded stream-socket
`SCM_RIGHTS`/close/`shutdown` replay. Search results and path differences do
not prove novelty or exclude a related underlying defect. Public-known status
is unconfirmed; no CVE is assigned here.

## One-factor shutdown controls

[`standalone-shutdown-controls.c`](standalone-shutdown-controls.c) preserves the
standalone program's socket setup, payload, descriptor count, and nonblocking
sender probe. It requires explicit choices for shutdown direction, whether the
queued right names the sending socket or a second `/dev/null` descriptor, and
whether the sending FD is closed before shutdown. With no arguments it exits
without opening a socket. Its source SHA-256 is
`32dac5b1ed6d2f17856fe58c1c1292f3becbeb4f049905ad093929cb9266a7e3`.
The dedicated Mac compiled it with `-std=c11 -O2 -g -Wall -Wextra -Werror`;
the tested build SHA-256 is
`286c5b62962db928b598a3ae280639f201f5cc336e55a633d2213770d8067ee7`.
No control variant has been executed yet.

Run one variant at a time only on the dedicated Mac, preserving each pre-run
marker and any panic report. The first comparisons are `--shutdown rd` versus
`--shutdown wr` with `--rights self --sender-close yes`. A file-only right or
an open sender FD can then isolate the role of the queued socket reference.
One normal return cannot establish that a variant is safe.

## Later gated lifecycle case

[`lifecycle-dgram-15-steps.case`](lifecycle-dgram-15-steps.case) is the exact
256-byte second input preserved by a later gated run, SHA-256
`acf50b75212e6cfb058b0ea5359c0a639fdcb7b6cf3cd3f146b589aa9cca73bb`.
The run completed its first input and acknowledged this second input, but
ended without its completion marker when the dedicated Mac panicked at
22:27:51.085225 KST. The panic report SHA-256 is
`c681874208a0d4b1748e814af13618718fbc7b88ed271404a4b544db705ad4d8`;
all 22 slide-normalized LR frames match the existing cluster. The case uses a
datagram socket and tries a self-right transfer, but it has **not** been
isolated or reduced. The journal does not establish which case step, prior
case effect, or cleanup action caused this duplicate panic. The raw report
and journal stay outside Git.
