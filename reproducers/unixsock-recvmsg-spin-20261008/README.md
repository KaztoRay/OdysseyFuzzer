# AF_UNIX `recvmsg` spin candidate input

[`case-142.case`](case-142.case) is the exact 256-byte case recorded as sequence
142 during a gated run on the dedicated Mac mini. Its SHA-256 is
`060ec98a13a2bf5bea1411fbe37717cb6d44ae7e5aa2e82c95e78ae691f805de`.
The journal has completion records for cases 1–141 and an acknowledgment for
case 142, but no completion or terminal record for case 142. The fuzzer process
then used about 100% CPU for more than 11 hours; a short stack sample placed
it in `recvmsg`. It remained present after `SIGKILL`.

On 2026-10-09, after a clean boot, the exact case was replayed alone on the
dedicated Mac with `--trace-steps`. The tested tracing source SHA-256 was
`af1f083124e76ce64c565a9bac9aa5a4945e5b2f4e0c27fa466923092ff7e47f`
and the remote binary SHA-256 was
`a2468f42d06e131c583802f8594d4693748400fc66a590e8d1f13f1037011469`.
The remote `-Werror` build, self-test, and one-step `poll` trace smoke check
passed. PID 1440 launched at 10:27:40.818 KST. The trace completed step 15
and ended with `phase=before step=16 action=recv(1) target=1 option=3 length=54`;
no completion line for step 16 was recorded. The trace SHA-256 is
`b828a3836dc7df3f1aa3854761d814c959d14496d196e2adba823bc4e3b09731`.
At elapsed `1:54`, the process had consumed `1:54.01` CPU time at 99.1% CPU,
and all 12 saved stack samples were in `__recvmsg`. The sample SHA-256 is
`63ba3783930c3e8845f069d2ec34ff442a687226d207456f98c89e8c23f8bc51`.
The process was still present more than ten seconds after `SIGKILL` returned
success at 10:29:16 KST. This confirms the full case as an isolated trigger
for the observed single-core spin and failure to terminate promptly. It does
not establish the exact kernel instruction or a case-triggered panic.

This v2 case has `reserved=0`, so its descriptor transfers use `/dev/null`
rather than a live socket endpoint. That distinguishes this candidate from the
separate confirmed [AF_UNIX mutex-panic cluster](../unixsock-mutex-panic-20261008/README.md).
See the [private candidate assessment](../../reports/af-unix-recvmsg-spin-candidate-2026-10-08.md)
for the evidence, limits, and next checks. Original journals and process
samples stay outside Git at `runs/unixsock-file-rights-gate-20261008-2240-evidence/`
and on the dedicated Mac at
`~/OdysseyFuzzer/evidence/unixsock-file-rights-gate-2026-10-08-2240/`.
The following reduced inputs were derived from the preserved case. The
three-step case was replayed alone on the dedicated Mac after a clean boot at
10:37:23 KST on 2026-10-09 (PID 1450, UID 501). Its trace completed step 0
zero-byte `send` and step 1 zero-byte `recv`, then ended before completion of
step 2 `recv(1)` with target 1, option 3, length 54. The trace SHA-256 is
`1cabd3184614e5ddaf15cb00b849e3e2ff4625026a6a4acc016f5763c649a62e`.
All 76 saved samples were in `__recvmsg` (sample SHA-256
`17250fe5454028d198ddb45fed569275cee5833ab1357ab4716d3f14e8ae88fb`).
The process used approximately one CPU core and was still running after
`SIGKILL` returned success. This is a **positive three-step reduction**, not
proof that fewer steps cannot reproduce the issue. Its raw evidence is outside
Git at `runs/unixsock-recvmsg-spin-3step-20261009-evidence/` locally and
`~/OdysseyFuzzer/evidence/unixsock-recvmsg-spin-2026-10-09-3step/` on the Mac.

| Input | Original steps retained | SHA-256 | Result |
| --- | --- | --- | --- |
| [`candidate-3-steps.case`](candidate-3-steps.case) | 6, 10, 16 | `24ccf6d0d8a80d73680b507d2fb2571f3f19e0198bd87931c6ffeba09c7d3f74` | Reproduced spin; minimality unproven |
| [`candidate-4-steps.case`](candidate-4-steps.case) | 6, 10, 14, 16 | `b13b29ac16a2e2f8db332fa2f39aca68c7db338716c7153af35ddd663557ae00` | Untested |
| [`prefix-17-steps.case`](prefix-17-steps.case) | 0–16 | `52042c7e874821ba55572331a276564f32a06d3ea047757ab8f8db9aaef54e68` | Untested |

## Two-step leave-one-out controls

These controls each omit one step from the positive three-step case. Every
retained eight-byte step is unchanged; the v2 cases have `reserved=0`, zero
feedback and result fields, and a fixed size of 256 bytes. All three were run
**once each** on the dedicated Mac after a clean boot. Every trace recorded
the final operation's `after` marker and `cleanup_complete`. These single-run
results do not prove safety or absolute minimality of the three-step case.

| Input | Original steps retained | SHA-256 | Single-run feedback | Trace SHA-256 |
| --- | --- | --- | --- | --- |
| [`control-send0-recv0.case`](control-send0-recv0.case) | 6, 10 | `ff6865a91632c6a4dec5b89b1161a8100bfda12664388478b3d6aa714241b7e7` | `ce698a42f23f524d` | `25b9c036c0e42c2b345ddfef51f2c145923ed1abf64c3cb1795e00ce9a022810` |
| [`control-send0-peek54.case`](control-send0-peek54.case) | 6, 16 | `182258a1574aaa908a0b96d06e7a59735f64833d3461646a431b39e7c782b8c3` | `2812a484adb9f682` | `7a8e058a18ef74c6cbac36f721de238af5d1bca647daa48721059db49d0f851f` |
| [`control-recv0-peek54.case`](control-recv0-peek54.case) | 10, 16 | `1b110228fe5a0f2e24e02792ca4179e8edb8b188a0ee9a0c9ed33594a2c5cee3` | `c08984351a676e4c` | `c8ff848f060c8b9407ff6bcb47efbe4ef1ca3e4b24b89769019231d5018823ed` |

The raw control traces are outside Git at
`runs/unixsock-recvspin-two-step-controls-20261009-evidence/` locally and
`~/OdysseyFuzzer/evidence/unixsock-recvspin-two-step-controls-2026-10-09/`
on the Mac.

## Single-field three-step variants

Each variant copies the positive three-step case and changes exactly one
input byte. The 256-byte v2 layout, `reserved=0`, zero feedback and results,
and every other step field are preserved. All five variants ran **once each**
on the dedicated Mac, build `26A434`, and each trace ended with the final
step's `after` marker and `cleanup_complete`. The final two variants were run
separately after the first three.

| Input | Single change from `candidate-3-steps.case` | SHA-256 | Single-run feedback | Trace SHA-256 |
| --- | --- | --- | --- | --- |
| [`variant-send0-no-control.case`](variant-send0-no-control.case) | Step 0 `option: 3 → 0`; zero-byte send has no `SCM_RIGHTS` control | `50637f6a1b5b87324787ed75fdf51e13c8192fd16c3de5a367b1fff7c691b1e0` | `11e6b48556956bdd` | `da4020a82e1f5f2817fb2c458a3db638fbd1ea582bae033045fe503b2e51eecc` |
| [`variant-send1byte-right.case`](variant-send1byte-right.case) | Step 0 `length: 0 → 1`; one-byte send retains its `/dev/null` right | `505f22579b140f825ffd5164800363ced3338b7fcbbd67d9dd40533148db7b0d` | `e4bfe3ad207da399` | `981ca5811d2c05ab16e172f082a1e0aba643df821ad77794c8bbf2f3d0d597c4` |
| [`variant-recv0-peek.case`](variant-recv0-peek.case) | Step 1 `value: 0x75d05502 → 0x75d05503`; zero-byte receive adds `MSG_PEEK` | `dd7240d2b02a738fec1714112c244fa1ef3f74d6ddf593f7efcdb13a882c3ad4` | `c58a51511238057c` | `6567c8e736167fc5f34a2d97c1ebbc4dcaa53b039c334b68f452074dbac41d21` |
| [`variant-final-recv-no-peek.case`](variant-final-recv-no-peek.case) | Step 2 `value: 0x5eca8a35 → 0x5eca8a34`; final receive clears `MSG_PEEK` | `6aa90f3cbb5e5f3b0dfefb078c0d61e4b5dca477f1601874577fcd1bbc64890b` | `ea229582e60c0744` | `919af58f7ffe7cc78c0d86e3498f2a166bec3fa958171cbd95a7f10e34b40dc9` |
| [`variant-final-peek-zero-length.case`](variant-final-peek-zero-length.case) | Step 2 `length: 54 → 0`; final `MSG_PEEK` has a zero-byte receive buffer | `45482ba00e9a842f3ac29f087266c1ffca42a785efd0431f6a849120710009fb` | `278d5ca6ae77b159` | `87bbb62acac7fdf545efea66e6256135b97d50770dd3780e5303b8b6c485a6df` |

The raw cases and traces are outside Git at
`runs/unixsock-recvspin-one-field-controls-20261009-evidence/` locally and
`~/OdysseyFuzzer/evidence/unixsock-recvspin-one-field-controls-2026-10-09/`
on the Mac. The final two cases and traces are under
`runs/unixsock-recvspin-final-step-controls-20261009-evidence/` locally and
`~/OdysseyFuzzer/evidence/unixsock-recvspin-final-step-controls-2026-10-09/`
on the Mac. Their case and trace hashes matched across copies. These five
single normal returns support the older-XNU mechanism hypothesis but do not
prove safety on repeated runs or the target kernel's exact cause. A zero-byte
send without control data may queue no message, so that variant alone does
not establish `SCM_RIGHTS` as the sole cause.

## Independent C reproducer as `nobody`

After a clean boot on 2026-10-09, [`standalone-candidate.c`](standalone-candidate.c)
(source SHA-256 `1422dd77751914d30bd2a054b3d90aae956d35d3e702c90d784274751767037d`)
was compiled on the dedicated Mac with `-Werror`. The resulting binary SHA-256
was `77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576`.
It was run from `/Users/Shared` via `sudo -u nobody`; `ps` showed PID 1433
with UID/GID `-2/-2` (`nobody`) and parent PID 1. The stderr evidence (SHA-256
`967d4833a18f67ce8aadc323c657969fe7f98a415865ec8811272f1a848eae15`)
recorded one visible right in a zero-byte receive, then stopped immediately
before a positive-length `MSG_DONTWAIT|MSG_PEEK` receive. All 21 saved samples
were in `__recvmsg` (sample SHA-256
`a99a0363ea646beb3acc0c367d4437028d8922bd90658604e9d3969e38838598`).
The process used approximately one CPU core for more than a minute and was
still running after an administrator's `kill -KILL 1433` attempt. The kill
command's return status was lost when SSH timed out. This confirms a local
non-admin trigger for the observed sustained spin; effects on other workloads
have not been measured.

Recovery required an explicit `/sbin/shutdown -r now`. The report generated
at 10:53:38 KST (SHA-256
`113e8713a75d23be87f8804c7b6e40f5338f14645517e4405d29b9fd8c9ccac7`)
is a **shutdown watchdog panic during that intentional reboot**, not a direct
input-triggered panic. Raw evidence is outside Git at
`runs/unixsock-recvmsg-spin-nobody-20261009-evidence/` locally and
`~/OdysseyFuzzer/evidence/unixsock-recvmsg-spin-nobody-2026-10-09/` on the Mac.

## Bounded availability impact check

[`validate-impact.py`](validate-impact.py) has a benign `--preflight` mode and
requires `--run --binary <verified-binary> --reboot-if-stuck` for a trigger.
It accepts only the dedicated Mac address, macOS build `26A434`, root
supervision, and the previously tested binary SHA-256
`77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576`.
It runs the binary once with `nobody` credentials, records a 20-second baseline
and 60-second one-Hz independent heartbeat and `/usr/bin/true` probe, saves a
root `SIGKILL` syscall result, and samples the process 10 and 30 seconds later.
Evidence is under a unique `~/OdysseyFuzzer/evidence/` directory outside Git.

On the dedicated Mac, PID 1783 (`nobody`, UID/GID `-2`) consumed 99.5% CPU
after 60 seconds. Root `os.kill(SIGKILL)` returned success at 11:28:04.774 KST
on 2026-10-09. The same process was `Rs` at 99.8% CPU ten seconds later and
100.0% thirty seconds later; its cumulative CPU time rose from `1:09.55` to
`1:29.54` between those samples. The independent `/usr/bin/true` probe
completed all 20 baseline and 60 active iterations without a timeout; its
median latency was 15.116 ms before and 2.943 ms during the spin. Thus this
run confirms a non-admin local availability defect with a persistent one-core
cost and failure to terminate during the measured post-kill window. It did not
demonstrate a trigger-caused system-wide outage or slowdown of that separate
root probe.

The harness requested recovery reboot only because the child remained alive.
The resulting watchdog report (SHA-256
`1c682f4fff9e6fa341766a051c664c49dbc76947ac003e7d6294256a3f162b79`)
records shutdown in progress; it is separate from a direct trigger panic.
Remote raw evidence is in `~/OdysseyFuzzer/evidence/recvmsg-impact-uck5yn5y/`,
with an ignored local copy in `runs/recvmsg-impact-20261009-evidence/`.

Run any candidate only on the dedicated Mac over SSH; it may leave a process
that cannot be stopped without rebooting. The exact kernel cause, minimality,
public-issue overlap, zero-day status, and bounty eligibility remain unknown.
