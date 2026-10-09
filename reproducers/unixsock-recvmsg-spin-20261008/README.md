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
The following reduced inputs were derived from the preserved case. **None has
been executed or shown to reproduce the spin**:

| Input | Original steps retained | SHA-256 |
| --- | --- | --- |
| [`candidate-3-steps.case`](candidate-3-steps.case) | 6, 10, 16 | `24ccf6d0d8a80d73680b507d2fb2571f3f19e0198bd87931c6ffeba09c7d3f74` |
| [`candidate-4-steps.case`](candidate-4-steps.case) | 6, 10, 14, 16 | `b13b29ac16a2e2f8db332fa2f39aca68c7db338716c7153af35ddd663557ae00` |
| [`prefix-17-steps.case`](prefix-17-steps.case) | 0–16 | `52042c7e874821ba55572331a276564f32a06d3ea047757ab8f8db9aaef54e68` |

Run any candidate only on the dedicated Mac over SSH; it may leave a process
that cannot be stopped without rebooting.
