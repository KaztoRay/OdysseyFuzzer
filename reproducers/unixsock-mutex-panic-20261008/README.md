# AF_UNIX mutex panic investigation

These 256-byte version 2 UNIX-socket cases use rights mode. `input.case` is
the exact input preserved by the case gate during a `--socket-rights` run on a
dedicated Mac mini. The two smaller cases were derived by retaining selected
steps from that input; neither is proven minimal.

| Case | Retained original steps, zero-based | SHA-256 | Isolated replay result on macOS 27.0.1 (`26A434`) |
| --- | --- | --- | --- |
| [`input.case`](input.case) | 0–10 | `900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc` | Same mutex panic twice, at 20:25:14.653 and 20:29:31.822 KST |
| [`prefix-8-steps.case`](prefix-8-steps.case) | 0–7 | `7c035cbab3483097445eade7706608cda5f2a13261b75bb668e1d168286e8b06` | Same mutex panic at 20:50:07.835 KST |
| [`minimized-5-steps.case`](minimized-5-steps.case) | 0, 2, 5, 6, 7 | `c1b38a4546063478772329b2d2316b41ff5ade6762ff7f86ce55c0a8db079f25` | Same mutex panic at 20:54:14.306 KST |

All four isolated replays were run in fresh work directories on the dedicated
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

The original panic reports are retained outside Git because they may contain
device information. Sync a case to the dedicated Mac before replaying it,
then use a fresh work directory on hardware that may safely reboot:

```sh
./build/odyssey-unixsock replay \
  --case reproducers/unixsock-mutex-panic-20261008/minimized-5-steps.case \
  --workdir runs/unixsock-mutex-replay-new
```

The gated fuzzing panic and all isolated replay panics belong to one
internally deduplicated cluster of eight reports, not eight vulnerabilities.
The gated run's last completion marker was for case 96; case 97 was
acknowledged, and a different next input survived in the remote pending file.
The gated run alone does not identify its exact trigger. Isolated replays show
that the original and both smaller inputs can each produce this panic. The
essential step or steps, root cause, security impact, public duplicate status,
and novelty remain unconfirmed. This is not labelled as a CVE or a confirmed
zero-day.
