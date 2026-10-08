# AF_UNIX mutex panic investigation

`input.case` is the exact 256-byte input saved by the case gate during a
`--socket-rights` run on a dedicated Mac mini. Its SHA-256 is
`900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc`.
It is a version 2 UNIX-socket case with 11 steps and rights mode enabled.

On macOS 27.0.1 (26A434), a single isolated replay of this file on the test
Mac produced the same `Mutex ... unexpectedly owned ... @lock_mtx.c:165`
kernel panic observed during fuzzing. The replayed process was
`odyssey-unixsock` (PID 1417), and the panic occurred 0.653 seconds after it
started. The replay panic report has SHA-256
`9b40fac5664818c5f0f70172dd13fc8f02a2dbbb5315a49a6f9e8f50a5f32ed4`.
The original panic reports are retained outside Git because they may contain
device information.

After syncing this reproducer to the dedicated Mac, replay it only there on
hardware that may safely reboot, with a fresh work directory:

```sh
./build/odyssey-unixsock replay \
  --case reproducers/unixsock-mutex-panic-20261008/input.case \
  --workdir runs/unixsock-mutex-replay-new
```

The gated fuzzing panic and replay panic belong to the same internally
deduplicated kernel panic cluster. The gated run's last completion marker was
for case 96; case 97 was acknowledged, and a different next input survived in
the remote pending file. Transport loss of the case 97 completion marker means
the gated run alone does not identify its exact trigger. The isolated replay
provides one exact-input reproduction. The particular responsible step,
reproduction rate, public duplicate status, and security impact remain under
investigation. This is not labelled as a CVE or a confirmed zero-day.
