# AF_UNIX mutex panic during the 2026-10-09 gated fuzz run

**Classification:** Another report in the existing `af_unix_mutex_lock_mtx_165_26A434` cluster, not a separate vulnerability. This run shows that the gated fuzzer again reached the known kernel assertion. It does not establish which operation caused the panic or that the last recorded case is independently reproducible.

## Run and timing

The dedicated Mac mini ran `odyssey-unixsock` through the SSH case gate with seed `202610091254`, up to 2,000 requested iterations, socket rights enabled, and both `--skip-known-panic` and `--skip-known-spin` enabled. The manifest was created at **2026-10-09 12:53:10.432588 KST** (`2026-10-09T03:53:10.432588+00:00`). It identifies the target as `kaztoray@100.90.14.7`, macOS remote work directory `runs/unixsock-bounty-screen-20261009-1254`, and remote binary SHA-256 `3d192df33cd2a958974736947678ca4a1e5462d65b4ea24be8689b297e72c148`.

The panic report's `Epoch Time.Calendar` is **2026-10-09 12:53:14.871021 KST**. The report header was generated later, at **12:55:17 KST**. The panic names `odyssey-unixsock` PID **1935**, UID **501**, GID **20**, on macOS **27.0.1 (26A434)**, kernel `xnu-13432.1.9~1/RELEASE_ARM64_T8112`, product `Mac14,3`. This run does not add another non-administrator test; the separate `nobody` reproduction is documented in [the original finding](af-unix-local-dos-2026-10-08.md).

## Duplicate analysis

The new panic says `Mutex ... is unexpectedly owned by thread ... @lock_mtx.c:165`, matching the earlier assertion. Its kernel UUID is `95D4D299-EB6D-3F85-8B6D-B9F00605F492`, the same as the previously reviewed reports on this build. For the panicked thread, subtracting the `Kernel text exec base` from all 22 kernel LR addresses and hashing their comma-separated hexadecimal offsets as `scripts/triage-findings.py` does yields:

`b8bcf56b701eeb5044147182b20cd1e32d94b686aff58e24b753c90f6c6ba960`

That hash is **already present** in [`known/internal_findings.json`](../known/internal_findings.json) for this single cluster. The October 8 `nobody` report has the other known hash, `1a1e35f3dd46d8dd0abfcf132d6e67b37ca31554724d45a85831f1aa53f893a7`. Compared directly, 21 of the 22 normalized frames are identical; LR #10 is `0x6a484c` here versus `0x6a48b4` in the `nobody` report. Thus the assertion, kernel identity, and an **exact known stack variant** support internal deduplication. They do not prove the same precise input path or XNU root cause.

## Case-gate evidence and limit

The local append-only journal is 79,876 bytes and parses completely: **194** case records (`C`), **194** local acknowledgment records (`A`), **193** completion records (`D`), no terminal marker (`E`), and no record-digest error. Sequences 1–193 completed. Sequence **194** was recorded and acknowledged locally but has no completion record. An acknowledgment record does not prove the remote process received that acknowledgment or began executing that case. The final case can be a candidate for later controlled analysis, but neither the case nor a particular syscall can be called the confirmed trigger. A delayed effect of a preceding case or cleanup path is not excluded.

The extracted 256-byte sequence-194 case matches the journal payload byte for byte. It has SHA-256 `812a3d3d7cb3ae7a42377034758e09e22b7196c9662e05d1979b113e91756f85`, format version 2, 19 steps, and mode bits `3` (socket rights and socket-send trait). It contains AF_UNIX sends, receives, socket options, close, poll, and shutdown operations; those contents alone do not identify the operation that panicked. A post-reboot remote check reported the run directory absent, so per-case remote result files were not recovered. The local case-gate journal and copied original panic report remain available for review.

## Evidence custody

Raw panic data may contain device information. The evidence copies below are in ignored local `runs/`, outside Git; do not publish them with the repository.

| Artifact | Ignored local path | SHA-256 |
| --- | --- | --- |
| Original new panic report | `runs/unixsock-bounty-screen-20261009-1254-evidence/panic/panic-original.panic` | `0a3d882379f274096bdc38f7dffe1b68edffcbabb092c689681f52bf47c15bce` |
| Durable case journal | `runs/unixsock-bounty-screen-20261009-1254-evidence/cases.journal` | `042949b82a612a57c29fea92b78d11a6a908cff3036f44488b877c93bb59f492` |
| Last uncompleted case | `runs/unixsock-bounty-screen-20261009-1254-evidence/seq-194.case` | `812a3d3d7cb3ae7a42377034758e09e22b7196c9662e05d1979b113e91756f85` |
| Earlier non-administrator panic report | `runs/unixsock-nobody-2026-10-08-xle2x433-evidence/panic-original.panic` | `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb` |
| Post-event screenshot of a derived panic excerpt | `runs/unixsock-bounty-screen-20261009-1254-evidence/panic/new-variant-window-capture.jpg` | `f06241cbde15f12c816953a427977cf6a31672ebbc577eff3c4a9e8a61277567` |

The screenshot shows a text viewer displaying selected fields extracted from the original Mac mini report after reboot. It is not a live crash photograph. The excerpt text is preserved beside the screenshot with SHA-256 `226591c5b72c7bf1d40b5636c33b38504d941ffbfd3a02f79145a8ebefc883aa`; the unmodified `.panic` is authoritative.

## Submission recommendation

Do **not** open a second Apple bounty report for this event. The independently reproduced three-step case and standalone `nobody` PoC remain the stronger evidence for the existing finding. If this new report is attached as an addendum, label it as a **duplicate recurrence under fuzzing**, distinguish panic time from report-generation time, and state explicitly that sequence 194 is only the last uncompleted candidate. The new run does not increase the demonstrated privilege or impact of the original report.
