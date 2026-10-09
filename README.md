# OdysseyFuzzer

**English** · [한국어](README.ko.md) · [日本語](README.ja.md)

OdysseyFuzzer exercises IOKit user clients, public IOSurface APIs, kqueue events, Mach VM calls, Mach port messages, and AF_UNIX socket operations that reach the macOS XNU kernel. The generic fuzzer mutates `IOConnectCallMethod` inputs for a selected service and open type. The IOSurface fuzzer creates surfaces and tests locking, plane access, lookup, individual and bulk property serialization, Mach port sharing, use counts, and purgeable state transitions. The kqueue fuzzer mutates bounded event registration and trigger sequences. The Mach VM fuzzer mutates memory mapping operations on its own task. The experimental Mach port fuzzer mutates messaging and rights on ports created in its own task. The UNIX socket fuzzer mutates local socket pair operations, including descriptor passing. A separate ImageIO fuzzer targets userland image decoding. These fuzzers use return values and observable behavior as black box feedback rather than code coverage.

[BOUNTY.md](BOUNTY.md) explains how results relate to Apple Security Bounty categories and evidence requirements. [RESULTS.md](RESULTS.md) records measurements from the dedicated test Mac. [known/README.md](known/README.md) documents disclosed issue regressions and duplicate handling.

## Build and check

Requires macOS and Xcode Command Line Tools. Run builds, checks, replay, and fuzzing on the dedicated test Mac over SSH, not on the local workstation. On that Mac (macOS 27.0.1, build `26A434`), all 11 targets built and passed self-tests, and 81 Python unit tests passed.

```sh
make test
./build/odyssey-fuzz list --class IOHIDSystem
./build/odyssey-fuzz scan --class IOHIDSystem --type-max 4
```

`list` prints matching registry services. `scan` prints combinations that can be opened, from type 0 through the requested maximum, as `class<TAB>open type<TAB>registry name`. Scanning opens user clients, so run it on a test Mac.

## Fuzzing

Start with a combination found by `scan`. For example:

```sh
./build/odyssey-fuzz fuzz \
  --class IOHIDSystem --name IOHIDSystem --type 1 \
  --duration 3600 --workers 2 \
  --selector-max 256 --max-bytes 1024 --max-scalars 8 \
  --workdir runs/IOHIDSystem-1
```

The default duration is 60 seconds with one worker. `--iterations` limits the number of calls. Larger selector and input limits broaden the search but also increase invalid calls. Start with a short run and adjust based on the feedback observed.

The fuzzer saves inputs in `workdir/corpus/*.case` and loads them on the next run. Each case also stores the return code and response sizes observed when it was found. Older corpus formats remain readable. Each worker writes its most recent input to `pending-N.case`. The default `--checkpoint-every 1` synchronizes the file before every call to improve the chance of retaining the input immediately before a kernel panic. Values such as 64 or 256 increase throughput, but a panic may lose the latest input. Replay a saved case with:

```sh
./build/odyssey-fuzz replay --class IOHIDSystem --type 1 \
  --case runs/IOHIDSystem-1/pending-0.case
```

`pending-N.case` remains after a normal exit. It does not prove that a panic occurred. Correlate it with the panic report, time, and repeated reproduction.

Use the structured IOSurface fuzzer to exercise its API paths. Explicit allocation size and conservatively estimated row, plane, and offset sizes are bounded to 1 MiB per input. Actual IOSurface allocations may add system alignment and internal metadata.

```sh
./build/odyssey-surface fuzz --duration 3600 --workdir runs/IOSurface-structured
./build/odyssey-surface replay --case runs/IOSurface-structured/pending-surface-0.case
```

Run multiple processes with `python3 scripts/surface-campaign.py --workers 2 --duration 300`. Workers keep separate pending inputs and share a corpus directory. At startup, older IOSurface cases that satisfy current size limits are replayed once to record whether they created a surface. Cases that succeeded are then selected more often for mutation. Older cases that exceed the new limits stay on disk but are skipped.

Corpus seeds receive one, two, or four bounded structural mutations before execution. When races are enabled, some cases retain their saved race mode. The fuzzer checks whether an IOSurface base address belongs to writable process memory before touching it; `seeds/iosurface-unmapped-base.case` preserves an input that previously crashed the fuzzer itself. Give each campaign a new work directory. The runner records durable start and end markers and rejects reused run directories so earlier pending inputs and report time windows remain available. Pending write failures now return an error, and a full 50,000-case corpus ends a run with status 2 instead of silently discarding new observations.

Both `odyssey-surface fuzz` and `surface-campaign.py` accept `--race-percent 0-100`; the campaign runner passes it to each worker. The default is `0`, which leaves concurrent operations disabled. With `25`, roughly one quarter of generated cases request two threads to operate on the same successfully created surface. The three modes concurrently set, copy, and remove a property; increment, inspect, and decrement its use count; or create a Mach port, look up the surface, and deallocate the port. The selected mode is saved in the case, so `replay` runs it again, although thread timing can differ. A requested race may not complete if surface creation fails.

```sh
python3 scripts/surface-campaign.py --workers 2 --duration 300 \
  --race-percent 25 --workdir runs/IOSurface-race
./build/odyssey-surface replay --case runs/IOSurface-race/pending-surface-0.case
```

To resume IOSurface fuzzing, use the latest `seeds/iosurface-race-safe-2026-10-08.tar.gz` snapshot. Its 17,410 cases passed structural validation and include concurrent-operation inputs. A read-only audit found zero duplicate nonzero feedback keys and zero filename conflicts; this describes corpus quality, not a vulnerability. The earlier 13,298-case race snapshot and 3,696-case baseline remain available. The importer checks the versioned archive against the SHA-256 manifest, rejects repeated archive member names, skips identical existing files, and refuses conflicting files.

```sh
python3 scripts/import-corpus.py --archive seeds/iosurface-race-safe-2026-10-08.tar.gz \
  --workdir runs/IOSurface-structured
```

Audit a corpus directory or snapshot without changing its cases. The report counts invalid cases, repeated feedback keys, identical files, and saved concurrent modes; counts alone do not establish a vulnerability.

```sh
python3 scripts/audit-corpus.py runs/IOSurface-structured/corpus \
  --archive seeds/iosurface-race-safe-2026-10-08.tar.gz
```

The separate kqueue fuzzer explores event registration, changes, triggers, and delivery using its own socket pair, temporary file, and user events. It creates a socket pair or temporary file only when a case needs that resource. It limits each sequence to 24 steps and polls without waiting. It saves only new observable behavior features. Each run needs a fresh work directory; import a snapshot or copy the previous `corpus/` into it to continue learning. A saved `pending-kqueue-<PID>.case` can be replayed with `./build/odyssey-kqueue replay --case PATH --workdir DIR`. Replay prints `match=yes|no|unavailable`; a mismatch exits with status 3. Treat an event or error return as an observation, not a vulnerability.

```sh
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-first
```

The latest preserved kqueue snapshot contains 6,213 distinct feedback cases from the dedicated test Mac after a 300-second run. A later 120-second run with lazy resource creation added two cases, bringing its working corpus to 6,215; that later corpus is not the snapshot below. The earlier 5,929-case and 4,267-case snapshots remain available. The importer validates the archive digest, case format, filenames, and duplicate feedback before writing; repeated imports skip identical cases. Use a new work directory for the next run.

```sh
python3 scripts/kqueue-corpus.py import --archive seeds/kqueue-long-2026-10-08.tar.gz \
  --expected-sha256 b75cc5897e577bef474f2f750df981536fb06e5cfe1605ed10eac75c9c5578b0 \
  --workdir runs/kqueue-next
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-next
```

The AF_UNIX socket fuzzer uses bounded, nonblocking stream and datagram socket pairs. Its cases combine `sendmsg`/`recvmsg` with `SCM_RIGHTS` descriptor passing, socket options, shutdown and close, pair recreation, and zero-timeout `poll`. Each case is 256 bytes with at most 24 steps. It binds no socket path or network peer. It saves the most recent input as `pending-unixsock-<PID>.case` before execution and retains cases with new observable features. Use a fresh work directory for each fuzz run. Replay prints whether recorded feedback is valid and matches the current result; a mismatch exits with status 3, while a pending case without feedback reports `unavailable`. It rejects nonregular and symbolic-link case files.

When new v2 cases send `SCM_RIGHTS`, they pass `/dev/null` file descriptors by default. Add `--socket-rights` to allow at most one live socket endpoint in `SCM_RIGHTS` across a generated case. The case records this choice, so replay uses the saved mode. Existing v1 cases retain their original replay behavior. Before FD cleanup changes, a default v2 run stopped at case 669 with `EMFILE`; its pending case replayed successfully. After the changes, the same seed completed 1,000 default cases at 2,652.5/s and 1,000 `--socket-rights` cases at 2,638.5/s. Each run reported `fd_recovered_total=400` and `fd_recovery_cases=256`, with no new panic report.

New `--socket-rights` cases use v2 reserved mode 3. It retains the endpoint-rights allowance after a failed `sendmsg` and records a distinct feedback bit when `sendmsg` accepts a live endpoint right; that bit does not prove receipt. Existing v2 reserved mode 1 cases keep their prior replay behavior, input hashes, and feedback. The corpus importer accepts both modes. The throughput numbers above predate mode 3 and should not be treated as its benchmark.

```sh
./build/odyssey-unixsock fuzz --duration 60 --workdir runs/unixsock-first
./build/odyssey-unixsock fuzz --duration 60 --socket-rights --workdir runs/unixsock-rights
./build/odyssey-unixsock replay --case PATH --workdir runs/unixsock-replay
```

To resume from a saved UNIX socket corpus archive, `scripts/unixsock-corpus.py` validates 256-byte cases, names, feedback, and conflicts before importing into `workdir/corpus/`. Its `--expected-sha256` option checks a known archive digest. The [mode 3 smoke corpus](seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz) contains 28 cases from a 32-case run on the dedicated Mac (SHA-256 `dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362`); no duplicate feedback was dropped. A remote import into a fresh work directory accepted all 28. Use a new work directory for each subsequent run. These are reusable observations, not evidence that the cases are safe or vulnerable.

```sh
python3 scripts/unixsock-corpus.py import \
  --archive seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz \
  --workdir runs/unixsock-next \
  --expected-sha256 dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362
```

The Mac became unresponsive during or immediately after an earlier planned 1,000-case UNIX socket smoke attempt; whether it completed is unknown. Its original input is unavailable, so that attempt and a separately found older panic report cannot be linked to a specific case or claimed as a reproduced vulnerability.

Three reports record an `odyssey-unixsock` kernel panic on 2026-10-08 at 13:24:19, 19:06:53, and 19:13:55 KST. The latter two occurred during separate `--socket-rights` runs started with seed `20261008195959` and a 20,000-case limit; neither run is known to have completed. All three reports have the same kernel UUID and `lock_mtx.c:165` mutex panic. Of 22 complete slide-normalized kernel return-address frames, the first and third reports match in all 22, and the second matches in 21. We group them as one investigation finding while retaining each original report. The exact inputs for these first three panics were lost after reboot, including in the repeat run despite synchronizing the run directory. Later gated runs and a single-case replay are described below. No public CVE match has been confirmed; the published `CVE-2024-27815` reproducer uses `bind()` and a zero-length write, which this fuzzer does not use. See [RESULTS.md](RESULTS.md).

For panic investigations, an opt-in case gate can preserve each exact input outside the test Mac before the Mac executes it. Start an authenticated SSH multiplexed connection first. Run the following receiver on the local PC; only the fuzzer launched through SSH performs tests, on the dedicated Mac. Use fresh local evidence and remote work directories. The local append-only journal records each 256-byte case and completion marker. By default, it calls `os.fsync` on each case record before acknowledging execution; acknowledgment and completion records are synchronized with the next case or at shutdown. In gate mode, the Mac updates its pending file without synchronizing it per case; the local journal is synchronized before execution. On macOS, `--full-sync` requests `F_FULLFSYNC` for each case record before acknowledgment. The receiver stops if it receives no remote frame for 120 seconds by default; `--idle-timeout` changes that limit. Each case still requires an SSH round trip and a local disk sync.

```sh
SSH_CONTROL_SOCKET=/path/to/established-ssh-control.sock
python3 scripts/remote-case-gate.py run \
  --host USER@TEST_MAC --ssh-control-socket "$SSH_CONTROL_SOCKET" \
  --workdir runs/unixsock-gated-001 --seed 20261008195959 \
  --iterations 20000 --socket-rights \
  --evidence-dir runs/local-unixsock-gated-001
python3 scripts/remote-case-gate.py inspect \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10
python3 scripts/remote-case-gate.py extract \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10 \
  --output-dir runs/local-unixsock-candidates-001
```

The first remote gate smoke test completed 32 `--socket-rights` cases with seed `20261008195959`; all 32 inputs and completions appeared in the local journal, and the remote fuzzer reported 28 new feedback cases. The initial implementation used three `F_FULLFSYNC` calls per case and took 17,797 ms, about 1.8 cases/s. Throughput of the current default sync mode has not yet been measured in a completed run. Feedback cases do not establish a vulnerability.

A later gated run, limited to 100 cases with the same seed and `--socket-rights`, encountered a fourth panic at 20:20:20 KST. The local journal preserved 97 case and acknowledgment records but only 96 completion records. Case 97 had no completion marker; the surviving remote `pending` file contained a different, apparently next case that had not passed the gate. The exact case 97 has SHA-256 `900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc`; the copy on the dedicated Mac matched this hash. Direct replays of that case in fresh work directories produced the fifth and sixth panics at 20:25:14.653 and 20:29:31.822 KST. The sixth report has SHA-256 `1f0414e87674a3f85666e797378667f43a2ccb9bc18f3467116d570cf3dec88d`; all 19 compared slide-normalized kernel frames match the first replay. These are two isolated exact-input reproductions, still too few to establish a reproduction rate. The gated run's 97/96 records over 53.2 seconds are partial progress, not a completed-run throughput result.

Three smaller variants also produced the same panic when replayed individually on the dedicated Mac. The first retained the original case's first eight steps ([case file](reproducers/unixsock-mutex-panic-20261008/prefix-8-steps.case), SHA-256 `7c035cbab3483097445eade7706608cda5f2a13261b75bb668e1d168286e8b06`) and panicked at 20:50:07.835 KST. The second retained original steps 0, 2, 5, 6, and 7 ([five-step case](reproducers/unixsock-mutex-panic-20261008/minimized-5-steps.case), SHA-256 `c1b38a4546063478772329b2d2316b41ff5ade6762ff7f86ce55c0a8db079f25`) and panicked at 20:54:14.306 KST. Their reports share the kernel UUID and all 22 compared slide-normalized kernel frames.

A [four-step case](reproducers/unixsock-mutex-panic-20261008/minimized-4-steps.case) retaining steps 0, 2, 6, and 7 (SHA-256 `b44cf751864f30b8731ca013d9b653ffb6ad065b0dcbe40d0a3392613d595ce1`) caused the same panic twice, at 20:59:38.340 and 21:04:14.372999 KST. The second run followed a clean boot with no preceding candidate. Its report SHA-256 is `9bd5a187b89c2d6b648b792175887a97d1130f35f396707391b7318914bbacb5`; the kernel UUID and assertion match, and all 22 compared slide-normalized LR frames match the first four-step report. A two-step case retaining steps 0 and 2 returned normally once with feedback `723e2606cee132f4`; one normal result does not show that it can never panic. Two positive four-step replays are too few to establish a reproduction rate.

A [three-step case](reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case) retaining steps 0, 2, and 6 (SHA-256 `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39`) caused the same panic at 21:09:10.760355 KST. Its report SHA-256 is `79ec74920a6c1389222d775a843d4e395583c465ad05224978f416ee15ee085a`; its 22 slide-normalized LR frames match the earlier 19:06:53 KST report, with one frame offset by `0x68` from the canonical nine-report variant. A clean-boot replay of the same exact input, with no preceding candidate on that boot, caused another panic at 21:18:31.467596 KST. The second report, generated at 21:39:10 KST, has SHA-256 `45c820e281af5219768c4f3e573856f47cf0093493d3d7363dd2ee041f5b0aec`. Its first 22 slide-normalized LR frames match canonical report 10 and differ by one `0x68` frame from the first three-step report. Another three-step case retaining steps 0, 2, and 7 returned normally once with feedback `8448f611af1e7b0e`; one normal result does not rule out a panic. Two positive three-step replays are too few to establish a reproduction rate.

An independent [standalone C reproducer](reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c) caused the same panic on the dedicated Mac at 21:56:08.772408 KST, without the fuzzer framework. Its source SHA-256 is `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa`; the tested binary SHA-256 is `10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1`. The first standalone panic report SHA-256 is `85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f`; its 22 slide-normalized LR frames match report 12. A separate run of the same binary as `nobody` caused another panic at **22:21:00.417981 KST** on macOS 27.0.1 build `26A434`, with SIP enabled in the preflight check. The new report (SHA-256 `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`) records PID 1626 with UID/GID `4294967294` (`nobody`) and parent `sudo`; its first 22 normalized frames match the previous standalone report. The Mac rebooted, confirming local system-wide availability impact from a non-administrator process on this build. Fifteen reviewed reports form **one** internal duplicate cluster, not fifteen vulnerabilities. Root cause, impact beyond denial of service, bounty eligibility, public-issue matching, and novelty remain unconfirmed. See the [private security assessment](reports/af-unix-local-dos-2026-10-08.md) and [reproducer record](reproducers/unixsock-mutex-panic-20261008/README.md).

A separate AF_UNIX `recvmsg` availability defect was reproduced on the dedicated Mac running macOS 27.0.1 (`26A434`). The exact 21-step case, a [reduced three-step case](reproducers/unixsock-recvmsg-spin-20261008/README.md), and an independent [C reproducer](reproducers/unixsock-recvmsg-spin-20261008/standalone-candidate.c) run as non-administrator `nobody` (UID/GID `-2`) each sustained a near 100% one-core spin. The first `nobody` run persisted after a root kill attempt whose return status was not captured. In a bounded second run, root `os.kill(SIGKILL)` returned success, yet the same process remained at 99.8–100.0% CPU 10 and 30 seconds later. A separate root `/usr/bin/true` probe completed all 20 baseline and 60 active iterations without a measured slowdown; a trigger-caused system-wide outage was not demonstrated. The watchdog panic occurred during intentional recovery reboot, separate from a direct trigger panic and the mutex-panic cluster. The three-step case SHA-256 is `24ccf6d0d8a80d73680b507d2fb2571f3f19e0198bd87931c6ffeba09c7d3f74`; the tested C source and binary hashes are `1422dd77751914d30bd2a054b3d90aae956d35d3e702c90d784274751767037d` and `77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576`. Exact XNU cause, public-issue overlap, novelty, and bounty eligibility remain unknown. See the [private finding assessment](reports/af-unix-recvmsg-spin-candidate-2026-10-08.md).

For later AF_UNIX fuzz runs, opt-in `--skip-known-spin` screens one internal input shape before corpus replay and before newly generated cases execute: a v2 file-rights zero-byte controlled send, a zero-byte non-PEEK receive on its peer, then a positive-length PEEK receive on that peer. `skipped_known_spin` counts screened corpus and generated cases, while `--iterations` still counts executed cases; `attempts` counts all generated candidates. The run stops with status 2 after 4,096 consecutive generated skips. A shape match is not proof of the same root cause, and different inputs can still hang. Single-case `replay` remains available for controlled regression. Add `--skip-known-spin` to `remote-case-gate.py run` to pass this option to the remote fuzzer; the example above uses `--socket-rights`, which does not match the screened file-rights mode.

Opt-in `--skip-known-panic` screens a sequence seen in AF_UNIX mutex-panic inputs before corpus replay and generated-case execution: a v2 stream-socket case attempts an `SCM_RIGHTS` send containing its own sending endpoint, closes that endpoint, then calls `shutdown` in any direction on its live peer without recreating the pair. The payload may be empty. The confirmed three-step reproducer uses a nonempty send and `SHUT_RDWR`; a later 19-step gated input associated with the same internal panic cluster contains a zero-byte self-right send, sender close, and peer `SHUT_RD`, but its exact trigger step is unproven. Both stored and newly generated socket-rights modes are screened. `skipped_known_panic` counts these skips separately; `--iterations` still counts executed cases, and the 4,096 consecutive-skip limit is shared with `--skip-known-spin` when both are enabled. This static screen can omit cases that would not panic and may miss other panic shapes. Single-case `replay` remains unrestricted. `remote-case-gate.py run --skip-known-panic` forwards the option to the test Mac.

If the SSH session ends during a panic, inspect the journal after reconnecting. An acknowledged case is a candidate, not a proven trigger; inspect the last incomplete case and preceding completed cases because a panic may occur after an operation returns. Replay extracted cases only on the dedicated Mac in fresh work directories. Optional `--remote-binary-sha256` and `--remote-commit` are operator-supplied manifest metadata; the receiver does not attest the remote binary or Git state.

The experimental Mach port fuzzer exercises a state machine using receive and send rights allocated in its own task. Its steps allocate, insert, deallocate, destroy, and recreate rights; send and receive bounded inline, out-of-line (OOL) memory, or port descriptor messages; set queue limits; and query reference counts. Add `--ool-ports` to a fuzz run to generate OOL port-array messages with at most two task-owned names. This mode has its own opt-in self-test (`selftest --ool-ports`); if the target rejects the array, the test reports that its send and receive path remains unvalidated. Replay follows the mode saved in a case. It uses up to eight port slots and a 256-byte case with at most 24 steps. Send and receive calls have zero timeout, and each case cleans up its ports. It does not address ports in another task. On the dedicated Mac, the build and self-tests passed; 1,000 default cases and 1,000 OOL-port cases completed with no new panic report.

Use a fresh work directory for each run. The fuzzer writes `pending-machport-<PID>.case` before executing a case and retains cases with new observable features in `workdir/corpus/`. `--checkpoint-every 1` (the default) synchronizes that pending file before every case; larger values such as 64 or 256 may improve throughput but can lose the last input if a panic interrupts the run. Replay compares stored and new feedback and prints whether they match; a pending case without recorded feedback reports `match=unavailable`.

Mach port corpus selection now tracks individual result bits and selected pairs of co-occurring result bits instead of hashing entire aggregate masks. This bounds feedback growth caused by harmless combinations of observed results. The seed corpus is read only; the fuzzer loads representative cases into memory and saves new cases in the fresh work directory. These features describe user-visible results, not kernel code coverage or distinct vulnerabilities.

```sh
./build/odyssey-machport fuzz --duration 60 --workdir runs/machport-first
./build/odyssey-machport fuzz --duration 60 --checkpoint-every 64 \
  --seed-corpus runs/machport-first/corpus --workdir runs/machport-next
./build/odyssey-machport fuzz --duration 60 --ool-ports \
  --workdir runs/machport-ool-ports
./build/odyssey-machport replay --case PATH --workdir runs/machport-replay
```

To resume from a saved snapshot, import it into a new work directory with `scripts/machport-corpus.py`, then pass that directory's `corpus/` as the read-only `--seed-corpus` for the next run. The importer validates both legacy v1 and new v2 256-byte cases, filenames, feedback, and conflicts; `--expected-sha256` can verify a known archive digest. Existing v1 cases retain their original replay behavior and hashes. Export a snapshot with `python3 scripts/machport-corpus.py export --corpus DIR --output ARCHIVE.tar.gz`. No Mach port snapshot is supplied yet.

```sh
python3 scripts/machport-corpus.py import --archive ARCHIVE.tar.gz \
  --workdir runs/machport-seeds
./build/odyssey-machport fuzz --duration 60 \
  --seed-corpus runs/machport-seeds/corpus --workdir runs/machport-from-archive
```

The Mach VM fuzzer explores state transitions on anonymous memory in its own task with `mach_vm_allocate`, `mach_vm_protect`, `mach_vm_inherit`, `mach_vm_remap`, `mach_vm_region`, and `mach_vm_deallocate`. A case has at most 24 steps, eight mapping slots, and 256 pages across active mappings. It saves the most recent input to disk before each execution. Each fuzz run needs a fresh work directory. Replay a saved `pending-machvm-<PID>.case` or a corpus case with a separate work directory. Saved behavior feedback does not establish a vulnerability.

```sh
./build/odyssey-machvm fuzz --duration 60 --workdir runs/machvm-first
./build/odyssey-machvm replay --case PATH --workdir DIR
```

To continue with earlier Mach VM cases, `scripts/machvm-corpus.py` validates v1 and v2 cases (256 bytes each), filenames, and duplicate feedback, and supports deterministic import and export. Import the preserved v1 snapshot, then give v2 its corpus as a read-only mutation source with `--seed-corpus`. V2 scans the 32,768 files but retains only representatives of new observable features as seeds in memory; its new results go into the fresh work directory. To create another snapshot, use `python3 scripts/machvm-corpus.py export --corpus DIR --output FILE`.

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v1-limit-2026-10-08.tar.gz \
  --expected-sha256 f309c5e1a74b47bc70a3cc1e48a416c9c9e45ede3e85ef6c2555c5bea59229ef \
  --workdir runs/machvm-v1-seeds
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-next
```

The v2 run added 527 distinct behavior cases in `seeds/machvm-v2-seeded-2026-10-08.tar.gz`. To continue learning, import this smaller snapshot into a new work directory and keep the v1 corpus in the separate read-only `--seed-corpus` directory. The loader filters overlapping features; it does not need all 32,768 v1 files in memory. The test run had no kernel panic or validated vulnerability.

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v2-seeded-2026-10-08.tar.gz \
  --expected-sha256 c12161829499a32b3355f4291857beae74050f1b5452df25503a5f4b9515b8b7 \
  --workdir runs/machvm-followup
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-followup
```

Use the campaign runner to rotate across clients. It maintains a shared corpus for each target under that target's `corpus/` directory and puts each cycle's marker, pending input, and log in a new `runs/cycle-*` directory. The IOKit binary also accepts `--corpus-dir` when run directly. `--cycles 0` runs until stopped. The default target file contains Apple IOKit entry points observed on the dedicated test Mac.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv --per-target-seconds 60 \
  --workers 2 --cycles 1
```

`AppleM2ScalerCSCDriver` was added to the default targets only after an empty-input call to selector 11 returned success on that Mac. This result does not establish a vulnerability or show which kernel path was exercised.

The generic IOKit fuzzer also accepts `--success-bias 0-100` (default `0`). When it mutates a corpus case, a nonzero value gives that percentage of seed selections to saved cases that were observed returning `KERN_SUCCESS` and fit the current input limits. If none qualify, it uses the ordinary corpus selection. This is an optional way to revisit observed successful inputs; neither a success nor an error return is evidence of a vulnerability.

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --selector-file targets/scaler-selectors.txt \
  --success-bias 50 --duration 300 --workdir runs/AppleM2ScalerCSCDriver-0
```

### Output content feedback

The generic IOKit fuzzer can opt in to output content feedback for one selector with `--output-feedback-selector N` (where `N` is below `--selector-max`), or for all configured selectors with `--output-feedback-all`. These choices are mutually exclusive. For successful calls with output, it hashes the initialized scalar values and up to `--output-feedback-bytes` returned bytes (default 1024). It confirms a new output against the same input on two fresh user-client connections before saving a separate `corpus/c<hash>.case`. `--output-feedback-limit` caps new output cases globally (default 512), and `--output-feedback-probes` caps confirmation attempts globally (default 4096); either mode is required for these tuning options. All-selector mode also allows at most 128 confirmation probes and 32 retained output cases per selector, including cases loaded from the corpus. Confirmation calls can reduce raw throughput.

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --output-feedback-selector 11 \
  --output-feedback-bytes 1024 --output-feedback-limit 512 \
  --output-feedback-probes 4096 --duration 60 \
  --workdir runs/AppleM2ScalerCSCDriver-output
```

The option built and passed self-tests on the dedicated Mac. One saved output case replayed with matching feedback there. A distinct or confirmed output is an observation, not evidence of a vulnerability.

For all-selector feedback in a campaign, add `--output-feedback-all` to `scripts/campaign.py`; it forwards the option to every target run. This mode does not force any one selector in the input scheduler. Its summary reports `output_mode=all`, the numbers of probed selectors and selectors represented in the output corpus, and both per-selector limits.

### Adaptive selector scheduling

Add `--adaptive-selectors` to the generic IOKit fuzzer to spend more calls on selectors that have produced successful calls or new status or confirmed output feedback. It reads existing corpus results at startup and updates bounded per-selector statistics as it runs. Every fifth final input from each worker selects uniformly across the full configured selector range, so selectors outside a supplied selector file remain in the search. The default selection behavior is unchanged when the flag is absent. The flag is also accepted by `scripts/campaign.py` and forwarded to each target run. The build and self-tests passed on the dedicated Mac; a controlled performance comparison has not been done.

With `--adaptive-selectors` off, each worker also uses a 64-slot exact-key cache for status feedback already recorded in the shared corpus. Cache hits avoid the shared corpus lock and appear as `status_cache_hits` in the summary. No throughput gain has been measured for this change.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --workers 2 --cycles 1 --adaptive-selectors
```

The separate `--adaptive-targets` campaign option uses the last four completed runs per target to rank recent new feedback per second. With at least five targets and useful history, at least one quarter of each cycle's slots explore targets in rotating order; the remaining slots favor recent feedback. If history is absent, it runs every target once. Each run records its scheduling decision in `selection.json`. This heuristic is based on black box feedback, not kernel coverage, and has no measured throughput or discovery gain yet.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --cycles 2 --adaptive-targets --output-feedback-all
```

Without adaptive scheduling, pass newline separated selector numbers in `--selector-file` to spend 90% of calls on those selectors while still exploring the full range. Input sizes favor common structure lengths. `profile --class CLASS --type N --selector-max 64` records empty-input results for one service and prints each selector before calling it. A return-code difference alone is not a validated security issue.

To isolate a selector that may hang, run each call in its own process. The sweep stops and records the selector and PID if a timed-out process cannot be killed.

```sh
python3 scripts/profile-sweep.py --class IOHIDSystem --name IOHIDSystem \
  --type 1 --start 0 --end 64 --timeout 2 --output runs/iohid-profile.tsv
```

The [macOS 26A434 profile snapshot](profiles/macos-26A434/README.md) stores isolated selector results from the dedicated Mac. Summarize the TSV files to group unsupported calls, bad arguments, distinct return codes, and inconclusive outcomes for manual review. The summary does not confirm selector validity or a security issue.

```sh
python3 scripts/summarize-profiles.py profiles/macos-26A434/profile-*.tsv
```

### ImageIO userland decoding

`odyssey-imageio` mutates image bytes and exercises ImageIO source creation, properties, thumbnails, and bounded drawing in the fuzzer process. Mode 3 directly creates and draws a full image when its declared dimensions are at most 256 × 256 and 65,536 pixels; it checks the returned image dimensions again before drawing. Each built-in format and external seed file has both a thumbnail and a full-image seed. Built-in seeds cover PNG, TIFF, GIF, and JPEG; HEIC is attempted when the host can encode it. Supply additional regular image files of 1–16,384 bytes with repeatable `--seed-file FILE` options. Mode 3 uses the existing case format, and saved modes 0–2 retain their feedback and replay behavior. This is a userland parser target; an ImageIO process crash is distinct from a kernel panic.

```sh
./build/odyssey-imageio fuzz --duration 60 --workdir runs/imageio-001
./build/odyssey-imageio replay \
  --case runs/imageio-001/pending-imageio-PID.case \
  --workdir runs/imageio-replay-001
python3 scripts/collect-userland-crashes.py runs/imageio-001
python3 scripts/triage-userland.py runs --list
```

Replace `PID` with the name actually written in the run directory. Each saved case contains its image bytes, so replay does not need the original seed file. Replay reports `expected_feedback` and `match=yes|no` for a corpus case; a pending case without recorded feedback reports `match=not_recorded`. Use a fresh work directory for each fuzz or replay run; replay chooses a unique directory if none is supplied. Copy a prior corpus into a new fuzz directory to continue from it. At startup, saved image cases are decoded again on the current OS before their feedback is used. The in-memory mutation corpus stays bounded at 2,048 cases while fuzzing continues; the summary reports tracked feedback and any table saturation. Before each decode, the pending case is written, and `--checkpoint-every 1` synchronizes it by default. A larger interval may increase throughput but can lose the last input in a crash. The collector copies matching `odyssey-imageio` `.crash` or `.ips` reports and pending cases from the run's time window into `userland-crashes/reports/` and `userland-crashes/inputs/`, with immutable manifests under `userland-crashes/collections/`. The triage tool groups reports by a supported exception and three stable stack frames, falling back to exact report identity, and retains separate run observations. An incomplete collection produces a nonzero triage exit while preserving copied reports. A pending input and a report in the same time window do not prove that input caused the crash.

## Collect panic reports

After a reboot, collect reports on the test Mac before starting the next fuzzing run:

```sh
python3 scripts/collect-panics.py runs/IOHIDSystem-1
```

The collector copies `.panic` reports, selected kernel named `.ips` reports, and pending inputs from that run into its `panics/` directory. Each collection has an immutable manifest under `panics/collections/`; `panics/manifest.json` remains a latest-result copy for older tools. The start and end markers bound the report time window when both are present. A missing end marker leaves the run association uncertain. Exact report duplicates use SHA-256, while triage records each run in which a report was seen. A manifest with no panic report has status `no_panic_report` only when collection was complete. Collection errors set `incomplete_collection` and make both collection and triage exit nonzero while preserving copied evidence. Keep the original if your macOS version uses another report format.

Run `python3 scripts/triage-findings.py runs --list` to see grouped findings, or omit `--list` to show only groups not seen before. Previously processed reports are not counted again. When a report lacks enough detail for reliable grouping, only identical original reports are merged.

## Previously disclosed issue regressions

The catalog in `known/known_issues.json` lists four publicly disclosed paths: an IOSurface concurrent call path (`CVE-2024-44285`), an AF_UNIX datagram path (`CVE-2024-27815`), an AppleKeyStore connection lifetime race (`CVE-2026-20637`), and an AIO/kqueue saved-data information disclosure path (`CVE-2026-84530`). [Apple lists the last issue in the macOS Tahoe 26.7 security update](https://support.apple.com/en-us/149042). `build/known-84530` runs for at most five seconds and prints redacted `candidate|not_observed|unavailable` observations; a candidate is unverified. These bounded probes are not a complete collection of known vulnerabilities. Their current binaries passed build and self-tests on the dedicated Mac. A bounded batch run on macOS 27.0.1 exercised the IOSurface public path; the other three paths were skipped because the verified environment did not match or was not documented.

The bounded batch in `runs/validation-known-batch.k7Q2C0` made 200,000 calls to the public `CVE-2024-44285` path in 271 ms. All returned success, no new panic report was collected, and the status was `not_reproduced_in_this_run`. The other three paths were `skipped_outside_verified_environment`. A successful return does not reproduce a vulnerability.

```sh
make test
python3 scripts/known-regression.py list
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001
python3 scripts/known-regression.py run --id CVE-2024-44285 \
  --duration 5 --iterations 5000000
```

If a batch is interrupted, resume it with the same options:

```sh
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001 --resume
```

`run-all` checks a case's documented architecture and OS range when one exists, skips cases outside it, and writes `summary.json` plus a separate evidence directory and `result.json` for each executed case. Resume preserves the interrupted case as unverified evidence instead of replaying it. The AF_UNIX public reproducer was verified only on x86_64 Sonoma 14.2–14.4, and the AppleKeyStore public test range is arm64 macOS 26.1–26.2; the arm64 macOS 27.0.1 Mac skipped both in this batch. The [public macOS AIO/kqueue source](https://github.com/vschko/CaseStudies/blob/main/CVE-2026-84530/poc-macos.c) states no verified Mac build or architecture, so the batch skips this redacted oracle. A deliberate single-case attempt requires `--allow-outside-verified-environment`.

`not_reproduced_in_this_run` means no panic report was observed in that run. A report produces `unverified_panic_candidate`; the test path and a report alone do not establish a CVE match or a post-fix regression. For the AIO/kqueue probe, redacted `candidate`, `unavailable`, and `not_observed` map to `unverified_disclosure_candidate`, `oracle_unavailable`, and `not_reproduced_in_this_run` when no panic report is present. None establishes a CVE match. Triage assigns a disclosed CVE only when a reviewed exact panic signature in the catalog matches and the report has a bounded run window. There are no such reviewed signatures in the catalog yet. Generic faults are deduplicated by exact report content; distinctive panic messages require matching kernel extension context before nonidentical reports are grouped. Review the full report, OS version, and reproducer before any vulnerability claim. The batch completed on the dedicated Mac; the AF_UNIX, AppleKeyStore, and AIO/kqueue probes were skipped and have not been executed there.

## Remote smoke test

This script copies the source, scripts, tests, catalog, targets, and seeds to a test Mac. It builds every target, runs the C selftests and Python unit tests, checks that the disclosed-issue catalog loads, scans one IOKit service, then runs bounded IOKit and ImageIO smoke tests. Each fuzz run gets a fresh evidence directory. With SSH password authentication, the first connection asks for the password and reuses that connection for the remaining steps.

```sh
./scripts/remote-smoke.sh USER@TEST_MAC IOHIDSystem 1
```

It uses `~/OdysseyFuzzer` on the test Mac. Do not paste passwords or private keys into chat.

## Current scope

The fuzzer covers synchronous IOKit user-client calls, public IOSurface APIs, selected kqueue event filters, bounded Mach VM calls and Mach port messaging on its own task, and bounded AF_UNIX socket pair operations. It does not cover arbitrary Mach messages or other tasks' ports, other BSD system calls, every driver's valid state transitions, or kernel code coverage instrumentation. It cannot guarantee discoveries or coverage. More feedback does not by itself mean a security vulnerability. Preserve and analyze the reproducer and report for any panic.
