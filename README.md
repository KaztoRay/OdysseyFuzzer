# OdysseyFuzzer

**English** · [한국어](README.ko.md) · [日本語](README.ja.md)

OdysseyFuzzer exercises IOKit user clients, public IOSurface APIs, and kqueue events that reach the macOS XNU kernel. The generic fuzzer mutates `IOConnectCallMethod` inputs for a selected service and open type. The IOSurface fuzzer creates surfaces and tests locking, plane access, lookup, individual and bulk property serialization, Mach port sharing, use counts, and purgeable state transitions. The kqueue fuzzer mutates bounded event registration and trigger sequences. They use return values and observable behavior as black box feedback rather than kernel code coverage.

[BOUNTY.md](BOUNTY.md) explains how results relate to Apple Security Bounty categories and evidence requirements. [RESULTS.md](RESULTS.md) records measurements from the dedicated test Mac. [known/README.md](known/README.md) documents disclosed issue regressions and duplicate handling.

## Build and check

Requires macOS and Xcode Command Line Tools.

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

Corpus seeds receive one, two, or four bounded structural mutations before execution. When races are enabled, some cases retain their saved race mode. The fuzzer checks whether an IOSurface base address belongs to writable process memory before touching it; `seeds/iosurface-unmapped-base.case` preserves an input that previously crashed the fuzzer itself. Give each campaign a new work directory. The runner records durable start and end markers and rejects reused run directories so earlier pending inputs and report time windows remain available.

Both `odyssey-surface fuzz` and `surface-campaign.py` accept `--race-percent 0-100`; the campaign runner passes it to each worker. The default is `0`, which leaves concurrent operations disabled. With `25`, roughly one quarter of generated cases request two threads to operate on the same successfully created surface. The three modes concurrently set, copy, and remove a property; increment, inspect, and decrement its use count; or create a Mach port, look up the surface, and deallocate the port. The selected mode is saved in the case, so `replay` runs it again, although thread timing can differ. A requested race may not complete if surface creation fails.

```sh
python3 scripts/surface-campaign.py --workers 2 --duration 300 \
  --race-percent 25 --workdir runs/IOSurface-race
./build/odyssey-surface replay --case runs/IOSurface-race/pending-surface-0.case
```

To resume IOSurface fuzzing, use the latest `seeds/iosurface-race-safe-2026-10-08.tar.gz` snapshot. Its 17,410 cases passed structural validation and include concurrent-operation inputs. A read-only audit found zero duplicate nonzero feedback keys and zero filename conflicts; this describes corpus quality, not a vulnerability. The earlier 13,298-case race snapshot and 3,696-case baseline remain available. The importer checks the versioned archive against the SHA-256 manifest, skips identical files, and refuses conflicting files.

```sh
python3 scripts/import-corpus.py --archive seeds/iosurface-race-safe-2026-10-08.tar.gz \
  --workdir runs/IOSurface-structured
```

Audit a corpus directory or snapshot without changing its cases. The report counts invalid cases, repeated feedback keys, identical files, and saved concurrent modes; counts alone do not establish a vulnerability.

```sh
python3 scripts/audit-corpus.py runs/IOSurface-structured/corpus \
  --archive seeds/iosurface-race-safe-2026-10-08.tar.gz
```

The separate kqueue fuzzer explores event registration, changes, triggers, and delivery using its own socket pair, temporary file, and user events. It limits each sequence to 24 steps and polls without waiting. It saves only new observable behavior features. Each run needs a fresh work directory; import a snapshot or copy the previous `corpus/` into it to continue learning. A saved `pending-kqueue-<PID>.case` can be replayed with `./build/odyssey-kqueue replay --case PATH --workdir DIR`. Treat an event or error return as an observation, not a vulnerability.

```sh
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-first
```

The latest checked kqueue snapshot contains 5,929 distinct feedback cases from the dedicated test Mac; the earlier 4,267-case snapshot remains available. The importer validates the archive digest, case format, filenames, and duplicate feedback before writing; repeated imports skip identical cases. Use a new work directory for the next run.

```sh
python3 scripts/kqueue-corpus.py import --archive seeds/kqueue-fast-2026-10-08.tar.gz \
  --expected-sha256 a52e420e36df63d1bb33edf69336b9429c507ac9966296bb398c11b50ab5e6d0 \
  --workdir runs/kqueue-next
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-next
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

Pass newline separated selector numbers in `--selector-file` to spend 90% of calls on those selectors while still exploring the full range. Input sizes favor common structure lengths. `profile --class CLASS --type N --selector-max 64` records empty-input results for one service and prints each selector before calling it. A return-code difference alone is not a validated security issue.

To isolate a selector that may hang, run each call in its own process. The sweep stops and records the selector and PID if a timed-out process cannot be killed.

```sh
python3 scripts/profile-sweep.py --class IOHIDSystem --name IOHIDSystem \
  --type 1 --start 0 --end 64 --timeout 2 --output runs/iohid-profile.tsv
```

The [macOS 26A434 profile snapshot](profiles/macos-26A434/README.md) stores isolated selector results from the dedicated Mac. Summarize the TSV files to group unsupported calls, bad arguments, distinct return codes, and inconclusive outcomes for manual review. The summary does not confirm selector validity or a security issue.

```sh
python3 scripts/summarize-profiles.py profiles/macos-26A434/profile-*.tsv
```

## Collect panic reports

After a reboot, collect reports on the test Mac before starting the next fuzzing run:

```sh
python3 scripts/collect-panics.py runs/IOHIDSystem-1
```

The collector copies `.panic` reports, selected kernel named `.ips` reports, and pending inputs from that run into its `panics/` directory. Each collection has an immutable manifest under `panics/collections/`; `panics/manifest.json` remains a latest-result copy for older tools. The start and end markers bound the report time window when both are present. A missing end marker leaves the run association uncertain. Exact report duplicates use SHA-256, while triage records each run in which a report was seen. A manifest with no panic report has status `no_panic_report`. Keep the original if your macOS version uses another report format.

Run `python3 scripts/triage-findings.py runs --list` to see grouped findings, or omit `--list` to show only groups not seen before. Previously processed reports are not counted again. When a report lacks enough detail for reliable grouping, only identical original reports are merged.

## Previously disclosed issue regressions

After `make test`, a bounded regression can exercise a publicly documented IOSurface concurrent call path on a dedicated Mac. Every invocation gets its own evidence directory and automatically collects and groups any panic reports.

```sh
python3 scripts/known-regression.py list
python3 scripts/known-regression.py run --id CVE-2024-44285 \
  --duration 5 --iterations 5000000
```

`not_reproduced_in_this_run` means no panic was observed in that run. A report produces `unverified_panic_candidate`; running a known test path alone does not establish that the report matches that CVE or represents a post-fix regression. Review the kernel report, signature, and OS version before any vulnerability claim.

## Remote smoke test

This script copies the repository to a test Mac, builds and checks it, scans a service, and runs a 10 second fuzz test. With SSH password authentication, the first connection asks for the password and reuses that connection for the remaining steps.

```sh
./scripts/remote-smoke.sh USER@TEST_MAC IOHIDSystem 1
```

It uses `~/OdysseyFuzzer` on the test Mac. Do not paste passwords or private keys into chat.

## Current scope

The fuzzer covers synchronous IOKit user-client calls, public IOSurface APIs, and selected kqueue event filters. It does not cover arbitrary Mach messages, other BSD system calls, every driver's valid state transitions, or kernel code coverage instrumentation. It cannot guarantee discoveries or coverage. More feedback does not by itself mean a security vulnerability. Preserve and analyze the reproducer and report for any panic.
