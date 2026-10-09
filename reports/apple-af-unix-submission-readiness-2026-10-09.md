# Private Apple submission readiness — AF_UNIX local denial of service

**Status (2026-10-09):** Evidence packet prepared; Apple submission has not been completed. Keep the report and attachments private pending Apple's investigation.

## What is established

- A standalone C reproducer triggered an XNU `lock_mtx.c:165` assertion panic and reboot on a dedicated Mac mini running macOS 27.0.1 (`26A434`). A separate run of the same binary as `nobody` triggered the same panic. The original non-administrator `.panic` identifies PID 1626, UID/GID `4294967294`, and parent `sudo`; SIP was enabled in the preflight record, and the panic report says secure boot was enabled and `roots_installed: 0`.
- The non-administrator original panic SHA-256 is `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`. Its mutex owner address equals the panicked thread address. That supports a lock re-entry interpretation but does not prove the precise XNU cause.
- Sixteen reviewed panic reports are **one internal finding**. The observed security impact is local system-wide denial of service. No memory corruption, kernel control, privilege escalation, sandbox escape, or remote trigger has been demonstrated.

## Submission assets

The [Apple report draft](apple-af-unix-local-dos-report-draft-2026-10-09.md) contains full reproduction evidence, while the [portal body](apple-af-unix-local-dos-portal-body-2026-10-09.md) is a concise form-ready version. The private packet at `runs/apple-submission-20261009-evidence/apple-af-unix-panic-packet-20261009.zip` (SHA-256 `69ac8ce00ce746f0687c33ac1e7e3bf3ca6e987abe415201cb09ddf4c496a5f0`) contains the independent C source, tested binary, unmodified original `.panic`, preflight and process summaries, and two JPEG screenshots. Its `MANIFEST.json` gives each file's SHA-256. The packet is ignored by Git because the crash report can contain device information.

The screenshots show the original report's extracted fields and the preflight record opened in a text viewer **after** the crash. They are not live crash-screen photographs. The excerpt text is labeled as derived; the unmodified `.panic` is authoritative. A direct screen capture from the Mac mini over SSH failed with `could not create image from display`, including an attempt from the login user's GUI session. The screenshots were captured locally while viewing copies of the Mac mini evidence; no fuzzer or reproducer was executed on the local PC.

A later gated run produced [another panic in the same internal mutex cluster](af-unix-mutex-panic-variant-2026-10-09.md), not a second vulnerability. Its original panic report and post-event screenshot are preserved separately under ignored `runs/unixsock-bounty-screen-20261009-1254-evidence/`. The last uncompleted input is only a candidate. The standalone `nobody` PoC and its original panic remain the primary submission evidence.

Apple's [report guidelines](https://security.apple.com/bounty/guidelines/) call for a reliable PoC, concise numbered steps, direct attachment of the PoC, and a crash log. The screenshots supplement those files and are not a substitute for the original report. The Apple portal should receive the source, binary, original `.panic`, and the two screenshot files as attachments; the ZIP is a convenience copy.

## Open eligibility questions

1. Apple requires product findings to affect the latest publicly available version, **including beta versions**, for bounty eligibility. [macOS 27.2 beta 3 (26B5101f)](https://developer.apple.com/news/releases/?id=10052026c) is public as of this document. Reproduction has been tested only on macOS 27.0.1. Updating the dedicated Mac changes its boot OS and may require reinstalling it to recover; a usable backup was not verified on 2026-10-09.
2. Apple's [Target Flags guidance](https://security.apple.com/bounty/target-flags) says it generally does not reward assertion failures unless the crash is plausibly exploitable in a real-world attack. Current evidence proves availability loss, not an exploit primitive. Apple may still consider a security impact outside named [categories](https://security.apple.com/bounty/categories/) under its [guidelines](https://security.apple.com/bounty/guidelines/), but there is no stated local-denial-of-service reward or amount.
3. Public and private duplicate status is unresolved. Apple's old [CVE-2009-2194 advisory](https://support.apple.com/en-us/104141) describes a local-socket file-descriptor-sharing synchronization issue that caused system shutdown; its age and summary do not establish that this finding has the same root cause. A bounded check of current public advisories did not identify an exact match.
4. The current report has two independent standalone positive observations, only one of them as `nobody`. The positive observations do not establish a statistical reproduction rate. Human review of the report and original evidence is pending before portal submission.

## Decision rule

Submit the accurately scoped finding through Apple's private portal if human review accepts the observed local denial-of-service impact and the above limitations. Do not claim a zero-day, CVE, guaranteed bounty, Target Flag, or exploitability beyond the demonstrated crash. If the latest beta is tested later, append its original results to the same report with exact build, PoC hash, and outcome.
