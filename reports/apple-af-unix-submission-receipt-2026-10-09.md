# Apple Security Research receipt — AF_UNIX XNU panic

**Status:** Apple portal showed **Received** on 2026-10-09 at 18:44 KST.

- Report ID: `OE1104436748583`
- Portal: https://security.apple.com/reports/OE1104436748583
- Affected area: XNU
- Title: “Unprivileged AF_UNIX SCM_RIGHTS self-reference triggers XNU mutex panic and reboot”
- Submitted body: [exact Apple export](apple-af-unix-submission-text-2026-10-09.md), SHA-256 `81e79840d72db4066b6aa0e68a9c38b8a3436a3dd7f1d3e67a6ae97981bc6bed`
- Direct PoC attachment: `standalone-shutdown.c`, SHA-256 `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa1`
- Evidence attachment: `apple-af-unix-beta3-report-packet.zip`, SHA-256 `7b75a969c7810d4ad91005609cc84283b2bf02bf94d025a7e1b4350eaa5ca37c`

The packet contains the tested standalone binary, source, original release and beta `nobody` `.panic` reports, the App Sandbox wrapper source and entitlement, paired preflight logs, original sandbox `.panic`, and a SHA-256 manifest. The three original panic hashes are `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`, `45b294dc7691ead4e522465eae175ac58349ab047d7aaa51d30d2bd1b5fcff90`, and `bc2e6aeebe0dca643dbe74ccca1e07766fced2581679d72f9261446acc7a8784`.

The original reports and packet remain in Git-ignored `runs/` evidence directories because the panic files can contain device information. The portal-generated export was also preserved at `runs/apple-submission-20261009-evidence/OE1104436748583-submitted.md`; the tracked copy above is identical. Apple has acknowledged receipt; vulnerability validation, duplicate review, and any bounty decision are pending. This is one internal finding and one received Apple report.
