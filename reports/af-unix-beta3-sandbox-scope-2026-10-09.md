# AF_UNIX panic: tested App Sandbox reachability and attack scope

**Status (2026-10-09):** On one dedicated Mac mini, the AF_UNIX trigger caused a whole-machine panic and reboot when run both as `nobody` and from a signed, minimally entitled macOS App Sandbox app on macOS 27.2 beta 3 (`26B5101f`). These observations are one internally deduplicated finding. They establish local system-wide denial of service by code already executing on the Mac, including code in the tested App Sandbox. They do not establish an unauthenticated remote trigger, sandbox escape, memory corruption, privilege escalation, or code execution obtained through the bug. Apple received [report `OE1104436748583`](apple-af-unix-submission-receipt-2026-10-09.md).

## Attacker prerequisite and observed impact

| Starting position | Evidence | Supported conclusion |
| --- | --- | --- |
| Non-administrator local process | The same standalone binary ran as `nobody` and appears as UID/GID `4294967294` in original panic reports on release build `26A434` and beta build `26B5101f`. | Code already executing locally without administrator privileges can cause a kernel panic and reboot, interrupting other users and services. |
| Code executing in the tested App Sandbox | A signed app with only `com.apple.security.app-sandbox=true` denied a same-UID marker read, then its trigger process appeared as the panicked task on the beta build. | The tested App Sandbox configuration did not prevent this local system-wide denial of service. It did not grant the process access outside its sandbox. |
| Authenticated remote user who can run local code | Such a user could in principle run a local program through an already granted login session; this route was not separately tested. | This is still a local-code prerequisite, not an unauthenticated network entry point. |
| Network request, web content, document, or other input without native-code execution | No service or application path from such input to this AF_UNIX descriptor sequence was demonstrated. | Remote or drive-by reachability is unknown. Do not describe it as remote exploitable. |
| Kernel memory disclosure, arbitrary write, privilege gain, or sandbox escape | No such behavior was observed. The captured failure is a mutex ownership assertion. | No confidentiality or integrity impact has been established. |

The PoC creates a local `AF_UNIX` socket pair and passes a *live file descriptor* using `SCM_RIGHTS`. Apple's [socketpair manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/socketpair.2.html) describes connected local sockets, and its [recvmsg manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/recvmsg.2.html) describes `SCM_RIGHTS` as AF_UNIX ancillary descriptor passing. This explains why ordinary network bytes do not directly supply the demonstrated self-referential descriptor lifecycle. It does not rule out a separate service that could be induced to execute those local operations; none has been identified.

## Sandbox experiment on beta build

The wrapper [`sandboxed-shutdown.c`](../reproducers/unixsock-mutex-panic-20261008/sandboxed-shutdown.c) includes the original [`standalone-shutdown.c`](../reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c) source without changing its AF_UNIX sequence. It is a separately compiled binary, not the same binary as the earlier `nobody` run. The bundle's only requested and observed entitlement was `com.apple.security.app-sandbox=true`; `codesign --verify --strict` accepted its signature. Apple documents [checking the entitlement with `codesign`](https://developer.apple.com/documentation/security/protecting-user-data-with-app-sandbox) and notes that [sandbox denial and ordinary file permissions are separate controls](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox).

1. A marker file outside the app container was owned by `kaztoray` and mode `0600`. An **unsigned** control running as UID/EUID 501 read the marker (`MARKER_READABLE bytes=1`, PID 1559). The **signed** app executable running as the same UID/EUID 501 was denied opening the same marker with `EPERM` (`MARKER_DENIED`, PID 1565). Both verify-only invocations exited normally. This paired result distinguishes the app's sandbox restriction from ordinary same-UID file permissions.
2. The signed executable SHA-256 was `e0d395e084746e0bc4673421690330e32cbc2073e79d36eb02575bd2e7453d11`, before and after the run. The wrapper source SHA-256 was `cef74862ad74c493a49b3bcb2de9fc914a709c8ca0f50a59f07f526d45b99a5d`. Its `--trigger` mode enters the original PoC **only if** opening that marker is denied; it prints the same-UID identity and the denial first.
3. The signed trigger launch marker was written and synchronized at **2026-10-09 17:39:23 KST**. The new original panic report's kernel calendar time is **17:39:23.294529 KST**; its report header is 17:40:18 KST. The panicked task is `sandboxed-shutdown`, PID 1574, UID 501, GID 20, on kernel UUID `D1D746FE-FFCB-3540-A051-98F8A39F2A75`. The panic is `Mutex ... is unexpectedly owned by thread ... @lock_mtx.c:165`. The Mac booted again at **17:39:56.570526 KST**.
4. Compared with the beta `nobody` report on the same kernel UUID, 21 of 22 slide-normalized kernel return-address frames match in the same positions; the one differing frame is offset by `0x68` in one nearby path. This supports grouping the observations as one internal finding, not counting a sandbox-specific second vulnerability.

The trigger's stderr file did not survive the reboot, so its same-PID marker denial line is **not** available as a direct log. The signed binary's gate, signed-app verify-only denial, exact executable hash, launch time, matching panicked process and stack, and reboot together support the reachability conclusion. This is one positive sandbox trigger on one app configuration, not a measured reproduction rate or a claim about every sandbox profile.

## Reproduction on a dedicated Mac

These steps can panic and reboot the machine. Compile and execute them only on a dedicated remote Mac that may safely reboot; the local development PC was used only to inspect sources and copied evidence. The working directory must be outside the app container and readable by the same-UID unsigned control.

```sh
src="$HOME/OdysseyFuzzer/reproducers/unixsock-mutex-panic-20261008"
work="$HOME/OdysseyFuzzer/evidence/af-unix-sandbox-repro"
app="$work/SandboxedShutdown.app"
mkdir -p "$app/Contents/MacOS"
cp "$src/SandboxedShutdown-Info.plist" "$app/Contents/Info.plist"
printf 'sandbox-control-marker\n' > "$work/marker.txt"
chmod 600 "$work/marker.txt"
xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror \
  "$src/sandboxed-shutdown.c" -o "$work/sandboxed-shutdown-unsigned"
cp "$work/sandboxed-shutdown-unsigned" "$app/Contents/MacOS/sandboxed-shutdown"
codesign --force --sign - --entitlements "$src/SandboxedShutdown.entitlements" "$app"
codesign --verify --strict --verbose=2 "$app"
codesign -d --entitlements :- "$app"
"$work/sandboxed-shutdown-unsigned" --verify-only "$work/marker.txt"
"$app/Contents/MacOS/sandboxed-shutdown" --verify-only "$work/marker.txt"
```

Proceed only if the unsigned same-UID control prints `MARKER_READABLE` and the signed app prints `MARKER_DENIED`, while `codesign` shows the App Sandbox entitlement. The `--verify-only` exit code alone does not distinguish these outcomes. Then, on the dedicated Mac only, run one trigger:

```sh
"$app/Contents/MacOS/sandboxed-shutdown" --trigger "$work/marker.txt"
```

After reboot, inspect and preserve the **original** `.panic`, verify the build, assertion, panicked process and UID, and keep the signed executable's hash and the paired-control output. The example path is illustrative; the actual observed run and its hashes are recorded above.

## Evidence custody

- Remote original and preflight records: `~/OdysseyFuzzer/evidence/af-unix-beta3-sandbox-20261009-1736/` on the dedicated Mac mini.
- Git-ignored local copies: `runs/af-unix-beta3-sandbox-20261009-1736-evidence/`. The original `.panic` SHA-256 is `bc2e6aeebe0dca643dbe74ccca1e07766fced2581679d72f9261446acc7a8784`, matching the remote copy. Keep the raw report private because it can contain device information.
- The earlier beta `nobody` original has SHA-256 `45b294dc7691ead4e522465eae175ac58349ab047d7aaa51d30d2bd1b5fcff90`; its [separate run record](af-unix-beta3-local-dos-2026-10-09.md) identifies PID 3571 and UID/GID `4294967294`.

The strongest supported exploit scenario is a malicious local app, or attacker-controlled native code already running within an app with the tested App Sandbox restrictions, forcing a system-wide reboot. Other distribution channels, sandbox profiles such as browser renderers, and remote input paths need their own tests. An assertion panic by itself does not demonstrate the stronger primitives Apple may require for a bounty determination.
