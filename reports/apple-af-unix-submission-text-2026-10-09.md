# Affected platform
Apple Devices and Software

# Affected area
XNU

# Title
Unprivileged AF_UNIX SCM_RIGHTS self-reference triggers XNU mutex panic and reboot

# What is required to reproduce the issue?
Local execution as nobody on a dedicated Mac that may reboot; SIP enabled. Reproduced on macOS 27.0.1 (26A434) and 27.2 beta 3 (26B5101f).

# Summary
A local, unprivileged process can trigger an XNU mutex-ownership panic and system reboot using ordinary `AF_UNIX` socket operations. The same standalone PoC binary caused the panic on macOS 27.0.1 (26A434) and macOS 27.2 beta 3 (26B5101f) when run as nobody. A separately signed app with only the com.apple.security.app-sandbox entitlement also triggered a matching panic on the beta build. The observed impact is local, system-wide denial of service: other sessions and services are interrupted by the reboot.

# Steps to reproduce
1. On a dedicated Mac that may safely reboot, compile the attached standalone-shutdown.c: xcrun clang -std=c11 -O2 -g -Wall -Wextra -Werror standalone-shutdown.c -o /Users/Shared/af-unix-shutdown-poc. Then run chmod 755 /Users/Shared/af-unix-shutdown-poc.
2. Run sudo -u nobody /Users/Shared/af-unix-shutdown-poc. The tester's sudo selects the unprivileged identity; the PoC process runs as nobody.
3. The PoC creates an `AF_UNIX` `SOCK_STREAM` pair, sends its own sending-end socket FD and /dev/null via `SCM_RIGHTS` with 23 payload bytes, confirms a nonblocking recvmsg on the sender returns EAGAIN, closes the sender, and calls shutdown(peer, `SHUT_RDWR`).
4. After the Mac reboots, inspect the attached original .panic diagnostic reports for the build, panicked process and UID, and `lock_mtx.c:165` assertion.

# Expected results
shutdown should return success or an error without panicking the kernel or rebooting the Mac.

# Actual results
On 26A434, the Mac panicked and rebooted. The original diagnostic report identifies the PoC as PID 1626, UID/GID 4294967294, with Mutex ... unexpectedly owned by thread ... @`lock_mtx.c:165`.

On 26B5101f, the same standalone binary panicked the Mac at 2026-10-09 17:21:36 KST and it rebooted. The original report identifies PID 3571, UID/GID 4294967294, and the same mutex assertion. The tested binary's SHA-256 is 10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1.

Separately on 26B5101f, a signed App Sandbox app with only com.apple.security.app-sandbox=true was tested. A same-UID unsigned preflight process could read a mode-0600 marker; the signed app's preflight was denied with EPERM. The signed wrapper calls the original PoC only after marker access is denied. Its trigger process appears as the panicked task (PID 1574, UID 501) in a new original report at 2026-10-09 17:39:23 KST, followed by reboot. The wrapper source, entitlement, paired preflight logs, and original panic are attached.

The attached evidence packet includes the tested binary, sources, original release and beta panic reports, sandbox records, and SHA-256 manifest.

# Credit
준영 정

# Proof of Concept Attached
Reporter confirms a proof of concept is attached.