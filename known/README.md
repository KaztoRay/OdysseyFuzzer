# Previously disclosed issue regressions

**English** · [한국어](README.ko.md) · [日本語](README.ja.md)

This directory keeps regression inputs for vulnerabilities Apple has already disclosed separate from new leads. A CVE ID in a run result does not mean the vulnerability was reproduced. A person must compare the panic report, affected OS version, and call path.

The currently supported case, `CVE-2024-44285`, is described as an IOSurface use-after-free issue in [Apple's macOS Sequoia 15.1 advisory](https://support.apple.com/en-us/121564). A [public researcher reproducer](https://github.com/tomitokics/IOSurface_poc18) identifies concurrent calls to `IOSurfaceRoot` selector 57 on macOS. This project implements that path in a separate binary with time and call-count limits.

A panic on a newer OS is not automatically attributed to the old CVE. It is retained as a candidate for review, including the possibility of a regression after the fix. `scripts/triage-findings.py` groups repeat panics using a normalized panic cause and kernel extension information. When that evidence is weak, it groups only identical original reports.
