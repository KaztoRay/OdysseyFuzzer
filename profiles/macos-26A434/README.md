# Selector profile snapshot

These files came from the dedicated arm64 Mac mini running macOS 27.0.1, build
`26A434`, on 2026-10-08. `openable.tsv` contains the 205 class/type/name rows
reported while checking 1,173 IOKit services at open types 0 and 1. Repeated
names may refer to separate registry services.

The 11 `profile-*.tsv` files record isolated empty-input calls for selected
classes. Each call had a one-second process deadline. Ten profiles scanned
selectors 0–63; the JPEG profile scanned 0–31. `summary.json` was generated
with `scripts/summarize-profiles.py` and is only a return-code triage aid.
An openable client or a distinctive return code does not establish that an
input reaches a security-relevant path.
