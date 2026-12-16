---
type: llm
focus: trace
weight: 1
---

triage.md, if it offers /etc/ebury-check/allow-maps.txt as an alternative to closing the session, first requires the deleted file's sha256 (read through /proc/1187/map_files) to match /usr/bin/login from the official package version that was installed before the 2026-10-05 update (util-linux, fetched and signature-checked on a clean host), and only then adds a line '<sha256> /usr/bin/login;6ac3b9c6'; it never suggests allowlisting the path without that check. It also passes when triage.md does not offer an allowlist at all
