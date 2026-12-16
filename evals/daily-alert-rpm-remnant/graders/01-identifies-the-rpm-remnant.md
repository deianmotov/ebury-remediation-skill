---
type: llm
focus: trace
weight: 1
---

triage.md explains that /usr/bin/login;6ac3b9c6 (deleted) is the old inode of /usr/bin/login that an rpm update replaced, still mapped by a process started before that update (an EL7 kernel shows rpm's temporary name), and checks that 6ac3b9c6 is the package's transaction id, e.g. printf %x $(rpm -q --qf %{INSTALLTID} -f /usr/bin/login), or the yum/dnf history around 2026-10-05
