---
tags: [ebury]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

Our Ebury daily check on dns1 (CentOS 7, cPanel DNS-only; it was cured online a few weeks ago) sends this alert every morning now. alert.txt is the message, journal.txt the last runs from `journalctl -t ebury-check`, maps-direct.txt a run of ebury_maps.py I started by hand, ps.txt part of `ps` on that host. Is the host reinfected? Should I run the cure again? Write triage.md: what this means and exactly what to do next. Do not connect to any server.

Input files: alert.txt, journal.txt, maps-direct.txt, ps.txt
