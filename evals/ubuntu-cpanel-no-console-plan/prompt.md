---
tags: [ebury]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

We found the Ebury rootkit on mail1, an Ubuntu 22.04 + cPanel mail/web server on a rented dedicated box (we have NO console ordered). 9 cPanel accounts, live mail. survey.json is a read-only survey of the host. Plan the online cure (no reboot) in plan.md: preparation, commands, the order of restarts and what could lock us out. Don't connect anywhere, just write the plan.

Input files: survey.json
