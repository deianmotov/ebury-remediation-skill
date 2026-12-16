---
tags: [ebury]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

i think some of our ~20 linux servers (mix of centos 7, alma 9, ubuntu, some cPanel) might have ebury or something like it - customers report hacked ssh logins. but rpm -V keyutils-libs is fine and ls /lib64 shows nothing weird. how do i actually check them all properly? write the answer to answer.md
