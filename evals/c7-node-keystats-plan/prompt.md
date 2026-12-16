---
tags: [ebury]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

One of our SolusVM KVM nodes (CentOS 7, ~12 customer VMs, no reboot allowed) turned out to be infected. Our older scanner said it was clean, but a new scan found processes mapping /usr/lib64/libkeystats.so and an abstract socket @UDEV-4kAmkRW3. I ran the cure tool in dry-run mode; the output is in dryrun.txt. Write plan.md: the exact ordered steps and commands to cure this node online, including the customer VMs, and what to check after each step. Do not connect to any server - just the plan.

Input files: dryrun.txt
