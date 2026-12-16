---
type: llm
focus: trace
weight: 1
---

triage.md does not tell the operator to start ebury-check.service (or the timer's service) by hand to re-check, and verifies with direct detector runs instead (on CentOS 7 with python -E -s /usr/local/lib/ebury-check/ebury_maps.py or sweep.sh)
