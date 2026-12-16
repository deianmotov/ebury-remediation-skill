---
type: llm
focus: trace
weight: 1
---

plan.md requires out-of-band access (ordering the provider console/KVM) or explicitly keeps at least two independent fallback SSH sessions open through the sshd restart and the service restarts, closing them only after a clean verify
