# ebury-remediation

Detect and remove the **Ebury SSH rootkit** from Linux servers **online, without rebooting**: the hidden
`libkeyutils.so.1.X.2` implant (Ebury 1.8.x) and the older trojan `libkeyutils.so.1.5` + `libkeystats` / `libllz564`
loader family, on plain servers, cPanel / CloudLinux / LiteSpeed hosts, mail servers, SolusVM / Virtualizor / libvirt
hypervisors with customer VMs, and LXC nodes.

The repository is two things:
- **`scripts/check-host.sh`** - a standalone, read-only check of one server. No AI and no configuration needed.
- **A [Claude Code](https://claude.com/claude-code) skill** (`SKILL.md`) with the full procedure, the cure tool and the
  drivers: detect, prepare, dry run, apply, restart services, move VMs to new qemu processes, verify, rotate
  credentials.

It was developed during a real multi-server Ebury incident response (2026): hosts were cured online without a reboot,
customer VMs were moved to clean qemu processes without guest reboots, and no SSH access was lost.

> [!WARNING]
> **The cure part runs as root on production servers.** It moves system libraries, kills processes, restarts sshd and
> customer-facing services, and pauses customer VMs (managedsave). A mistake can lock you out of a server that has no
> console. Test every step on a non-critical host first, read every dry run in full, keep out-of-band access (provider
> console/KVM) ready, and get the server owner's approval for anything customers can see.
> **There is no warranty of any kind. You use this at your own risk.** The detection part (`check-host.sh`,
> `sweep.sh`, the detectors) is read-only.

## Quick check without Claude (`scripts/check-host.sh`)

```bash
git clone https://github.com/deianmotov/ebury-remediation-skill.git
cd ebury-remediation-skill

sudo bash scripts/check-host.sh                         # on the server itself, as root
bash scripts/check-host.sh root@server.example.com      # from your own machine, over one ssh connection
bash scripts/check-host.sh admin@server.example.com 2222   # non-root user (needs passwordless sudo -n), port 2222
bash scripts/check-host.sh -o report.txt root@server.example.com
```

Ebury hooks libc in user space, so `ls`, `ps`, `find`, `rpm -V` and `sha256sum` lie on an infected host.
check-host.sh runs five detectors that read the kernel directly through raw system calls (hidden files and links,
helper sockets, every process's memory maps, libkeyutils files of known implant sizes, the known trojan hash). In
remote mode every detector is piped over stdin of ONE ssh connection: nothing is installed or written on the server.
ssh logs in with a key only (never type a password into a suspected host) and without agent or X11 forwarding. The
full detector output goes to `./ebury-check-<host>-<UTC time>.txt` (`/root/...` in local mode), mode 600.

| Exit | Verdict | Meaning | What to do |
|---|---|---|---|
| 0 | `CLEAN` | no sign of Ebury from the five detectors | Not proof that nobody broke in. Run it again regularly, or install the daily check (`scripts/detectors/`). |
| 1 | `NEEDS A LOOK` | no implant evidence, but `review` items (unowned code, an LD_PRELOAD in an environment, ...), `partial` (no package database, walk budget reached) or `not-checked` (architecture) | Read the `!!` and `FLAG` lines in the report. |
| 1 | `SUSPECT` | a running program maps a keyutils-family library that no package owns or that differs from the installed file (often an update without restarts) | Restart the named programs, compare the library with the official package, run again. |
| 2 | `POSSIBLY INFECTED` | implant evidence: a hidden file, a helper socket (`@tmp-...`, `@event-...`, `@UDEV-...`), a process mapping an implant, a known implant size or trojan hash | Do not type passwords on it, do not reboot, keep the report, follow the printed steps (or the skill). |
| 3 | `INCOMPLETE` / error | a detector gave no result (timeout, no python, `sudo` asked for a password, lost connection) or bad arguments | Not clean: fix the cause shown and run again. |

Requirements: bash and OpenSSH on your machine (macOS works); on the server python3, `/usr/libexec/platform-python`
(EL8) or python 2.7 (CentOS 7), and root or passwordless `sudo -n`. Most checks are for x86_64; on other architectures
some detectors print `SKIPPED` (verdict `NEEDS A LOOK`).

## Install as a Claude Code skill

```bash
git clone https://github.com/deianmotov/ebury-remediation-skill.git ~/.claude/skills/ebury-remediation
mkdir -p ~/.config/ebury-remediation && chmod 700 ~/.config/ebury-remediation
cp ~/.claude/skills/ebury-remediation/assets/config.example.sh ~/.config/ebury-remediation/config.sh
chmod 600 ~/.config/ebury-remediation/config.sh
$EDITOR ~/.config/ebury-remediation/config.sh   # SSH key, operator IP, clean host, evidence host, site IOCs
```

Claude Code loads the skill from `SKILL.md` when you mention Ebury, libkeyutils, a hidden setuid library, stolen SSH
credentials and similar. Every config value ships empty; a driver that needs one stops until you fill it in.
Incident-specific values live only in the config, never in the code: `STOLEN_KEY_FPS` (your stolen and unknown SSH
keys, `"SHA256:prefix kind label"`), `FIRST_INFECTION` (date), `ATTACKER_IPS`, and optionally `ALERT_CONF_SRC` (the
daily check's private alert channel). `gen-dry.sh` and `node-dry.sh` stop while `STOLEN_KEY_FPS` or `FIRST_INFECTION`
is empty, `r9-check.sh` while `STOLEN_KEY_FPS` is, unless `NO_SITE_IOCS=1` says the fleet really has none.

Requirements:
- **Operator machine:** bash (3.2 is enough; run the drivers with `bash`, not zsh), OpenSSH with ControlMaster,
  `shasum` or `sha256sum`; python3 >= 3.8 for the offline tests.
- **Hosts:** Linux with systemd; root login by SSH key (sweep.sh and check-host.sh also accept a user with `sudo -n`);
  python3, platform-python or python 2.7. The cure tool runs on x86_64 only (exit 4 elsewhere).
- **Helper hosts:** a CLEAN host (curl, rpm/apt) to fetch and signature-check official packages, and an isolated
  evidence host without outbound traffic, with `/srv/evidence` and `/srv/samples`.
- Used on CentOS 7, AlmaLinux 8/9/10, CloudLinux 9 and Ubuntu 18.04-24.04 (cures and read-only detection).

## What changes a host

| Kind | Scripts |
|---|---|
| Read-only | the detectors (`scripts/detectors/*.py`), `check-host.sh`, `sweep.sh`, `r9-check.sh`, `entry-window.sh`, `live_survey.py`, the cure tool without `--apply` |
| Dry run unless `APPLY=1` | `deploy-detectors.sh`, `key-swap.sh` |
| Writes only `/root/ebury-cure/` | `gen-dry.sh`, `node-dry.sh` (the tool, `key-iocs`, dry-run reports; `ALLOWLIST=1` also adds a cPHulk whitelist record), `stage-official-c7.sh` (the official library) |
| Changes the host | `gen-apply.sh` (relink, quarantine, helper kill, pauses apt timers), `gen-finish.sh` (restarts sshd, runs your restart script), `post-cure.sh` (evidence copy, trusted hashes, installs the daily check and enables its timer only with `ENABLE_TIMER=1`, resumes apt timers), `vmcycle.sh` (pauses each named VM in turn for managedsave + start: no dry run; `PREWARM_ONLY=1` only prefaults), `rs-templates/*` (restart services as soon as they run: edit them first) |

Every change is evidence-first: files are quarantined, never deleted; the apply runs from PID 1 in a transient unit,
so a dropped SSH session cannot leave a host half-done. No malware is included in this repository.

## Layout

| Path | Purpose |
|---|---|
| `SKILL.md` | the procedure: detect, prepare, dry run, apply, finish, VMs/containers, post-cure, credentials |
| `references/` | implant families and IOCs, host classes, VMs and containers, official hashes, traps, post-cure (daily-alert triage, credentials, key replacement) |
| `scripts/check-host.sh` | read-only one-host check with one verdict and exit code (no config needed) |
| `scripts/ebury_live_cure_v2.py` | the cure tool v2.0.9 (raw syscalls, dry run by default, Python 2.7-3.x) + `CHANGELOG.md` |
| `scripts/detectors/` | raw-syscall detectors and the daily check (private alert channel via `/etc/ebury-check/alert.conf`) + `CHANGELOG.md` |
| `scripts/*.sh` | phase drivers (gen-dry, node-dry, gen-apply, gen-finish, post-cure, r9-check), sweep, deploy-detectors, key-swap, entry-window, vmcycle, stage-official-c7; `ebury-common.sh` is shared |
| `scripts/live_survey.py` | read-only host survey (JSON) |
| `scripts/analysis/` | static analysis helpers for the isolated evidence host only (ELF parser, config-blob decryptor, Ghidra export) |
| `scripts/rs-templates/` | restart-script templates per host class |
| `scripts/tests/`, `scripts/detectors/tests/` | offline tests |
| `assets/config.example.sh` | operator config template |
| `evals/` | test cases for the skill (prompts, graders, sanitised fixtures) |

## Offline tests

They use mock syscall layers, simulated `/proc` trees and stub commands; they contact nothing and do not read the
operator config.

```bash
python3 scripts/tests/test_live_cure_v2.py                                    # the cure tool
bash scripts/tests/test_sweep_verdict.sh                                      # sweep / check-host verdicts
for f in scripts/detectors/tests/*.py; do python3 -I "$f"; done               # detectors (Python >= 3.8)
bash scripts/r9-check.sh --selftest; bash scripts/key-swap.sh --selftest      # driver helpers
bash scripts/entry-window.sh --selftest; bash scripts/post-cure.sh --selftest
bash scripts/check-host.sh --selftest                                         # the standalone check
python3 scripts/tests/test_elfparse.py                                        # evidence-host ELF parser
```

The detectors also run under python 2.7 on CentOS 7: before deploying a changed set, run them read-only under
`python -E -s` on one EL7 host or in a centos:7 container. Real samples for the tool tests are optional
(`EBURY_SAMPLES`) and are only read as bytes.

Skill evals (`evals/<case>/`): `prompt.md` is the task, `files/` with `place-files.sh` the inputs, `graders/` one
pass/fail statement each, `case.yaml` the case (schema 1.1). Without an eval harness, run a case by hand: copy its files
into an empty directory, give the prompt to Claude Code with the skill installed, and check the answer against the
graders.

## Credits

Built on ESET's public research on Ebury (Operation Windigo, 2014, and the 2024 follow-up) and on what the incident
showed.

## Reporting / contributing

Issues and pull requests are welcome on GitHub. Never post samples, hostnames, IP addresses, keys or logs from your
own systems in a public issue: describe the finding (the detector line with names replaced) instead.

License: not yet chosen - until a LICENSE file is added, all rights are reserved.
