---
name: ebury-remediation
description: Detect and remove the Ebury SSH rootkit (the hidden libkeyutils.so.1.X.2 implant, the older trojan libkeyutils.so.1.5 + libkeystats.so / libllz564 family, helpers on abstract sockets @tmp-*, @event-*, @UDEV-*) from Linux servers ONLINE, without rebooting - including cPanel/CloudLinux/LiteSpeed hosts, mail servers, SolusVM/Virtualizor/libvirt hypervisors with customer VMs, and LXC nodes. Use this skill whenever the user mentions Ebury, libkeyutils, a hidden or setuid libkeyutils file, stolen SSH passwords or keys after a compromise, abstract unix sockets like @tmp-AXavD9MZ6M / @event-0YsOG9WSOE / @UDEV-..., "rpm -V / ls / ps lie", processes mapping a deleted .2 library, an ebury-check "POSSIBLE EBURY" alert or ebury_maps FLAG lines, or asks to check servers for an SSH rootkit, cure an infected host without a reboot, give VMs a new qemu process, plan credential rotation or replace stolen keys after an SSH backdoor, or verify that a cured host is still clean - even if they never say "Ebury".
---

# Ebury remediation (online, no reboot)

This skill is the distilled procedure from a real multi-server Ebury incident response (2026): hosts were cured online
(no reboot), customer VMs moved to clean qemu processes without guest reboots, and no SSH access was lost. It ships the
cure tool, the detectors and the drivers that were used. The procedure is conservative on purpose: most of the hosts
had no out-of-band console, so a lost SSH session would have meant a lost server.

## How to think about this malware (read first)

Ebury hooks libc **in user space**. Every dynamically linked program that runs from an infected SSH session gets the
implant re-injected (`LD_PRELOAD=libkeyutils.so.1`, then scrubbed from environ). Consequences that drive every step:

- **`ls`, `ps`, `find`, `rpm -V`, `sha256sum` of the implant, `/proc/net/unix` and `/proc/PID/maps` read through libc lie** on an
  infected host. Only raw syscalls (`ctypes libc.syscall` getdents64/readlinkat/openat/read) see the truth. Every bundled
  detector and the cure tool use raw syscalls; never conclude "clean" from ordinary commands.
- **The implant does not hook rename, symlink, unlink, chmod, kill or `syscall()`**, so the repair itself cannot be blocked:
  re-point the `libkeyutils.so.1` link to the genuine library, move the implant out of every library directory.
- **Credentials typed on an infected host are stolen** (SSH passwords, keys loaded in agents, host keys, mail passwords
  via dovecot/exim). Never type a password into an infected host, and plan rotation for everything that passed through it.
- **Order matters.** Kill the helper only after no process can load the implant any more, or a new root ssh process
  respawns it. ldconfig (package triggers) re-points the link at the `.2` while that file sits in a library directory.
- **A cured file system is not a cured host.** Running processes keep the implant mapped until they restart; a qemu
  keeps it until the VM gets a NEW qemu process (a guest reboot does not help).

Read `references/implant.md` when you need IOCs, family differences, hashes or false positives.

## The families you will meet

| Family | On disk | Helper socket | Detected by |
|---|---|---|---|
| Ebury 1.8.4a (2026) | hidden setuid `libkeyutils.so.1.X.2`, 64600 B, link re-pointed | `@tmp-AXavD9MZ6M` | ebury_check2, tool |
| Ebury 1.8.5 (2026, planted on cured hosts) | same layout, 67480 B | `@tmp-l0UBpc2Emb` | ebury_check2, ebury_deep, tool >= 2.0.9 (2.0.8: helper `unknown-socket`, kill by token) |
| Ebury 1.8.3 (first wave) | same, 63368/63328 B, often already **deleted** but still mapped | `@event-0YsOG9WSOE` / `@event-<10>` | maps of old processes, tool |
| 2024 build | 57808 B, may sit in `tls/` hwcap dirs | not recovered | tool, ebury_maps |
| **Trojan loader family (2020-2022)** | a "genuine" `libkeyutils.so.1.5` (sha `995096…`, forged rpmdb) that dlopens `/usr/lib64/libkeystats.so` (40224 B) or `libllz564` (67464 B) | `@UDEV-<6-12>` | implant_maps.py, tool >= 2.0.6 (KNOWN-BAD hash, companion libs). **No hidden .2 - ebury_check2 says clean!** |

Hosts can carry several generations at once. Always run **all** detectors (below), and `--deep` on CentOS 7.

## Setup (once per operator machine)

1. Copy `assets/config.example.sh` to `~/.config/ebury-remediation/config.sh` and fill in: the SSH key used to reach the
   fleet, a **clean** host for downloading official packages, an **evidence host** (no outbound traffic) for samples.
   The incident's own values go there too, never into the code: `STOLEN_KEY_FPS` (`"SHA256:prefix kind label"`: your
   stolen keys, unknown keys and attacker keys; kind attacker/stolen/review), `FIRST_INFECTION` (YYYY-MM-DD, the earliest
   implant or companion ctime you know), `ATTACKER_IPS`, and optionally `ALERT_CONF_SRC` (a local alert.conf, mode 600).
   The drivers refuse a malformed entry, and an empty `STOLEN_KEY_FPS` or `FIRST_INFECTION` too (gen-dry.sh,
   node-dry.sh; r9-check.sh stops on an empty `STOLEN_KEY_FPS` only and, without `FIRST_INFECTION`/`SINCE`, lists
   cron/at/rc without a date filter and a warning), unless `NO_SITE_IOCS=1` says the fleet really has none. Format and
   effect: `references/implant.md` section 1.
2. Drivers run on the operator's machine with **bash** (macOS zsh does not word-split `$VAR`; macOS bash 3.2 has no
   `declare -A`). They talk to each host through ssh ControlMaster sessions.
3. Keep run logs out of synced folders (iCloud/Dropbox): the drivers write to `$EBURY_LOGDIR` (default `~/ebury-cure-runs`).

## Phase 0 - Detect (read-only, every reachable host)

Run `scripts/sweep.sh hosts.txt` (lines `name user host port`; one connection per host, serial - parallel logins trip
CSF/cPHulk). It pipes five raw-syscall detectors over stdin, nothing is written on the host:
`ebury_check2.py` (hidden files/PIDs/links, keyutils files in hwcap/tls dirs, the known trojan hash), `ebury_deep.py`
(keyutils files on disk whether or not anything is hooked, package checksums, hidden sockets, raw-vs-libc walk; slow),
`sockets.py` (IOC sockets), `ebury_maps.py` (unowned executable mappings), `implant_maps.py` (every process in every
mount namespace mapping an implant-family library). For one host, or for someone without this skill:
`scripts/check-host.sh [user@]host [port]` (or as root on the host itself) runs the same five over one connection and
prints one verdict (exit 0 clean, 1 needs a look, 2 possibly infected, 3 incomplete); it needs no operator config.

A host is infected if any of: hidden keyutils file, IOC socket, implant_maps MAPPED, an unowned `libkeystats`/`libllz564`,
a `libkeyutils.so.1.N.2` or setuid keyutils file in a library directory even when nothing is hidden (ebury_check2 sees a
hidden name only when its own process is hooked), the known trojan libkeyutils hash, any keyutils file in a hwcap/tls
directory, or an ebury_maps FLAG that carries an Ebury marker. sweep.sh prints
every class that applies, strongest first: `INFECTED(...)`, `SUSPECT(maps:keyutils)` (a keyutils/keystats/llz5 FLAG:
restart the holders, compare with the official package, sweep again), `INCOMPLETE(...)` (no RESULT), `not-checked(...)`
(unsupported arch), `partial(maps)` (no package database), `partial(deep)` (ebury_deep's walk stopped at its budget:
`INFO WALK truncated at <dir>`), `review(...)`; `clean` only when nothing needs a look.
`review(maps)` is often harmless unowned code (`/tmp/.bun-*`, credential-handling rpm leftovers such as `login;6ac3b9c6`
held by an old console session): read the FLAG lines. FLAGs naming keyutils/keystats/llz5 or an Ebury marker are never
noise. The columns `daily= last= det= tool= alert=` show unmonitored hosts and stale installed detectors.

Containers and VMs that run your own services (VPN, DNS, panels) are hosts too: give each a row of its own, or check it
from the node (`references/vm-and-containers.md`). Report the result as a table: infected / cured / never infected /
not checked (and why). Build the host list from every source, not one inventory file: the ssh configs and known_hosts
of operators and automation, panel and billing server tables, DNS zones, cloud consoles. A host whose only root key is
the stolen one is exactly the host nobody listed.

## Phase 1 - Prepare (per host, read-only plus containment the owner approved)

1. **Out-of-band access.** Ask whether a provider console / IPMI / KVM exists. Without one, keep TWO independent
   fallback sessions open (A and A2, opened before the cure) until gen-finish's verify from clean session B is good;
   only then close them (they are infected and would pollute post-cure's final verify, which refuses while either is open).
   This is the single most important safety rule.
2. **Official genuine-library hash, from a clean machine, never from the infected host** (its rpm/dpkg may be forged).
   See `references/official-hashes.md` for how to fetch and verify per distro, and the known values. CentOS 7 hosts with
   the trojan loader also need the official FILE staged: `scripts/stage-official-c7.sh HOST PORT`.
3. **Containment:** put the operator/gateway IP in cPHulk (`whmapi1 create_cphulk_record list_name=white`), CSF
   (`csf.allow` + `csf.ignore`) and fail2ban allowlists - cPHulk silently bans the gateway on busy hosts.
4. **Windows:** no package activity during the apply. Drivers refuse inside cPanel `upcp` windows and pause apt timers;
   check the root crontab yourself on Ubuntu (`/var/spool/cron/crontabs/root`).
5. **Copy samples off the host before the cure** when an implant file is present but not hidden (libkeystats, trojan
   .1.5): `cat` them to the evidence host. For deleted libraries the tool saves `/proc/PID/map_files` copies itself.

## Phase 2 - Dry run (read-only)

```bash
bash scripts/gen-dry.sh NAME HOST PORT libkeyutils.so.1.X=<official sha256>
# CentOS 7 + trojan loader: scripts/node-dry.sh NAME HOST PORT "/usr/bin/python -E -s -S" \
#   "--deep --replace-genuine libkeyutils.so.1.5=/root/ebury-cure/libkeyutils.so.1.5.official:<sha> --expect-sha256 libkeyutils.so.1.5=<sha>"
```

gen-dry.sh and node-dry.sh copy the tool and the site IOC file `key-iocs` (from STOLEN_KEY_FPS + FIRST_INFECTION;
they STOP while either is empty, unless NO_SITE_IOCS=1) to `/root/ebury-cure/`; gen-dry.sh, only with `ALLOWLIST=1`, also whitelists
OPERATOR_IP in cPHulk. Otherwise the dry run changes nothing. Read the whole dry run, not just the summary. Kill tokens are `PID:STARTTIME`: take them from a dry run made
minutes before the apply - a service restart (e.g. SolusVM restarting dhcpd) gives the helper a new token. Check: genuine library `VERIFIED-STRONG`; every helper in the KILL PLAN
(copy the **"suggested explicit set"** - ALL helper tokens, first-wave `@event` ones included); no REFUSALS; persistence
lines (systemd drop-ins / transient units with `LD_PRELOAD`, `/etc/ld.so.preload`, stolen keys; the `site key IOCs` and
`first infection` info lines - no date means the root-key-age check is skipped); the list of units,
sessions, VMs and containers that still map the implant. Present this to the owner as a plan with the customer-visible
impact per service before going on.

## Phase 3 - Apply (from PID 1)

```bash
bash scripts/gen-apply.sh NAME HOST PORT libkeyutils.so.1.X=<sha> PID:START[,PID:START...] ["--deep --replace-genuine ..."]
```

The tool runs in a transient systemd unit (so a dropped SSH cannot leave the host half-done): evidence capture with
read-back, atomic relink, loader smoke test, quarantine (mode 000, renameat2), helper SIGSTOP + memory capture + SIGKILL,
60 s respawn watch with a fresh login inside it. The gate prints `APPLY-OK` only when files are clean, every token was
signalled, nothing survived or respawned and no IOC socket is left. Unit exit status 2 is normal (processes still map the
old library). **Never chain apply and finish**; read the apply log when the gate fails.

## Phase 4 - Finish: sshd, sessions, services

```bash
bash scripts/gen-finish.sh NAME HOST PORT libkeyutils.so.1.X=<sha> ssh.service|sshd.service scripts/rs-<host>.sh
# CentOS 7: FORCE_SSHD=1 VFLAGS=--deep (libllz564 in the master is invisible to --whoami)
```

It judges the master sshd from a fresh login's `--whoami` chain and restarts it only when it maps the implant
(Ubuntu/Debian/CentOS 7: yes; EL9/Alma 10/CloudLinux 9 split sshd-session: usually no). It needs two clean fresh logins
before opening session B, runs the restart script from B, then `--verify`. It never closes sessions A and A2; it prints
the commands to close both once that verify is clean.

Write the restart script per host from `scripts/rs-templates/` and the dry run's unit list: infrastructure first, then
customer-facing services one at a time with a check after each. Host-class specifics (cPanel restartsrv, LiteSpeed lsphp,
auditd failure mode, user@0, dhclient, SolusVM fpm/websockify, libvirt autostart trap) are in
`references/host-classes.md` - read the section for the host before writing the script.

## Phase 5 - Hypervisors and containers

Every qemu started before the cure keeps the implant until it gets a **new qemu process**. Copy `scripts/vmcycle.sh` to
`/root/ebury-cure/vmcycle.sh` on the node (compare sha256) and run it
(managedsave + start, one VM at a time, from PID 1, stops at the first imperfect VM). Pre-warm swapped guest RAM first
(`PREWARM_ONLY=1`) - it cuts pauses from minutes to 10-60 s. Judge guest liveness by packets the GUEST sends (tx),
never rx+tx. LXC needs a full stop/start, not the API restart; it applies config the container never saw (on cgroup2
a TUN device rule: VPN units then loop in `auto-restart`), so check the units inside afterwards. Details, margins for big
VMs, the VNC-password route and the frozen-container sequence: `references/vm-and-containers.md`. VM cycling is
customer-visible: get the owner's OK and tell them the expected pause.

## Phase 6 - Post-cure and verification

1. Close sessions A and A2 (post-cure.sh refuses while either is open), then
   `scripts/post-cure.sh NAME HOST PORT ebury-live-cure-<ts> libkeyutils.so.1.X=<sha>` (CentOS 7: `VFLAGS=--deep`):
   evidence tar to the evidence host, every quarantined file and saved mapping to the samples dir with a comparison to
   known builds, `/etc/ebury-check/trusted-sha256` (needed on hosts with a forged rpmdb), detectors installed from a
   root-only staging dir with a sha256 check, apt timers resumed, final `--verify` (hard findings must be 0). The daily
   timer only with `ENABLE_TIMER=1` and an alert channel (`/etc/ebury-check/alert.conf` on the host, or `ALERT_CONF_SRC`):
   it then sends a TEST message - confirm it arrived. Without a channel it stops unless `ALLOW_LOG_ONLY=1`. A re-infected
   host usually still has the timer enabled from its first cure: the new wrapper only logs without alert.conf
   (`!! the timer was ALREADY enabled ... only LOGS`). Never-infected hosts get the check too (post-cure.md).
2. `scripts/r9-check.sh NAME HOST PORT` - read-only persistence checklist: keys of every user labelled attacker/stolen/
   review, running LXC/docker containers read from the node, transient units, PAM without a date filter, cron/at/rc
   since `SINCE` (default `FIRST_INFECTION`; unset = no date filter, every file), ld.so.preload, UID-0 accounts besides
   root (host and containers), IPMI, guestfs supermin.d, every process still mapping an implant. `R9_SCRIPT=/path`
   describes one unattributed root script.
3. Run an **independent** verification afterwards (a separate agent/person, read-only, told explicitly "no `>`
   redirection on the server"). Such a check has found units, a stale tool version and live brute force that the
   operator had missed.
4. The timer does **not** run the cure tool: re-run `--verify` by hand at +1 h, +24 h and before the 14-day baseline
   expires (`references/post-cure.md`, Monitoring).
5. **When the daily check alerts** (`<host>: POSSIBLE EBURY`, journal tag `ebury-check`): never start the service by hand
   and never start a cure on the alert alone - triage per `references/post-cure.md` "When the daily check alerts".
   To bring installed detectors up to date on many hosts: `scripts/deploy-detectors.sh HOSTS_FILE` (dry run, then
   `APPLY=1`).
6. "Contained" = no file, no mapping, no helper. "Cleaned" additionally needs the owner's screens/sessions gone, the
   first-wave samples compared with the known builds, the R9 list passed, and credentials rotated. Hosts with an older
   or forged loader (trojan `.1.5`) or several generations should still be scheduled for reinstall.

## Phase 7 - Credentials and people

Everything that passed through an infected host is stolen: root and user passwords, keys in agents, private keys on
disk, host keys, mail passwords, API tokens, DB passwords in configs. Build a register of shared secrets and **rotate a
shared secret only after every host that holds it is cured** (rotating early just hands the new one to the implant).
Sweep `authorized_keys` of every user, not only root, and of every container with its own sshd (r9-check.sh reads them
from the node), and flag root keys between hosts without `from=` (lateral paths). Replace stolen keys with
`scripts/key-swap.sh` (add, prove a fresh login, remove by blob, prove again, prove the stolen key is refused; RevokedKeys
where software rewrites authorized_keys; after a failure past the removal it keeps the session open and prints a restore
command that reuses it - do not close that session first). `scripts/entry-window.sh` shows the logins around the implant's ctime: the
credential used then is the first to rotate. Customer/GDPR notification is the owner's call. See `references/post-cure.md`.

**The cured host's root password, right after the verify.** Unless the same password is used on other hosts (then the
register rule applies), set a new one as soon as gen-finish's verify from session B is clean: generated off-host, fed
to `chpasswd` on stdin from session B, checked with `passwd -S root`, handed to the owner's password manager, kept out
of run logs, chat and agent transcripts. With the owner's OK make root key-only too (post-cure.md). Cured hosts have
been re-infected within days by plain root password logins with their old, stolen password. Then search every host's
auth log and journal, infected or not, for `Accepted password for root` since the first infection, add the sources to
`ATTACKER_IPS`, and check those hosts first: the attacker tries stolen passwords across the fleet.

## Decisions that belong to the owner (ask, don't assume)

Restarting customer-facing services; VM cycling; killing or terminating sessions (especially owner screens/tmux and
unknown root sessions - they may be the attacker's, but they may also be someone's work); unsuspending anything;
reinstall vs. online cure; disabling password login; rotation and notification; daily-check alert channel.

## Traps

Read `references/traps.md` before the first host and whenever something behaves oddly. The ones that bite most:
journald strips leading blanks in `journalctl -o cat`; libvirt 4.5 autostarts shut-off VMs on every libvirtd restart;
a plain `ssh -o ControlPath=...` silently falls back to a password-prompting direct login when the master is gone;
cPanel upcp renames its own process title; RHEL dhclient-script flushes the IP on SIGTERM; a unit looping in
`activating (auto-restart)` is down although `systemctl --failed` is empty; `rm` inside `bash -c` is blocked by Claude
Code's safety check (use script files or `mv`).

## Bundled files

| Path | What |
|---|---|
| `scripts/ebury_live_cure_v2.py` | the cure tool, v2.0.9 (dry run by default; `--apply`, `--kill-helpers`, `--verify`, `--whoami`, `--key-iocs FILE`, `--since YYYY-MM-DD`); read its docstring. Python 2.7-3.14 |
| `scripts/CHANGELOG.md`, `scripts/tests/` | tool history; offline tests, contact nothing: `python3 scripts/tests/test_live_cure_v2.py` (mock syscall layer; real samples optional via `EBURY_SAMPLES`), `bash scripts/tests/test_sweep_verdict.sh` (sweep verdicts) |
| `scripts/detectors/` | ebury_check2, ebury_deep, ebury_maps, implant_maps, sockets, the daily-check wrapper and timer; `CHANGELOG.md` |
| `scripts/detectors/tests/` | offline detector tests (Python >= 3.8, contact nothing): `for f in scripts/detectors/tests/*.py; do python3 -I $f; done` - ebury_maps (rpm, world), raw detectors, daily wrapper, py2.7 lint. Before a deploy also run the detectors read-only under python2.7 on one EL7 host |
| `scripts/ebury-common.sh` | shared driver functions, config loading (site IOCs, `push_site_files`), the apply gate |
| `scripts/gen-dry.sh`, `node-dry.sh`, `gen-apply.sh`, `gen-finish.sh`, `post-cure.sh`, `r9-check.sh` | the phase drivers (`r9-check.sh --selftest`, `post-cure.sh --selftest` are offline) |
| `scripts/check-host.sh` | read-only one-host check with one verdict and exit code, local (as root) or over one ssh connection; no config needed (`--selftest` offline) |
| `scripts/stage-official-c7.sh` | fetch + signature-check the CentOS 7 keyutils-libs RPM on the clean host, stage the library |
| `scripts/vmcycle.sh` | new qemu process per VM (managedsave + start), prewarm mode |
| `scripts/sweep.sh` | read-only multi-host detection (five detectors, verdict classes, daily-check state) |
| `scripts/deploy-detectors.sh` | update the installed daily check on hosts that already have it (dry run by default; `APPLY=1`, `RUN_SERVICE=1`) |
| `scripts/key-swap.sh` | replace stolen SSH keys without lockout, host or LXC container mode, optional RevokedKeys (dry run by default; `--selftest` offline) |
| `scripts/entry-window.sh` | read-only: logins around the implant's ctime, attacker IPs, stolen-key fingerprints |
| `scripts/analysis/` | evidence host only: `elfparse.py`, `decblob.py` (config blob decryptor), `DecompileAll.java` (Ghidra headless) |
| `scripts/rs-templates/` | restart scripts that worked: Ubuntu cPanel, EL9 cPanel (mail host), CentOS 7 cPanel DNS, SolusVM CentOS 7 node |
| `scripts/live_survey.py` | read-only host survey (JSON) |
| `references/*.md` | implant, host classes, VMs/containers, official hashes, traps, post-cure |
| `assets/config.example.sh` | operator config template |
