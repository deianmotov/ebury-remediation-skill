# After the cure: evidence, monitoring, alerts, credentials, people

## Contents
- Evidence and samples
- Monitoring: the daily check, the manual verify, keeping the installed detectors current
- When the daily check alerts (incl. closing a forgotten console login)
- Persistence checklist (r9-check.sh)
- Credentials: register, site key IOCs, API tokens, billing hosts, replacing a stolen key, password login, the entry
  window
- People
- Status vocabulary

## Evidence and samples
- The tool writes everything under `/root/ebury-live-cure-<ts>/` (state before, quarantine, map_files copies of deleted or
  interposing libraries, prekill process captures, MANIFEST with sha256). post-cure.sh tars it to the evidence host (the
  copy's sha256 must equal a tar made on the host, else it STOPs before changing anything) and copies every ELF to the
  samples dir with a byte comparison against the known builds.
- Reading a sample's bytes for analysis is fine; never execute or load one. Analyse only on the isolated evidence host
  (no outbound traffic) with the read-only helpers in `scripts/analysis/`: `elfparse.py` (ELF structure and the
  interposed libc exports), `decblob.py` (the config-blob decryptor with the known builds' parameters) and Ghidra
  headless with `DecompileAll.java`. Parameters and commands: implant.md section 9.
- A new size, differences spread over the file (not one small config range), or a blob that does not decrypt with the
  known parameters means an unknown build: analyse it before calling the host cleaned.
- Reputation services (VirusTotal and the like): look samples up by sha256 only, never upload one. An upload publishes
  the sample and tells its operator that it was found. Per-host builds are usually unknown there: a miss proves nothing.

## Monitoring
- **The daily check** (`scripts/detectors/ebury-daily-check` + `ebury-check.timer`) runs ebury_check2, ebury_deep,
  ebury_maps and implant_maps (timeout 900 s each) and sockets.py with the first interpreter that works (`python3 -I`,
  `/usr/libexec/platform-python -I`, `python -E -s`). It alerts through `/etc/ebury-check/alert.conf` (`ALERT_URL=`,
  optional `ALERT_AUTH=`) on any SUSPICIOUS or MAPPED result, an IOC socket, or a detector without a RESULT line or with
  rc != 0. The alert carries the summary line and up to 8 `!!`/FLAG/HIDDEN/SYMLINK/MAPPED lines per detector. It only logs
  (journal tag `ebury-check`, one `result:` line per run): `RESULT: clean-partial` (ebury_maps without a package
  database; ebury_deep when its raw-vs-libc walk stopped at its budget of 40000 directories), and on every run the NOTE
  lines about credential-handling programs an update replaced (restart them) or the missing database, and ebury_deep's
  `INFO WALK truncated at <dir> ...; roots not reached: ...`. **Without alert.conf it only logs** `ALERT (no alert
  channel configured)` and exits 1: nobody is told.
- The channel must be private (an authenticated push topic, mail, Slack): anyone who finds a public topic sees which
  hosts alert, and when. `/usr/local/sbin/ebury-daily-check --test` runs the detectors once and sends a TEST message.
- **post-cure.sh** installs the detectors (staged in a new root-only `/root/.ebci-<ts>`, sha256-checked against the
  skill's files before install, replaced files backed up to `/root/ebury-cure/detectors-bak-<ts>/`, installed sha256
  printed next to the local one; anything but 8 `same` lines keeps the timer off). The timer is enabled only with
  `ENABLE_TIMER=1`, and only when the host has a usable alert.conf (a regular root-owned file, mode 600 or 400, with an
  ALERT_URL) or `ALERT_CONF_SRC` in the operator config names a local one (regular file, mode 600, an
  `ALERT_URL=http(s)://...` line; copied only to a host that has none, so no token is ever typed on the host). Otherwise
  it STOPs before changing anything, unless `ALLOW_LOG_ONLY=1` (syslog and a failed unit only; a channel that later
  refuses an alert also logs `alert send FAILED` and fails the unit, 03.12.2026). An alert.conf that is
  not root-owned or has any group/other permission (`bad-mode`) is a STOP even with `ALLOW_LOG_ONLY=1`: the wrapper
  sources it as root. With a channel it runs `--test`: `send FAILED` leaves the timer disabled, and so does a test run
  whose `result:` line is not all clean / clean-partial / SKIPPED with `sockets:none` (the message that went out was
  then the real alert, titled `POSSIBLE EBURY (during --test)`); otherwise it prints `CONFIRM: a TEST message ...` -
  check that the message really arrived.
- **Re-cured hosts.** post-cure.sh installs the current wrapper even without `ENABLE_TIMER=1`, and a timer enabled by an
  earlier install stays enabled. An older wrapper may have alerted through a URL written in its code; the current one
  only logs without alert.conf, so the re-cure of a re-infected host can silently turn its alerting off. post-cure.sh
  2.0.9 says so: `!! the timer was ALREADY enabled ... only LOGS` (give the host an alert.conf, run
  `ebury-daily-check --test`, confirm the message), `!! ... the wrapper sources it as root` (an unsafe alert.conf),
  `!! ... NOT installed cleanly` (the old detectors keep running).
- **ebury_check2's hidden-file comparison is blind under the timer.** It sees a hidden name only when its own process has
  the implant loaded (started from an infected session, or pulling libkeyutils in through its own libraries); a process
  started by PID 1 usually has not. Its hwcap/tls and known-trojan checks, ebury_deep (keyutils files on disk),
  implant_maps, sockets.py and the tool's `--verify` do not depend on the hook.
- **The timer does not run the cure tool.** post-cure.sh writes `/etc/ebury-check/baseline.json` only with
  `WRITE_BASELINE=1` (no hard finding, 14 days), and nothing reads it on its own. Run the verify by hand, from a clean
  session, at +1 h, +24 h and before the baseline expires:
  `cd /root/ebury-cure && $PY ebury_live_cure_v2.py --verify --expect-sha256 NAME=SHA --baseline /etc/ebury-check/baseline.json`
  (`$PY`: `/usr/bin/python3 -I -S`; CentOS 7 `/usr/bin/python -E -s -S` and add `--deep`; EL8 without python3
  `/usr/libexec/platform-python -I -S`). RESULT clean / RESIDUAL / SUSPICIOUS / REFUSED = exit 0 / 1 / 2; an expired
  baseline accepts nothing. It also reads `/root/ebury-cure/key-iocs`. Write a new baseline (`--write-baseline FILE
  --baseline-days 14`) only after reading the verify: accept only known residuals (owner screens, known review items),
  never while a hard finding exists.
- rpm upgrade leftovers are NOTEs since 01.12.2026, except credential-handling programs (implant.md section 7). A
  forgotten root login on the local console keeps `login;<hex>` mapped for years: close it (below).
- **Keep the installed detectors current.** Early installs lacked implant_maps and the `@UDEV-` socket pattern, so the
  older libkeystats family went unnoticed by their daily check, and later sets add new FLAG classes. sweep.sh's
  `det=ok|STALE(...)|none` and `tool=ok|STALE|none` columns compare the installed detectors, wrapper and
  `/root/ebury-cure` tool with the skill's files; `daily=OFF(...)` is an installed but unmonitored host. For an enabled
  timer, `alert=NONE` = no alert.conf and no URL in the installed wrapper (it only logs); `alert=HARD-CODED` (2.0.9) = no
  alert.conf, but the wrapper posts to a URL written in its code (an old install, maybe a public topic): it does alert,
  there, until post-cure.sh replaces that wrapper (before 2.0.9 such a host showed `alert=NONE`). To update hosts that
  already run the check: `scripts/deploy-detectors.sh HOSTS_FILE`.
  - Dry run (default): installed vs local sha256, alert channel, timer, allow-maps count, and one direct run of the NEW
    set over stdin (nothing written): `DRY would-update=[...] wrapper=... new-set: ALL=...`. Read the FLAG lines and write
    allow-maps entries (e.g. a packed LiteSpeed `lshttpd`) BEFORE the next timer run, or the host alerts every day.
  - The wrapper is replaced only where alert.conf has an ALERT_URL; elsewhere it is kept. `wrapper=kept(HARD-CODED URL)`
    (or `would-keep(HARD-CODED URL)`) = the kept wrapper has a URL in its code - an old one may post hostnames to a public
    topic: give the host an alert.conf and deploy again, or neutralise that wrapper by hand.
  - Run the detector tests first (under python2.7 too when EL7 hosts are in the list: `python -E -s` on one EL7 host or in
    a centos:7 container, read-only); `APPLY=1` refuses to start when the local tests fail (`SKIP_TESTS=1` skips them).
  - `APPLY=1`: only hosts that already have `/usr/local/lib/ebury-check` (first installs: post-cure.sh or below).
    Staged in a root-only `/root/.ebci-XXXXXXXX`, sha256-checked, backed up to `/usr/local/lib/ebury-check.bak-<date>` (and the wrapper
    to `.bak-<date>`; the first run of a day keeps the pre-deploy state), installed, re-checked, then each detector run
    once DIRECTLY with nice/ionice. The wrapper is replaced only where alert.conf has an ALERT_URL
    (`kept(no-alert-channel)` elsewhere, so alerting is never silently lost). Timer state is reported (`UNMONITORED`),
    never changed. The service is not started (a service run can alert on a race); `RUN_SERVICE=1` starts it once, only
    when every direct run was clean.
- **First install on a host that needs no cure** (never infected, rebuilt, new): deploy-detectors.sh only updates
  existing installs and post-cure.sh needs a cure run, so install by hand, as root: copy the eight files of
  `scripts/detectors/` (the five detectors, `ebury-daily-check`, `ebury-check.service`, `ebury-check.timer`) into a new
  root-only directory, compare their sha256 with your local copies, install them where post-cure.sh does
  (`/usr/local/lib/ebury-check/*.py` 0644, `/usr/local/sbin/ebury-daily-check` 0755, the two units in
  `/etc/systemd/system/`), `systemctl daemon-reload`, give the host `/etc/ebury-check/alert.conf` (root, 600), run each
  detector once directly, then `ebury-daily-check --test`, and `systemctl enable --now ebury-check.timer` only when that
  run's `result:` line is clean and the message arrived. deploy-detectors.sh keeps it current from then on.

## When the daily check alerts
The alert reads `<host>: POSSIBLE EBURY` (title `Ebury check: <host>`) with the summary line, e.g.
`ebury_check2:clean ebury_deep:clean ebury_maps:SUSPICIOUS implant_maps:clean`, and the detail lines. Installs made before
the skill's wrapper may word it differently; the journal tag `ebury-check` is the same.
1. **Read, don't act.** `journalctl -t ebury-check --since -3d -o short-iso` (one `result:` line per run, plus the NOTE
   lines). Do not start `ebury-check.service` by hand (it sends another alert) and do not start a cure on an alert alone.
2. **Run the detectors directly, read-only:** `scripts/sweep.sh` with a one-line hosts file (all five over stdin, nothing
   written, plus the daily/det/tool columns), or on the host as root `python3 -I /usr/local/lib/ebury-check/ebury_maps.py`
   (CentOS 7 `python -E -s`; EL8 without python3 `/usr/libexec/platform-python -I`). rc=126 on every detector means the
   interpreter variable was empty (a caller error). Read the whole output, not the summary.
3. **Infected -> Phase 1 of SKILL.md:** ebury_check2 SUSPICIOUS (hidden file/PID/link, `FLAG keyutils file inside a
   hwcap/tls directory`, `FLAG known trojan libkeyutils`), an IOC socket, implant_maps MAPPED, an ebury_deep `!!` line for
   a setuid/setgid keyutils file, an Ebury-style extra library file (`.2`), a keyutils file of a known implant size
   (`<N>-byte keyutils file`: 64600, 67480, ...), a hidden
   file/PID/socket, a known trojan or hwcap/tls keyutils file, or a process mapping an Ebury-style library, or an
   ebury_maps FLAG that `carries an Ebury marker`. sweep.sh prints `INFECTED(...)`.
4. **`SUSPECT(maps:keyutils)`** - an ebury_maps FLAG naming keyutils/keystats/llz5 without a marker (e.g. a deleted keyutils
   at a packaged path that differs from the installed file): an update not followed by restarts, or a replaced implant.
   Compare the installed file with the official package (official-hashes.md), restart the holders with the owner's OK,
   sweep again. Never dismiss it as noise.
5. **Other ebury_maps FLAGs (`review(maps)`)** - implant.md section 7:
   - EL7 `path;<hex> (deleted)`: the old inode of a file an rpm update replaced, held by a process started before the
     update. Check that the hex is the package's transaction (`printf %x $(rpm -q --qf %{INSTALLTID} -f PATH)`, plus
     `yum history` / `/var/log/dnf.log` on EL7) and that the holder started before it (`ps -o lstart= -p PID`).
     Credential-handling programs (sshd, ssh*, login, su, sudo, passwd...) stay FLAGged on purpose - a trojaned one that a
     later update replaced looks the same: restart the holder with the owner's OK, or verify the deleted file against the
     official old package and list it in allow-maps.txt (implant.md section 7).
   - `ANONYMOUS executable memory starts with an ELF header`: a packed vendor program (verify it, allowlist its exe) or a
     reflectively loaded one; executable memfd: JIT runtimes, see section 7.
   - DELETED code outside the system dirs with nothing at its path now, or code in a directory that never holds code:
     treat it as an incident until explained (a deleted 2024 build was found this way).
6. **Other ebury_deep `!!` lines (`review(deep)`):** LD_PRELOAD in an environment (a snap app's own `bindtextdomain.so`,
   implant.md section 7; a harmless carrier in an LXC init until a full stop/start), dpkg MISMATCH, ld.so.cache,
   module mismatch, `libkeyutils file not trusted` (compare it with the official package). Read them; never count them
   as clean.
7. **No verdict:** `INCOMPLETE` / `no result, rc=N` = a detector failed (timeout, python missing, empty interpreter): not
   clean, fix it and run again. `partial(maps)` / ebury_maps `clean-partial` = `rpm -qal` failed or listed < 1000 files:
   find out why (a damaged rpm database deserves a look of its own). `partial(deep)` / ebury_deep `clean-partial` = its
   raw-vs-libc walk stopped at the 40000-directory budget (`INFO WALK truncated at <dir>`; it walks /tmp, /dev/shm,
   /run, /boot, /etc, the lib dirs and /root first, /usr/local and /home last): the roots after the cut were not
   compared. On a big shared host compare the rest by hand or run ebury_check2 from an infected-looking session.
8. **Check the installed set** (`det=`/`tool=` in the sweep, or a deploy-detectors.sh dry run): an old set misses whole
   families.
9. After the fix (restart, allowlist entry - both the owner's call), run the detector directly again; the next timer run
   must log a clean `result:` line.

### Closing a forgotten console login (`login;<hex>`)
A root login on the local console (tty1) from before an update keeps the old `login` (and its shell) mapped for years.
Find it with `loginctl list-sessions` (TTY column) and `ps -t tty1 -o pid,lstart,stat,cmd`, and make sure no interactive
tool (virsh, an editor) is in the middle of something. With the owner's OK: `loginctl terminate-session <N>` (SIGTERM;
everything usually exits within seconds). Use `loginctl kill-session <N> --signal=SIGKILL` only if processes
survive. Check that getty respawned from the current binary (`readlink /proc/$(systemctl show -p MainPID getty@tty1 |
cut -d= -f2)/exe` shows no `;<hex>` and no `(deleted)`), then run ebury_maps directly again. Look for the same on other
hosts: `ps -C login -o pid,lstart,tty`.

## Persistence checklist (r9-check.sh, read-only)
`scripts/r9-check.sh NAME HOST PORT` runs from session B (a fresh login when B is closed). Nothing on the host is changed
and nothing inside a container is executed. The full output goes to `$EBURY_LOGDIR/<name>-r9.txt`; the screen shows at
most 40 lines per section plus every line flagged `<<<`, and the number of flagged lines. `r9-check.sh --selftest` tests
its helpers offline.
- **`SINCE=YYYY-MM-DD`** (default `FIRST_INFECTION` from the config) starts the cron/at/rc/systemd window (by ctime, newest
  first) and appears in the headers. Unset = every file is listed, with a loud warning. Use the earliest infection you
  know: a window that starts in this year misses persistence planted by an older generation.
- **Keys:** every authorized_keys file (root, `/etc/ssh/authorized_keys`, `/home*`, `/var/lib/*`) with each key's
  fingerprint, type, `from=`/`command=`/`environment=` flags and comment, matched against the built-in attacker keys and
  `STOLEN_KEY_FPS`: `<<< ATTACKER KEY`, `<<< STOLEN KEY`, `<<< stolen key, restricted by from= (review)`, `<<< review
  key`. Every non-default AuthorizedKeysFile entry of `sshd -T` is `<<< review: non-default AuthorizedKeysFile` (as in
  containers) and its files are read: relative and `%h/` ones under /root, /home*/* and /var/lib/* (other homes by
  hand), absolute ones as written (`%u`/`%U` = every user); `%h` inside a path is left to you. Symlinked or non-regular
  key files are reported, not read. Root key files modified after SINCE are review items.
- **Containers** (running LXC and docker): authorized_keys, sshd settings, `/etc/ld.so.preload` and LD_PRELOAD counts,
  read from the node after an identity check - vm-and-containers.md.
- **`R9_SCRIPT=/path`**: an unattributed root script, described by its shape (size, owner, times, interpreter, commands,
  hosts it contacts, risky patterns, files that reference its name); its content is never printed (it may hold
  credentials). No default: unset = skipped.
- Transient and control units (system and per user) with LD_; `/etc/ld.so.preload`, LD_ in units/profile/environment;
  cron/at/rc in the window; **PAM without a date filter**: every `pam_*.so` that no package owns, `rpm -V` / `dpkg
  --verify` failures of the owned ones, and pam.d lines with an absolute module path or pam_exec; `sshd -T`
  (PermitRootLogin, PasswordAuthentication, AuthorizedKeysCommand); accounts with UID 0 besides root (also in each
  container's `/etc/passwd`; one with home `/root` shares root's authorized_keys); BMC/IPMI users; libguestfs
  supermin.d; kernel taint; dpkg data on an EL host; every process still mapping an implant; IOC sockets.

## Credentials
Treat as stolen everything that passed through an infected host since the first infection (ctime of the implant, and
the earliest generation found): root and user passwords, SSH private keys on disk and in agents, host keys, mail
passwords, cPanel/WHM/reseller passwords and API tokens, DB passwords in configs, panel API keys, backup credentials
(storage boxes, backup servers), VPN user secrets. Rotate each host's own root password as soon as that host is cured
(SKILL.md Phase 7): re-infections have come through root password logins with passwords stolen before the cure.

- Build a **shared-secret register**: secret -> every host holding it. Rotate a secret only after every holder is cured;
  rotating earlier hands the new value to the implant (a key rotated too early is simply stolen again).
- **Site key IOCs:** put every key you know to be stolen (your own keys that sat on an infected host or in an infected
  ssh-agent), every unknown key you find and this incident's attacker keys into `STOLEN_KEY_FPS` in the operator config,
  and the first infection date into `FIRST_INFECTION`. The tool (dry run, `--verify`) and r9-check.sh flag them from then
  on; without them only the built-in attacker keys are matched, so gen-dry.sh and node-dry.sh STOP while either is
  empty and r9-check.sh while `STOLEN_KEY_FPS` is (without a date it lists every cron/at/rc file, with a warning),
  unless `NO_SITE_IOCS=1` says the fleet really has none. Format: implant.md section 1.
- Root keys between hosts without `from=` are lateral paths: list them, restrict or remove after the cure.
- `from=` does not make a stolen key harmless. When someone offers it from another address, sshd logs `Authentication
  tried for <user> with correct key but not from a permitted host`: proof that the private key is in other hands.
  Search every host's auth log and journal for that line; rotate the key.
- Containers and VMs with their own sshd (VPN, DNS, panels, payment servers) often hold the fleet's admin keys, and a
  host-level sweep does not reach them: a container's root authorized_keys can still hold only the stolen key after a
  fleet-wide swap. r9-check.sh lists them from the node; key-swap.sh has a container mode.
- **A password change does not revoke API tokens.** WHM API tokens (`whmapi1 api_token_list`) keep working after the
  root password is rotated, and one without an expiry and with all ACLs is a root credential. Revoke every token that
  existed during the infection or sat in a compromised database (`whmapi1 api_token_revoke token_name=...`), create new
  ones with an expiry and the narrowest ACL, and update what uses them (billing server records). Panel API keys and
  webhook secrets likewise.
- Host keys: regenerate after the cure if the owner accepts the known_hosts churn.
- **Billing and provisioning hosts** (WHMCS and the like) hold every customer's secrets: welcome e-mails with server
  root passwords in the sent-mail log, module logs, the encrypted server/registrar/gateway passwords next to the key that
  decrypts them in the config file, panel API keys, WHM tokens. Such a host need not carry the implant: a stolen key is
  enough. An attacker with root on one can query the mail log, write thousands of customer root passwords to a file
  under /root and fetch it over SFTP. Look for such files and parser scripts, read the database slow log (it keeps the
  SQL text), treat everything the billing system stores as stolen, and give the owner the facts for the customer
  notification.
- Easy to miss in the register: certbot DNS-plugin credentials (`/root/.secrets/*.ini`, often an account-wide key shared
  by several servers), git or registry passwords typed during deploys, backup-target passwords in scripts, the database
  password in the billing config.

### Replacing a stolen key (`scripts/key-swap.sh`)
1. **Consumers first.** Find everything that uses the stolen private key (cron jobs and automation on other hosts,
   backup jobs, panels). Replace that key file at the same path and update known_hosts there, or they break silently.
2. **Inputs.** One file with the stolen PUBLIC keys (full lines: removal and RevokedKeys need the blob, a fingerprint is
   not enough), one with the new key lines (automation keys with `from="..."`). The script refuses empty files,
   fingerprint-only lines, short blobs and a key that is in both lists.
3. **Dry run** (default): `key-swap.sh NAME USER HOST PORT NEW_PUBKEYS STOLEN_PUBKEYS` lists every authorized_keys file
   (AuthorizedKeysFile from sshd_config incl. Include and Match blocks, authorized_keys and authorized_keys2 of every user,
   `/etc/pve/priv/authorized_keys`), its keys and where the stolen ones are.
4. **`APPLY=1 NEW_KEY=<new private key>`:** backs up every file to `/root/ebury-cure/key-swap-<ts>/` (MANIFEST with
   sha256 and inode); appends the new keys; proves a FRESH login with NEW_KEY on a separate connection (if that fails,
   nothing is removed); removes every line whose key blob equals a stolen blob (whole-token match, never by fingerprint
   or comment) from every file, rewriting in place (same inode, owner and mode; host mode resolves symlinks); proves
   NEW_KEY again; then proves that the stolen key is REFUSED (`STOLEN_KEY=<stolen private key>`, automatic when the
   login key is itself stolen). Do not skip the negative test: without a stolen private key the last line reads
   `OK (negative test NOT run)`, and `OK (negative test inconclusive: ...)` when that login neither worked nor was
   refused - neither is a full pass. Proof logins read no ssh config (`-F /dev/null`, so only the key under test is
   offered; an IdentityFile in `~/.ssh/config` would otherwise be offered too); the host name and known-hosts settings
   come from `ssh -G`, anything else (ProxyJump, old-server options) goes in `SSH_EXTRA`.
   **The change session** (an ssh ControlMaster) is closed after a full pass and after any failure BEFORE the removal
   (nothing was removed; the new key may stay added). After a failure AFTER the removal it stays OPEN and the `RESULT`
   line prints the full restore command (`RESTORE=... APPLY=1 EBURY_CMDIR=... LOGIN_KEY=... [SSH_EXTRA=...] [CT=...]
   key-swap.sh <same arguments>`), which reuses that session: do NOT close it first, the login key may be one of the keys
   just removed. It closes itself after 30 min without a client (ControlPersist=30m; the deadline is printed).
   The negative login runs with `ssh -v`: `Server accepts key` is a FAILURE even though ssh then prints `Permission
   denied` (the server still authorizes the key; only this client could not sign); a key that was never offered or that
   the client could not use is inconclusive, and so is a refusal when the stolen key needs a passphrase or ssh config to
   sign (encrypted and not in the agent of `SSH_AUTH_SOCK`; UseKeychain/IdentityAgent are not read): `ssh-add` it first.
   `SSH_EXTRA` comes before the `ssh -G` values, so its host-key options (`StrictHostKeyChecking=accept-new`,
   `UserKnownHostsFile=...`) apply to the proofs as to the change session. With `CT_NO_LOGIN=1` nothing is proven: the
   line reads `DONE (CT_NO_LOGIN=1, no login proof)`, never OK - log in to the container yourself.
   Output: `RESULT <name> OK`, `OK (negative test NOT run)`, `OK (negative test inconclusive: ...)`, `DONE (CT_NO_LOGIN=1,
   no login proof)`, `DRY-RUN`, `STOP: ...` (nothing removed), `!! ...` (after the removal: session kept and restore
   command printed, or the stolen key still logs in or is still accepted), `restored`, `restore FAILED`; log
   `$EBURY_LOGDIR/key-swap-<name>-<ts>.txt`.
5. **By hand**, never `sed -i`: it replaces a symlink such as Proxmox's `/root/.ssh/authorized_keys ->
   /etc/pve/priv/authorized_keys` with a plain file. Remove by blob (`grep -vF -- "<blob>"`; an empty pattern matches
   every line and empties the file) and write back in place with `cat tmp > file`.
6. **Old OpenSSH (5.x)** has no ed25519: keep an RSA replacement ready and pass
   `SSH_EXTRA="-o PubkeyAcceptedKeyTypes=+ssh-rsa -o HostKeyAlgorithms=+ssh-rsa"`.
7. **Containers:** `CT=<lxc name> CT_IP=<its address> CT_UTS=<its lxc.uts.name>` - USER@HOST:PORT is then the node. The
   container is identified on the node (lxc-info init pid and IPs, `lxc.uts.name` from the LXC config, not /etc/hostname)
   and re-checked before the removal; its files are edited through `/proc/<init>/root` without following any symlink, and
   no container binary is run. Proof logins go to `CT_USER@CT_IP:CT_PORT` (default root, 22; `CT_JUMP=1` through the node;
   `CT_NO_LOGIN=1` when the container has no reachable sshd).
8. **Software that rewrites authorized_keys** (vendor docker tooling such as a payment server's helper, cloud-init, a
   provider rebuild that installs a project key, Proxmox cluster sync) puts the stolen key back: removal is not enough.
   `REVOKE=1` (host mode) writes the stolen public keys to `/etc/ssh/revoked_keys` (root, 0644) BEFORE it adds `RevokedKeys`
   through `/etc/ssh/sshd_config.d/05-ebury-revoked-keys.conf` - sshd refuses every public key when RevokedKeys names an
   unreadable file - then runs `sshd -t`, checks the effective value with `sshd -T`, reloads, proves a fresh login and
   rolls back on any failure. It refuses when RevokedKeys is already set elsewhere (maybe a KRL) or sshd_config has no
   Include of sshd_config.d (EL7): do those by hand in the same order.
9. A `command="..."` key whose command can rewrite authorized_keys (such vendor helpers) is a full root key: rotate and
   sweep it like one.

### Disabling root password login
After the cure, from a clean session, with another session open:
- Put `PasswordAuthentication no`, `KbdInteractiveAuthentication no` (`ChallengeResponseAuthentication no` on older
  OpenSSH) and `PermitRootLogin prohibit-password` (`without-password` on old OpenSSH) in a drop-in that sorts FIRST,
  e.g. `/etc/ssh/sshd_config.d/00-ebury-keys-only.conf`: sshd keeps the first value it reads, so a vendor
  `50-cloud-init.conf` with `PasswordAuthentication yes` beats a `99-` file. Check that sshd_config `Include`s the
  directory before its own settings. CentOS 7's sshd_config has no Include: edit it directly, after a backup.
- `Match` blocks can override the global value: read them.
- cPanel ships `sshd_config.d/000-cpanel-options.conf`: a `00-` file sorts before it (`-` sorts before `0`), a `01-`
  file does not. WHM and cPanel logins (cpsrvd, port 2087) check the root password whatever sshd says: rotate the
  password as well, and read `/usr/local/cpanel/logs/session_log` (new sessions and how they logged in) and `login_log`
  (failures) for root logins from unknown addresses.
- Back up, `sshd -t` (syntax only), reload, then confirm the effective values with
  `sshd -T | grep -iE '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '` (for Match blocks:
  `sshd -T -C user=root,host=x,addr=<ip>`) and with a fresh `ssh -v` that the server offers only `publickey`. Close the
  other session only then.

### Which credential came first (`scripts/entry-window.sh`, read-only)
`entry-window.sh NAME HOST PORT CTIME_EPOCH [PRE_H POST_H]` (CTIME_EPOCH: `stat -c %Z` of the implant, or the ctime the
tool printed converted with `date -u -d '...' +%s`; session B when open, else a fresh login). It prints where the auth
logs and the journal start, the Accepted / Failed / Invalid user / session-opened lines from PRE_H (default 6) hours before
to POST_H (default 1) after the ctime (rotated and .gz logs included), wtmp logins of that day and the day before, every
login from `ATTACKER_IPS` at any time (a trailing dot = a prefix), and `Accepted publickey` fingerprints matched against
`STOLEN_KEY_FPS`. Output: `$EBURY_LOGDIR/<name>-entry-window.txt`. The key or password used around the ctime is the first
to rotate. An empty window proves little: backdoor logins write no auth-log entry, and logs rotate away.
After root password logins the operator of the later build also cleaned up: it emptied `/root/.bash_history` and set the
mtime back (the ctime shows the day), cut lines out of the auth log and `audit.log` (look for gaps in the audit serial
numbers) and recreated wtmp and lastlog. A persistent journal was the only intact record: read `journalctl -u sshd`
(`-u ssh` on Debian/Ubuntu) even when the files look complete.

## People
- Customer notification (compromised mailbox passwords, VMs on infected hypervisors, a guest that received a payload
  through an exposed console) and GDPR assessment are the owner's decisions; prepare facts: what, since when, what data
  could be read, what was done.
- Ask before suspending a customer service or opening a ticket; draft the text and let the owner approve it.

## Status vocabulary
- **Contained:** no implant file, no process maps it, helper dead, no IOC socket; residuals listed in a baseline.
- **Cleaned:** contained, plus owner sessions gone, R9 passed, unknown samples analysed, verify clean at +1 h and +24 h,
  credentials rotated.
- **Reinstall recommended:** several generations, a forged "genuine" library, RATs, root password logins from unknown
  sources, or an unexplained component.
