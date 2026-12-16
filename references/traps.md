# Traps that cost time on real hosts

## Operator side
- **zsh** (macOS default) does not word-split `$K` or `set -- $var`: run every driver with `bash`. macOS bash is 3.2: no
  `declare -A` (a launcher using it sent every node's job to the last host); use a here-doc list.
- An inner `ssh -n` with a heredoc on stdin loses the heredoc.
- **A plain `ssh -o ControlPath=X -o ControlMaster=no host` silently makes a DIRECT login when the master is gone**, with
  `~/.ssh/config` defaults: no BatchMode, maybe a password prompt to an infected sshd. Always pass the full option set
  (`$K` in the drivers: BatchMode, IdentitiesOnly, the key) to mux clients, and check `-O check` before long steps.
- Stale ControlPath sockets of a dead master: remove the file before opening a new master, or ssh disables multiplexing.
- **Claude Code's safety check blocks `rm` inside `bash -c` and ssh one-liners.** Use script files, or `mv` into the
  quarantine. Never work around the check.
- Keep run logs and samples out of iCloud/Dropbox-synced folders.
- Independent verification agents left scratch files on servers despite "read-only": tell them "no `>` redirection on
  the server, no files in /tmp or /dev/shm", and check afterwards. `tail -F | while ...` monitors leave `tail` running.

## Gates and logs
- **Never chain apply && finish.** On one host the apply refused and the finish restarted services on the still-infected host.
- **`journalctl -o cat` strips leading blanks**: gate regexes on the apply log must not assume the tool's indentation.
- Unit exit status 2 after an apply is normal (soft findings); gate on `Post-fix file check: CLEAN`, the signal lines,
  no `!! still alive / RESPAWN / KILL STOPPED`, and `== IOC sockets: none`.

## Package activity
- Ubuntu's `unattended-upgrade-shutdown --wait-for-signal` runs permanently (comm `unattended-upgr`); not package activity.
- cron shells such as `sleep ...; yum update` match a naive cmdline grep.
- EL8/EL9 `dnf-makecache.timer` runs a short `dnf` metadata refresh: pkg_busy then STOPs gen-finish.sh before the
  restart script (`STOP: package activity; restarts NOT started`, nothing changed). Wait a minute and run it again.
- **cPanel `upcp` rewrites its process title** to `cPanel Update (upcp) - Master/Slave` and runs under
  `sh -c (fix-cpanel-perl; upcp --cron)`: a comm-only or argv[0]-basename check misses it. Match the full cmdline for
  `upcp|updatenow|cPanel Update`.
- ldconfig (package triggers) re-points the SONAME link at the `.2` while it is in a library directory.

## systemd / OS
- CentOS 7 systemd 219: no `systemctl show --value`; `-p Type=forking` is refused for transient units.
- systemd >= 236 keeps `systemd-run` units as full files in `/run/systemd/transient/` (also per user in
  `/run/user/<uid>/systemd/transient/`); 219 uses `.service.d/50-Environment.conf` drop-ins. Both may carry LD_PRELOAD.
- Some hosts lack `hostname` or `bc`: use `ip -4 -o addr` and awk.
- Helper in `init.scope` (born at boot): the tool protects init.scope; `--allow-init-helper` with the explicit token.
- `user@0` fails `systemctl restart` on Ubuntu: `reset-failed` + `start`.
- RHEL dhclient-script flushes the interface address on STOP/RELEASE: SIGKILL + identical relaunch instead.
- auditd with `failure 2`: a stuck restart can panic the kernel.
- rpm upgrade leftovers `path;<hex> (deleted)`: strip `;hex` before reusing an exe path.
- A unit stuck in `activating (auto-restart)` is down, but `systemctl --failed` does not list it: after restarts check
  `systemctl list-units --all --no-legend | grep -E 'failed|auto-restart'` and `systemctl show -p NRestarts UNIT`.
  systemd < 235 (EL7: 219, older containers) has no NRestarts (it prints nothing): use `systemctl status UNIT`
  (`activating (auto-restart)`) or count the unit's start lines with `journalctl -u UNIT --since -1h`.
- Raw-vs-libc comparisons race on busy hosts (MariaDB `#sql-temptable-*` in /tmp, cPHulk unix sockets): the detectors
  re-check a raw-only name/socket after 0.5 s; a rootkit-hidden one stays raw-only. Starting `ebury-check.service` by hand
  sends a real alert if anything is found - verify with direct detector runs first. The same race made one fleet
  redeploy's service run send a false alert: deploy-detectors.sh runs the detectors directly and starts the service
  only with `RUN_SERVICE=1`.

## Detection
- Hidden-file detectors miss the trojan loader family: always run implant_maps.py and sockets.py too.
- ebury_check2's hidden-file comparison sees nothing when its own process is not hooked (under the timer, or a re-pointed
  link with the `.2` left on disk); ebury_deep and the tool's `--verify` look at the files directly.
- **Running a detector by hand:** `python3 -I /usr/local/lib/ebury-check/<detector>.py` as root (CentOS 7:
  `python -E -s`; EL8 without python3: `/usr/libexec/platform-python -I`). The files are 0644: rc=126 on every detector
  means the interpreter variable was empty (e.g. scraped from the wrapper, where it is set inside an `if`), not a
  detector problem.
- Some CentOS 7 hosts have `/usr/libexec/platform-python` as python 2.7, which rejects `-I`. Probe each candidate with
  `-I -c 1` (the wrapper, sweep.sh and check-host.sh do) before putting it into a one-off script: a fixed
  `platform-python -I` gives no RESULT there.
- Loose implant regex `\.so\.1\.[0-9]+\.2` matches CentOS 7 `libudev.so.1.6.2`; anchor on `libkeyutils\.so\.1\.[0-9]+\.2$`.
- `awk '{print $6, $7}'` on maps prints a trailing space when there is no 7th field: a `\.2$` anchor never matches.
  Use `awk '{ if (NF>=7) print $6, $7; else print $6 }'`.
- On hosts with a forged rpmdb, `--verify --deep` flags EVERY process ("distrusted genuine-named library") until
  `/etc/ebury-check/trusted-sha256` holds the official hash.
- A recent sshd ctime on CentOS 7 is usually a normal `yum update openssh`; check `yum.log` (and `/var/log/dnf.log`)
  before suspecting a trojaned sshd.
- **aarch64:** the cure tool exits 4 (skipped) and ebury_deep prints `SKIPPED`; ebury_check2, ebury_maps, implant_maps
  and sockets.py use the aarch64 syscall numbers. Nothing compares libkeyutils with its package there: check size and
  sha256 against the official package by hand. Never run a raw-syscall program written for x86_64 numbers on aarch64:
  syscall 89 is `readlink` on x86_64 and `acct` on aarch64. On one ARM host such a checker, run as root, had turned
  process accounting on into `libkeyutils.so.1.N` itself: the file kept the package's bytes at its start and grew by
  64-byte acct v3 records (second byte `03`) until the next reboot - a sign of a root visit, not an implant.

## People and access
- cPHulk silently iptables-bans the operator's gateway on busy cPanel hosts; whitelist it first. Parallel logins trip CSF.
- MaxStartups 10:30:100 plus bots drops new connections at random: retry fresh logins a few times.
- Stale root sessions from the operator's own tooling (gpg-agent, md5sum loops, stuck ssh/python) often hold the implant;
  `loginctl kill-session --signal=SIGKILL` (terminate sends only SIGTERM) - with the owner's OK. A forgotten interactive
  console login is different: `loginctl terminate-session` first (it was enough), SIGKILL only for survivors
  (post-cure.md).
- Stolen keys hide in user accounts (cPanel users) and in containers with their own sshd too; `/home2/*` may link to
  `/home`; group-writable authorized_keys are ignored by sshd StrictModes but still evidence.
- `sed -i` on authorized_keys replaces a symlink (Proxmox `/root/.ssh/authorized_keys -> /etc/pve/priv/authorized_keys`)
  with a plain file; `grep -vF "$EMPTY"` empties the file. Use key-swap.sh, or `cat tmp > file` with a checked pattern.
- `RevokedKeys` pointing at a file sshd cannot read makes sshd refuse EVERY public key: write the file first.
- Container identity: `/etc/hostname` and the UTS name can be template leftovers; use LXC name -> init pid, its IP in
  `lxc-info -i` and `lxc.uts.name` (vm-and-containers.md).
- Virtualizor `addvs` ignores `sshkey`; write keys offline into the stopped guest disk.
- Ghidra refuses to start on a JDK older than the one its release names (the field run: Ghidra 12.2 needed JDK 25).
  Check on the evidence host with `java -version` and `analyzeHeadless` (it names the JDK it wants), and point
  `JAVA_HOME_OVERRIDE` in `support/launch.properties` at that JDK. No Jython - use Java GhidraScripts
  (scripts/analysis/DecompileAll.java).
