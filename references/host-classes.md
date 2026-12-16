# Host classes: what to restart and how

Read the section for the host before writing its restart script (`scripts/rs-templates/` has working examples). General
rules for every restart script:
- run it from clean session B (after the relink and two clean fresh logins); maps read there are truthful;
- infrastructure first (no customer impact), then customer-facing services one at a time, each followed by a check
  (site HTTP code, IMAPS banner, SMTP banner, WHM/API code, DNS answer, VM count);
- after each restart, check that the unit's NEW processes (including child cgroups, e.g. `user@0.service/init.scope` on
  cgroup v2) no longer map the implant, and record a failure when they still do or the unit is down;
- recover a unit that a vendor restart script left down: `systemctl reset-failed U; systemctl start U`;
- bound every wait by time, not by iteration count (a hanging `curl -m 8` x 120 = 17 minutes of silence);
- end with `RESTARTS-OK` or `RESTARTS-FAILED:<list>`; gen-finish.sh reports it.

## Contents
- Ubuntu 22.04/24.04 (plain, Apache, OpenVPN)
- Ubuntu + cPanel
- AlmaLinux 9/10, EL9 + cPanel (incl. mail hosts)
- CloudLinux 9 + LiteSpeed + CageFS
- CentOS 7 cPanel (DNS-only and full)
- CentOS 7 / Alma 8 SolusVM KVM nodes
- Virtualizor (libvirt Ubuntu, LXC Alma 9)
- mailcow / docker hosts
- Physical servers without a console

## Ubuntu 22.04 / 24.04

- **sshd master maps the implant** (OpenSSH 8.9/9.6 is not split): `sshd -t && systemctl restart ssh`. KillMode=process
  keeps existing sessions; Ubuntu 24.04's `ssh.socket` keeps port 22 open during the restart.
- Typical mapped units: packagekit, fwupd, udisks2, postfix@-, apache2, php-fpm, `user@0` (its `(sd-pam)` was started from
  an infected login). `user@0` fails a plain restart: `systemctl restart user@0 || { reset-failed; start; }`.
- NetworkManager: accept as a residual unless you have a console (a restart risks the network).
- unattended-upgrades/needrestart: pause `apt-daily.timer` and `apt-daily-upgrade.timer` for the window (gen-apply.sh
  does it and records them; post-cure.sh starts them again). `unattended-upgrade-shutdown --wait-for-signal` is always
  running and is not package activity.
- Apache: `apache2ctl -t`, then a full `systemctl restart apache2` (a graceful reload keeps the infected parent).

## Ubuntu + cPanel

- cPanel's root crontab is `/var/spool/cron/crontabs/root` on Ubuntu. `upcp --cron` may run hourly (`1 * * * *`) plus
  `upcp --security`; start the apply 9-40 minutes after the scheduled minute (gen-apply.sh enforces this).
- Mapped: `ssh.service` (master), httpd, ea-php8x-php-fpm, dovecot (auth + imap), `cpanel.service` (cpsrvd),
  cpanel_php_fpm, rpcbind, sw-engine, wp-toolkit (background + scheduled), packagekit, user@0.
- cpsrvd re-executes in place: judge it by its maps, not its pid. `/scripts/restartsrv_cpsrvd`, then `--hard` if it
  still maps.
- Check after each step: site via `curl --resolve dom:443:IP`, WHM `https://127.0.0.1:2087/`, IMAPS banner on 993.
- Template: `rs-templates/rs-ubuntu-cpanel.sh`.

## AlmaLinux 9/10, EL9 + cPanel

- OpenSSH 9.9 is split (sshd / sshd-session / sshd-auth): **the master does not load libkeyutils**, only each new
  sshd-session does. No master restart; `--trigger-sshd` (`sshd -t`) does not exercise the respawn path - a fresh login
  during the watch does (gen-apply.sh opens one).
- If a fresh login's own processes still map the implant after the relink, stop and investigate; a restart cannot fix it.
- Mapped (cPanel): auditd, gssproxy, rpcbind, sw-engine, wp-toolkit x2, cpanel_php_fpm, ea-php*/alt-php* FPM, httpd,
  dovecot, exim, clamd, user@0 (`init.scope` under `user@0.service` on cgroup v2).
- **auditd:** `service auditd restart` (systemctl refuses to stop it). First `auditctl -s`: with `failure 2` a stuck
  restart can panic the kernel - skip it and ask. Also skip when any `*_action` in auditd.conf is `halt`/`single`.
- Mail host: check listening mail ports (25/465/587/110/143/993/995/4190/2096), `exim -bpc`, `doveadm who`, SMTP and IMAPS
  banners and the exim paniclog before and after each mail restart. clamd last, `--no-block`, wait for a NEW pid and
  its socket (30-90 s signature load).
- tailwatchd/chkservd may be down: nothing auto-recovers a failed unit, so your script must.
- An EL host can have a stray `/var/lib/dpkg`; then ebury_maps picks the wrong package DB. Check `ls /var/lib/dpkg/info | wc -l`.
- Template: `rs-templates/rs-el9-cpanel-mail.sh`.

## CloudLinux 9 + LiteSpeed + CageFS

- The CageFS skeleton `/usr/lib64` is a read-only bind of the host's, so it is cured with the host. Cages are checked
  through `/proc/PID/root` by the tool.
- Per-user lsphp parents (suEXEC daemon) survive `lswsctrl stop/start`, and their forked children inherit the implant:
  `pkill -TERM -x lsphp`.
- `lswsctrl start` from an SSH shell leaves LiteSpeed in user.slice while `lshttpd.service` is failed. Do: chkservd
  unmonitor, `lswsctrl stop`, `systemctl reset-failed lshttpd; systemctl start lshttpd`, monitor again (~2 s outage).
- Old alt-php FPM units without pools fail on restart and serve nothing: `reset-failed`.

## CentOS 7 cPanel (DNS-only and full)

- Python: `/usr/bin/python -E -s -S` (2.7). hashlib would load libkeyutils through libssl->krb5, so the tool hashes in pure
  Python until the relink - slow but correct.
- **Always restart the sshd master** (`FORCE_SSHD=1`): older generations (libllz564) in it are invisible to `--whoami`.
  Use `--deep` for dry run and verify.
- systemd 219: no `systemctl show --value`; use `systemctl show -p X U | cut -d= -f2`. cgroup v1:
  `/sys/fs/cgroup/systemd<ControlGroup>/cgroup.procs`.
- **dhclient that maps the implant** (Hetzner cloud style DHCP): `kill -KILL` and relaunch with the identical cmdline from
  `/proc/PID/cmdline` (`setsid $CMD`). Never SIGTERM it, `dhclient -x` or `-r`: the RHEL dhclient-script STOP/RELEASE path
  flushes the interface address. Save address + default route first and restore them if they changed.
- Restart: auditd (gated), gssproxy, rpcbind, `restartsrv_exim`, `restartsrv_cpsrvd`, `restartsrv_dovecot` (lmtp), dhclient.
  Check `dig @127.0.0.1 <zone> NS`, SMTP banner, WHM.
- Template: `rs-templates/rs-c7-cpanel-dns.sh`.

## CentOS 7 / Alma 8 SolusVM KVM nodes

- CentOS 7 nodes may hold the trojan loader family: dry run with `--deep --replace-genuine libkeyutils.so.1.5=<official
  file>:<sha> --expect-sha256 ...`; the helper is the `@UDEV-` rsyslogd; quarantine `/usr/lib64/libkeystats.so` (tool
  2.0.6 does it, refuses the trojan `.1.5` without `--replace-genuine`, and treats the `@UDEV-` owner as an AUTO helper;
  older versions need a manual `mv` into the quarantine + `chmod 000` and kill the "dud" by token).
- Restart order (template `rs-templates/rs-solusvm-c7.sh`): auditd (gated), gssproxy, rpcbind, tuned, postfix,
  libvirtd (running VMs are not affected), `systemctl reload virtlogd` (re-exec; never stop it while VMs run), every
  active `svmstack-*` unit, hand-started php-fpm masters, websockify, dhcpd, LD_PRELOAD drop-ins -> quarantine.
- **libvirt 4.5 (CentOS 7) autostarts every SHUT-OFF domain with autostart=enable on each libvirtd start.** The template
  disables autostart on those domains for the restart, re-enables it afterwards, and shuts down any that still started.
  Otherwise customers' powered-off VMs boot.
- **SolusVM php-fpm8 masters started by hand** live in a root session scope with no unit; their exe shows
  `php-fpm;<hex> (deleted)`. `kill -QUIT <master>`, then start `/usr/local/svmstack/php8/bin/php-fpm --fpm-config
  /usr/local/svmstack/fpm8/php-fpm.conf` (strip both ` (deleted)` and `;hex` from the exe path). Check
  `/usr/local/svmstack/fpm8/socket/web.sock` and that the master's requests (`/var/log/svmstacknginx/access.log`) keep
  getting 200.
- **websockify (noVNC :7706)** is a standalone python daemon. Relaunch with the identical cmdline only when no console is
  established on :7706. Do not restart svmstack-fpm/fpm7 LSB scripts that start an old php-fpm (older SolusVM).
- Alma 8: `/usr/libexec/platform-python -I -S`; libvirt 8 / QEMU 6.2; restores in 1-6 s.
- Count running VMs before and after every step.
- qemu processes keep the implant: VM phase (`vm-and-containers.md`).

## Virtualizor (Ubuntu libvirt, Alma 9 LXC)

- OVS on Virtualizor nodes is `openvswitch.service` (bundled); restart only with 0 bridges (`ovs-vsctl list-br`); VMs use the
  Linux bridge `viifbr0`.
- Look for a planted libguestfs appliance file `*/guestfs/supermin.d/zz-keydepends` (propagation into new VMs) and quarantine it.
- LXC: see `vm-and-containers.md`.
- Hosts with several generations, RATs (nerat/widdow: `/usr/lib/jvm/.cache/jre-runtime.dat`, `java-jre-update.service`,
  `apt-state-monitor.service`) or root password logins from unknown IPs: contain online, then reinstall.

## mailcow / docker hosts

- Containers have their own libkeyutils from their own distro: verify each against the official package, check
  `docker diff`, add them to `/etc/ebury-check/trusted-sha256`. dockerd and containerd were clean; usually only
  `ssh.service` needs a restart on the host. r9-check.sh reads running docker containers' authorized_keys and sshd
  settings from the host (vm-and-containers.md).

## Physical servers without a console

- Two independent fallback sessions (A and A2) for the whole cure: keep both until gen-finish's verify from session B is
  clean, then close both before post-cure.sh (they map the implant; post-cure.sh refuses while either is open).
- Ask the owner to order the provider's KVM (e.g. Hetzner Robot LARA) beforehand, or to accept the risk explicitly.
- Do not change sshd_config, firewall rules or PAM in the same window. Disable password login only after the cure,
  from a clean session, while another session stays open: a drop-in that sorts first, `sshd -t`, reload, then check the
  effective value with `sshd -T` and a fresh `ssh -v` (post-cure.md, Credentials).
- Check for a BMC (`ls /dev/ipmi*`, `ipmitool user list 1`) in the post-cure checklist.
