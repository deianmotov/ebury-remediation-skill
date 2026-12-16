# VMs and containers

## Why

A qemu process started while the host was infected maps the implant (via libvirt/krb5) until that process ends. A guest
reboot keeps the same qemu. Only a NEW qemu process clears it: `virsh managedsave` + `virsh start` (pause, no guest
reboot) or shutdown + start in a window. LXC: the `[lxc monitor]` and the container init started from an infected shell
carry it until a full stop/start.

## vmcycle.sh (KVM/libvirt)

Copy it to the node first and compare hashes, then run it on the node from PID 1, so a dropped SSH can never leave a
VM saved and not started:
```bash
ssh $K -p PORT root@NODE 'cat > /root/ebury-cure/vmcycle.sh && chmod 700 /root/ebury-cure/vmcycle.sh && sha256sum /root/ebury-cure/vmcycle.sh' < scripts/vmcycle.sh
systemd-run --unit=eb-vmcycle-$(date -u +%H%M%S) /bin/bash /root/ebury-cure/vmcycle.sh vmA vmB ...
# options as --setenv: PREWARM_ONLY=1 (prefault only, no pause), CONTINUE_ON_WARN=1, MARGIN_MB=<free disk margin>
```
Per VM: precondition (disk free for the save image minus configured RAM >= MARGIN_MB, default 8192), prefault, then
`managedsave --bypass-cache --running`, `start --bypass-cache` (2 tries, then cold boot as last resort), then checks:
state "running (restored)", new pid, no implant/deleted/stale-inode mapping or LD_PRELOAD in the new qemu, same VNC display
and tap, guest traffic, empty save dir. It stops at the first VM that is not perfect (exit codes in the script header);
`touch /root/ebury-cure/vmcycle/STOP` halts it before the next VM. Progress: `/root/ebury-cure/vmcycle/run.log`.

**Transient domains** (started with `virsh create`, e.g. by some panels): `managedsave` refuses them. Check
`virsh dominfo VM | grep Persistent`; for `Persistent: no` use `virsh save VM /path/img --bypass-cache` + `virsh restore
/path/img --bypass-cache` by hand (same pause, same checks), or define it first with the panel's XML.

Only cycle VMs whose qemu still maps the implant (`grep -E "keystats|llz564|ebury-new|quarantine|keyutils\.so\.1\.[0-9]+\.2"
/proc/<pid>/maps`). Never-infected VMs (started after the cure) need nothing.

### Pauses and swap
- managedsave pauses the vCPUs, then reads all guest RAM. Swapped-out guest pages return by random reads: ~2 MB/s on an
  HDD node -> 163-276 s pauses for 2-3 GB VMs. Prefaulting while the VM runs (`dd if=/proc/PID/mem iflag=skip_bytes,count_bytes`
  over the anonymous rw mappings) cut that to 5-62 s.
- Run `PREWARM_ONLY=1` for the whole node first; it takes minutes, VMs keep running.
- Typical result: 2-4 GB VMs 10-45 s; 8 GB ~50-80 s; a 24 GB VM with 16 GB resident ~160 s.
- **Big VMs:** the precondition uses configured RAM, but the save image is about the resident size (zero pages are
  skipped). Check `virsh dommemstat VM` (rss) and run it alone with a lower `MARGIN_MB` when the disk allows.
- Old->new qemu binary restore works within the same machine type (qemu-kvm-ev 2.12 deleted build -> 2.12.0-44.1).

### Liveness
- Judge by packets the GUEST sends: `virsh domifstat VM <tap>` tx_packets (guest -> host). rx+tx is useless (bridge
  broadcast reaches every tap). A new tap starts at 0 and qemu sends 5 announce frames itself, so ">5" means the guest spoke.
- `guest-silent-45s(was-silent-before)` = the guest did not transmit before the cycle either: not caused by the cycle.
  Confirm it is running (CPU time and rx increasing; `virsh screenshot` read-only) and continue with `CONTINUE_ON_WARN=1`.
- Re-check all cycled VMs 30-60 min later; some guests resume sending only after minutes.

### libvirt traps
- libvirt 4.5 (CentOS 7) autostarts shut-off domains with autostart=enable on every libvirtd start. Before restarting
  libvirtd: `virsh autostart --disable` on every SHUT-OFF domain that has it, restart, then `virsh autostart` them again.
  If one still came up, shut it down gracefully (it was off before).
- `systemctl reload virtlogd` (re-exec), never stop/restart it while VMs run - it breaks their log pipes.
- Before any batch: no pending save image in `/var/lib/libvirt/qemu/save/`, no other vmcycle unit active on the node.

### VNC exposure (check while you are there)
Hypervisor panels often listen on `0.0.0.0` for VNC, and hand-defined VMs may have no VNC password: a guest can be
compromised through its console. Audit: `virsh dumpxml --security-info VM | grep "graphics type='vnc'"` (passwd=?) and established sessions
on 59xx/60xx. Adding a password to a running qemu started without one: QMP set_password fails; use `update-device
--config`, `managedsave`, `managedsave-dumpxml --security-info` + passwd, `managedsave-define --running`, `start`
(libvirt 4.5 refuses: "new xml too large" - then firewall the port until the next cold start). Verify with a raw RFB
handshake: the security type list must be `[2]`.

## LXC (Virtualizor)

- Container rootfs libraries are separate: verify them via `/proc/<init>/root` against the container distro's official
  package, add them to `/etc/ebury-check/trusted-sha256`.
- The Virtualizor API `restart` restarts only the container init; the `[lxc monitor]` (its PPID) survives with the implant.
  Use API stop, wait for STOPPED, then start (~20 s).
- A container init started by an infected monitor carries `LD_PRELOAD=libkeyutils.so.1` in its environ (reported as
  CARRIER); inside the namespace it resolves to the container's own genuine library. A full stop/start clears it.
- **Suspended (frozen) containers** - do not unsuspend through the panel (it can email the customer):
  1. `lxc-unfreeze`; 2. `lxc-stop -t 60`;
  3. `systemd-run --unit=eb-lxcstart-X -p Type=oneshot -p RemainAfterExit=yes -p Delegate=yes lxc-start -n X -d`
     (RemainAfterExit keeps systemd from killing the monitor before it moves into `lxc.monitor.X`);
  4. wait until the container's process count settles (~15 s); 5. `lxc-freeze`;
  6. check FROZEN, a new monitor that maps nothing, no LD_PRELOAD in the init; stop the empty transient unit.
- Virtualizor's anti-spoof nft chains match `iifname viifvNNNN`, so they re-apply to the recreated veth automatically.
- **A full stop/start applies config changes the container never saw.** On a cgroup2 host (EL9) the per-container
  `lxc.cgroup.devices.allow = c 10:200 rwm` (TUN) is ignored, while a later `lxc.cgroup2.devices.deny = a` in
  `lxc-common.conf` now applies: OpenVPN/WireGuard-go inside dies with `Cannot open TUN/TAP dev /dev/net/tun:
  Operation not permitted` and the restart loop hides it (a VPN container can stay down for days unnoticed after the
  cure restart). Before the restart, `grep -L 'cgroup2.devices.allow = c 10:200' $(grep -l 10:200 /var/lib/lxc/*/config)`.
  After it, inside each restarted container you own and believe clean (`lxc-attach -n X -- ...` runs its own systemctl):
  `systemctl list-units --all --no-legend | grep -E 'failed|auto-restart'` and `systemctl show -p NRestarts -p
  ActiveEnterTimestamp <vpn unit>`. **A unit in `activating (auto-restart)` or with a growing NRestarts is down even when
  `systemctl --failed` lists nothing** - `--failed` can print `0 loaded units listed` while OpenVPN loops.
  systemd < 235 (EL7 and older containers) has no NRestarts property (it prints nothing): there use `systemctl status
  <unit>` (`activating (auto-restart)`) or count the unit's start lines with `journalctl -u <unit> --since -1h`.
  Fix without a restart: `lxc-cgroup -n X devices.allow "c 10:200 rwm"` (LXC 4.0 adds it to the bpf device program) and
  append `lxc.cgroup2.devices.allow = c 10:200 rwm` to the config.

## Containers that run your own services are hosts too

Containers with their own sshd (VPN, DNS, panels, payment servers) often hold the fleet's admin keys, and nothing that
runs on the node reaches inside them: a container's root authorized_keys can still hold ONLY the stolen key after a
fleet-wide key swap. List such containers as separate rows in the status table and in the key sweep.
- **Identify a container before you change anything in it**, by LXC name -> init pid (`lxc-info -n NAME -p`), its panel
  IP among `lxc-info -n NAME -i`, and `lxc.uts.name` from its config (`/var/lib/lxc/NAME/config`). `/etc/hostname` and
  the UTS name can be template leftovers shared by every container built from one template, and tunnel addresses show up
  in `lxc-info -i` only while the VPN runs. Pids are reused: check again right before a change. After a stop/start
  that could not remove the old cgroup, the init runs in `lxc.payload.NAME-1` (the old `lxc.payload.NAME` stays,
  empty: check `cgroup.events` shows `populated 0`; LXC 3.0 and older on cgroup v1: `/lxc/NAME-1`); the cure tool then
  labels it `lxc:NAME-1`, and r9-check.sh accepts both forms as naming NAME.
- **Read-only from the node: `r9-check.sh`** walks every running LXC container (`lxc-ls --running`) and docker container
  (`docker ps`). It confirms the identity first (own mount namespace; a cgroup that names the container or carries its
  docker id; every reported IPv4 local in its network namespace; an IP or the UTS name matches - the UTS name is read by
  running the HOST's `uname` in the container's UTS namespace). Then, through `/proc/<init>/root` and without following
  any symlink (an absolute symlink inside the container would resolve on the HOST), it prints root's and every /home
  user's authorized_keys with fingerprints and the same attacker/stolen/review labels as the host section, sshd_config
  and sshd_config.d (PermitRootLogin, PasswordAuthentication with the defaults stated when absent, a non-default
  AuthorizedKeysFile), `/etc/ld.so.preload`, LD_PRELOAD in the init environment, the process count, sshd pids and how many
  processes carry LD_PRELOAD. If the init pid changes during the read, the results are discarded. lxd, incus, podman and
  OpenVZ containers are not enumerated (a `<<< review` line says so): check them by hand.
- **Library files** inside containers: the tool's `--verify` checks container library directories from the node, and
  implant_maps / ebury_maps read every mount namespace from the node (containers get ebury_maps' memfd/anonymous-ELF/
  temp-dir checks only). Compare container libkeyutils files with the container distro's official package
  (official-hashes.md) and add them to `/etc/ebury-check/trusted-sha256`.
- **Keys:** `key-swap.sh` container mode (`CT=NAME CT_IP=... CT_UTS=...`, run against the node) edits the container's
  files from the node through `/proc/<init>/root` after the same identity check; no container binary is executed
  (post-cure.md, Credentials).
- **Running the detectors inside a container is opt-in**, only for containers you own and believe clean:
  `P=$(lxc-info -n NAME -p -H); nsenter -t $P -m -u -i -n -p -- /bin/sh -c 'cd /; python3 -I -' < detector.py`
  (`python -E -s -` on an EL7 guest). This EXECUTES the container's own interpreter as host root, with full
  capabilities and no user namespace: a compromised container image gets host root that way. For a suspect container
  use only the node-side reads above and the tool's `--verify --deep`.
