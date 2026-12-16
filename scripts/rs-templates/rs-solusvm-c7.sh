# rs-solusvm-c7.sh -- TEMPLATE: R6 restarts for a SolusVM CentOS 7 KVM node.
# TEMPLATE - edit the unit list to the units the dry run lists before use; it restarts services as soon as it runs.
# Includes: auditd failure-mode gate, every active svmstack-* unit (fpm7 too),
# svmstack php-fpm masters started by hand from a root shell (live in a session scope, not in their unit),
# per-step implant check, FAILED bookkeeping. qemu processes are NOT touched here (vmcycle.sh does them afterwards).
# Fed by gen-finish.sh from CLEAN session B (bash -s).
set -u
FAILED=""
IMPL='libkeystats|llz564|libkeyutils\.so\.1\.[0-9]+\.2( \(deleted\))?$|/quarantine/|\.libkeyutils\.so\.1\.5\.ebury-new'
pidmaps() { awk '{print $6, $7}' /proc/$1/maps 2>/dev/null | grep -qE "$IMPL"; }
mapchk() {
  local cg p n=0
  cg=$(systemctl show -p ControlGroup "$1" 2>/dev/null | cut -d= -f2)
  for p in $(cat "/sys/fs/cgroup/systemd$cg/cgroup.procs" 2>/dev/null); do pidmaps $p && n=$((n+1)); done; echo $n
}
rs() {
  local u=$1 o r
  systemctl is-active -q "$u" || { printf '%-24s not active, skipped\n' "$u"; return 0; }
  o=$(systemctl show -p MainPID "$u" | cut -d= -f2)
  systemctl restart "$u"; r=$?
  if [ $r != 0 ] || ! systemctl is-active -q "$u"; then systemctl reset-failed "$u" 2>/dev/null; systemctl start "$u"; r=$?; fi
  sleep 1
  printf '%-24s rc=%s %-8s pid %s -> %s  implant-mappers=%s\n' "$u" $r "$(systemctl is-active "$u")" "$o" "$(systemctl show -p MainPID "$u" | cut -d= -f2)" "$(mapchk "$u")"
  systemctl is-active -q "$u" || { echo "!! $u is NOT active"; FAILED="$FAILED $u"; }
}
api(){ curl -sk -o /dev/null -w "%{http_code}" -m 5 https://127.0.0.1:6767/; }
V0=$(virsh list --state-running --name | grep -c .)
echo "before: VMs running $V0; API $(api)"

echo "-- auditd (gated on the failure mode)"
if auditctl -s 2>/dev/null | grep -q '^failure 2'; then echo "!! auditd NOT restarted: failure 2"; FAILED="$FAILED auditd(skipped)"
else o=$(systemctl show -p MainPID auditd | cut -d= -f2); service auditd restart >/dev/null 2>&1; sleep 2
  echo "auditd $(systemctl is-active auditd) $o -> $(systemctl show -p MainPID auditd | cut -d= -f2) registered $(auditctl -s | awk '/^pid/{print $2}') implant-mappers=$(mapchk auditd.service)"; fi

echo "-- infrastructure (running VMs are not affected by a libvirtd restart)"
# libvirt 4.5 (CentOS 7) autostarts every SHUT-OFF domain with autostart=enable on each libvirtd start (customer VMs
# that have been off for weeks come up). Record them and shut them down again afterwards.
OFFAUTO=$(virsh list --all --name | grep . | while read v; do [ "$(virsh domstate $v | head -1)" != running ] && virsh dominfo $v | grep -q "^Autostart: *enable" && echo $v; done | tr '\n' ' ')
echo "shut-off VMs with autostart (must stay off): ${OFFAUTO:-none}"
for v in $OFFAUTO; do virsh autostart --disable $v >/dev/null && echo "   autostart temporarily disabled: $v"; done
for u in gssproxy rpcbind tuned postfix libvirtd; do rs $u.service; done
sleep 3
for v in $OFFAUTO; do virsh autostart $v >/dev/null && echo "   autostart re-enabled: $v"; done
for v in $OFFAUTO; do
  if [ "$(virsh domstate $v | head -1)" = running ]; then
    echo "!! $v was autostarted by the libvirtd restart -> graceful shutdown (it was off before)"; virsh shutdown $v >/dev/null
    for i in $(seq 1 36); do [ "$(virsh domstate $v | head -1)" = running ] || break; sleep 5; done
    echo "   $v: $(virsh domstate $v | head -1)"; [ "$(virsh domstate $v | head -1)" = running ] && FAILED="$FAILED autostarted:$v"
  fi
done
systemctl reload virtlogd; echo "virtlogd reload rc=$? $(systemctl is-active virtlogd) implant-mappers=$(mapchk virtlogd.service) (re-exec)"

echo "-- SolusVM stack"
for u in $(systemctl list-units --plain --no-legend --state=active 'svmstack-*.service' | awk '{print $1}'); do rs "$u"; done
# php-fpm masters started by hand (session scope): QUIT, then start through the unit, else the same binary directly
for M in $(pgrep -f 'php-fpm: master process'); do
  pidmaps $M || continue
  grep -q '/user.slice/' /proc/$M/cgroup || continue
  CONF=$(tr '\0' ' ' < /proc/$M/cmdline | sed -nE 's/.*\(([^)]*php-fpm\.conf)\).*/\1/p'); EXE=$(readlink /proc/$M/exe | sed -E 's/ \(deleted\)$//; s/;[0-9a-f]{6,10}$//')   # rpm upgrade remnant: path;hex (deleted)
  U=$(systemctl list-unit-files --no-legend 'svmstack-fpm*.service' | awk '{print $1}' | while read u; do systemctl cat $u 2>/dev/null | grep -q "$CONF" && echo $u; done | head -1)
  echo "hand-started php-fpm master $M conf=$CONF exe=$EXE unit=${U:-none}"
  kill -QUIT $M; for i in $(seq 1 30); do kill -0 $M 2>/dev/null || break; sleep 1; done
  if [ -n "$U" ]; then systemctl start $U 2>&1 | tail -1; fi; sleep 2
  N=$(pgrep -f "php-fpm: master process \($CONF\)" | head -1)
  [ -z "$N" ] && [ -n "$EXE" ] && [ -n "$CONF" ] && { "$EXE" --fpm-config "$CONF"; sleep 2; N=$(pgrep -f "php-fpm: master process \($CONF\)" | head -1); }
  echo "   master now ${N:-NONE} maps-implant=$( [ -n "$N" ] && pidmaps $N && echo YES || echo no)"
  [ -n "$N" ] || { echo "!! php-fpm ($CONF) not running"; FAILED="$FAILED fpm:$CONF"; }
done
echo "API after: $(api)"

echo "-- websockify (noVNC): relaunch with the identical command line only if it maps the implant and no console is open"
W=$(for p in $(pgrep -f 'nvnc/utils/websockify'); do [ "$(awk '{print $4}' /proc/$p/stat)" = 1 ] && echo $p; done | head -1)
if [ -n "$W" ] && pidmaps $W && [ "$(ss -tn state established '( sport = :7706 )' | tail -n +2 | wc -l)" = 0 ]; then
  CMD=$(tr '\0' ' ' < /proc/$W/cmdline); CWD=$(readlink /proc/$W/cwd); pkill -TERM -f 'nvnc/utils/websockify'; sleep 2
  (cd $CWD && setsid $CMD </dev/null >/dev/null 2>&1); sleep 3; echo "websockify relaunched: $(pgrep -f nvnc/utils/websockify | tr '\n' ' ') 7706 listening: $(ss -ltn | grep -c ':7706 ')"
else echo "websockify: skipped (${W:-not running}; maps implant: $( [ -n "$W" ] && pidmaps $W && echo yes || echo no))"; fi

echo "-- dhcpd (VM DHCP; a libkeystats helper may live in its cgroup)"
rs dhcpd.service

echo "-- runtime drop-ins with LD_PRELOAD/LD_AUDIT -> quarantine"
Q=$(ls -d /root/ebury-live-cure-*/quarantine 2>/dev/null | tail -1)
[ -d "$Q" ] || { echo "!! no quarantine dir found"; FAILED="$FAILED dropins"; }
for d in /run/systemd/system/*.service.d; do [ -d "$Q" ] || break; [ -d "$d" ] || continue; grep -rqE 'LD_(PRELOAD|AUDIT)' "$d" || continue
  u=$(basename $d .d); cp -a $d "$Q/$(basename $d)" && rm -rf $d && echo "moved drop-in $(basename $d)"; systemctl reset-failed $u 2>/dev/null; done
systemctl daemon-reload
sleep 2; V1=$(virsh list --state-running --name | grep -c .)
echo "after: VMs running $V1 (before $V0); API $(api); qemu still mapping (vmcycle next): $(for p in $(pgrep -x qemu-kvm); do pidmaps $p && echo $p; done | wc -l)"
[ "$V1" = "$V0" ] || FAILED="$FAILED vm-count"
[ -z "$FAILED" ] && echo "RESTARTS-OK" || echo "RESTARTS-FAILED:$FAILED"
