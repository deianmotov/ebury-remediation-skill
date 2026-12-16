# rs-c7-cpanel-dns.sh -- TEMPLATE: R6 restarts for a CentOS 7 + cPanel DNS host with the trojan-loader family.
# TEMPLATE - edit the unit list to the units the dry run lists before use; it restarts services as soon as it runs.
# DNS_ZONE: a zone the host serves (default: the first non-reverse zone in /etc/named.conf).
# Old family: the trojan libkeyutils.so.1.5 (995096...) dlopens /usr/lib64/libkeystats.so. After --replace-genuine,
# new processes load the official .1.5; running ones keep libkeystats until restarted.
# Typical mapped units: auditd, gssproxy, rpcbind, exim, cpsrvd, dhclient (network.service), the sshd master (done by
# gen-finish), the helper (killed by token in the apply).
# Fed by gen-finish.sh from CLEAN session B (bash -s).
set -u
FAILED=""
IMPL='libkeystats|llz564|libkeyutils\.so\.1\.[0-9]+\.2( \(deleted\))?$|/quarantine/|\.libkeyutils\.so\.1\.5\.ebury-new'
pidmaps() { awk '{print $6, $7}' /proc/$1/maps 2>/dev/null | grep -qE "$IMPL"; }
mapchk() {   # cgroup v1 on CentOS 7: /sys/fs/cgroup/systemd<cg>/cgroup.procs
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
DNS_ZONE=${DNS_ZONE:-$(awk '/^zone "/{z=$2; gsub(/[";]/,"",z); if (z !~ /arpa$/ && z != ".") {print z; exit}}' /etc/named.conf 2>/dev/null)}
dns()  { dig +short +time=3 +tries=1 @127.0.0.1 ${DNS_ZONE:-localhost} NS 2>/dev/null | head -2 | tr '\n' ' '; }
smtp() { timeout 6 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -1 <&3' 2>/dev/null | grep -q '^220' && echo ok || echo FAIL; }
whm()  { curl -s -o /dev/null -m 8 -w '%{http_code}' -k https://127.0.0.1:2087/; }
IF=$(ip -4 route show default | awk '{print $5; exit}'); GW=$(ip -4 route show default | awk '{print $3; exit}')
ADDR=$(ip -4 -o addr show dev "$IF" scope global | awk '{print $4; exit}')
echo "before: dns=[$(dns)] smtp=$(smtp) whm=$(whm)  $IF $ADDR via $GW"

echo "-- auditd (gated on the failure mode)"
if auditctl -s 2>/dev/null | grep -q '^failure 2'; then echo "!! auditd NOT restarted: failure 2"; FAILED="$FAILED auditd(skipped)"
else o=$(systemctl show -p MainPID auditd | cut -d= -f2); service auditd restart >/dev/null 2>&1; sleep 2
  echo "auditd $(systemctl is-active auditd) $o -> $(systemctl show -p MainPID auditd | cut -d= -f2) registered $(auditctl -s | awk '/^pid/{print $2}') implant-mappers=$(mapchk auditd.service)"; fi

echo "-- infrastructure"
for u in gssproxy rpcbind; do rs $u.service; done

echo "-- exim, cpsrvd"
/scripts/restartsrv_exim >/dev/null 2>&1; echo "exim rc=$? $(systemctl is-active exim) smtp=$(smtp) implant-mappers=$(mapchk exim.service)"
/scripts/restartsrv_cpsrvd >/dev/null 2>&1; sleep 3; echo "cpsrvd rc=$? $(systemctl is-active cpanel) whm=$(whm) implant-mappers=$(mapchk cpanel.service)"
systemctl is-active -q dovecot && { /scripts/restartsrv_dovecot >/dev/null 2>&1; sleep 2; echo "dovecot rc=$? $(systemctl is-active dovecot) implant-mappers=$(mapchk dovecot.service)"; }

echo "-- dhclient: SIGKILL (no STOP script, which would flush the address) + relaunch with the identical command line"
for p in $(pgrep -x dhclient); do
  pidmaps $p || { echo "dhclient $p does not map the implant, left alone"; continue; }
  CMD=$(tr '\0' ' ' < /proc/$p/cmdline); CWD=$(readlink /proc/$p/cwd)
  echo "dhclient $p: $CMD"
  kill -KILL $p; sleep 1
  (cd "${CWD:-/}" && setsid $CMD </dev/null >/dev/null 2>&1); sleep 5
  N=$(pgrep -x dhclient | head -1)
  echo "dhclient now: ${N:-NONE} maps-implant=$( [ -n "$N" ] && pidmaps $N && echo YES || echo no)"
  [ -n "$N" ] || { echo "!! dhclient did not come back"; FAILED="$FAILED dhclient"; }
done
NADDR=$(ip -4 -o addr show dev "$IF" scope global | awk '{print $4; exit}'); NGW=$(ip -4 route show default | awk '{print $3; exit}')
if [ "$NADDR" != "$ADDR" ] || [ "$NGW" != "$GW" ]; then
  echo "!! address/route changed ($NADDR via $NGW): restoring $ADDR via $GW"
  ip -4 addr add "$ADDR" dev "$IF" 2>/dev/null; ip -4 route replace default via "$GW" dev "$IF"; FAILED="$FAILED network-restored"
fi
echo "after: dns=[$(dns)] smtp=$(smtp) whm=$(whm)  $IF $(ip -4 -o addr show dev "$IF" scope global | awk '{print $4; exit}') via $(ip -4 route show default | awk '{print $3; exit}')"
[ -z "$FAILED" ] && echo "RESTARTS-OK" || echo "RESTARTS-FAILED:$FAILED"
