# rs-ubuntu-cpanel.sh -- TEMPLATE: R6 service restarts for an Ubuntu 22.04 + cPanel host.
# TEMPLATE - edit the unit list to the units the dry run lists before use; it restarts services as soon as it runs.
# Fed to the host by gen-finish.sh from CLEAN session B (bash -s), after the relink and the helper kill.
# Typical units that map the implant (edit to the dry run): cpanel_php_fpm, packagekit, rpcbind, sw-engine, wp-toolkit x2,
# user@0 ((sd-pam) + systemd --user), ea-php*-php-fpm, dovecot (auth+imap), httpd, cpanel (cpsrvd); exim usually not.
# Order: infrastructure first (no customer impact), then one customer-facing service at a time with a check after each.
set -u
FAILED=""
IMPL='libkeyutils\.so\.1\.[0-9]+\.2( \(deleted\))?$|llz564|keystats|/quarantine/'
mapchk() {   # processes of unit $1 (incl. child cgroups, e.g. user@0.service/init.scope) that still map an implant
  local cg p n=0
  cg=$(systemctl show -p ControlGroup "$1" 2>/dev/null | cut -d= -f2)
  [ -n "$cg" ] || { echo 0; return; }
  for p in $(find "/sys/fs/cgroup$cg" -name cgroup.procs -exec cat {} + 2>/dev/null); do
    awk '{ if (NF >= 7) print $6, $7; else print $6 }' /proc/$p/maps 2>/dev/null | grep -qE "$IMPL" && n=$((n+1))
  done; echo $n
}
rs() {       # rs <unit>: restart if active (fallback reset-failed+start), report pid change and implant mappers
  local u=$1 o r
  systemctl is-active -q "$u" || { printf '%-36s not active, skipped\n' "$u"; return 0; }
  o=$(systemctl show -p MainPID "$u" | cut -d= -f2)
  systemctl restart "$u"; r=$?
  if [ $r != 0 ] || ! systemctl is-active -q "$u"; then systemctl reset-failed "$u" 2>/dev/null; systemctl start "$u"; r=$?; fi
  sleep 1
  printf '%-36s rc=%s %-8s pid %s -> %s  implant-mappers=%s\n' "$u" $r "$(systemctl is-active "$u")" "$o" \
         "$(systemctl show -p MainPID "$u" | cut -d= -f2)" "$(mapchk "$u")"
  systemctl is-active -q "$u" || { echo "!! $u is NOT active"; FAILED="$FAILED $u"; }
  [ "$(mapchk "$u")" = 0 ] || { echo "!! $u still maps the implant"; FAILED="$FAILED $u(still-mapped)"; }
}
waitsite() {  # time-bounded (max 60 s) wait until the site answers
  local t0=$(date +%s); while [ $(( $(date +%s) - t0 )) -lt 60 ]; do [ "$(site)" != 000 ] && return 0; sleep 1; done; return 1
}
recover() {   # recover <unit> : a restartsrv step left the unit down -> reset-failed + start
  systemctl is-active -q "$1" && return 0
  echo "!! $1 down after restartsrv: reset-failed + start"; systemctl reset-failed "$1" 2>/dev/null; systemctl start "$1"; sleep 2
  systemctl is-active -q "$1" || { echo "!! $1 STILL DOWN"; FAILED="$FAILED $1(down)"; return 1; }
}
D=$(grep -v '^\*' /etc/userdomains | grep -v ': nobody' | head -1 | cut -d: -f1)
IP=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
site() { curl -s -o /dev/null -m 8 -w '%{http_code}' -k --resolve "$D:443:$IP" "https://$D/"; }
whm()  { curl -s -o /dev/null -m 8 -w '%{http_code}' -k https://127.0.0.1:2087/; }
imap() { timeout 6 openssl s_client -connect 127.0.0.1:993 -quiet </dev/null 2>/dev/null | head -1 | grep -q '^\* OK' && echo ok || echo FAIL; }
echo "before: site $D=$(site)  whm=$(whm)  imaps=$(imap)  imap-sessions=$(doveadm who 2>/dev/null | tail -n +2 | wc -l)"

echo "-- infrastructure"
for u in cpanel_php_fpm packagekit rpcbind sw-engine wp-toolkit-background-tasks wp-toolkit-scheduled-tasks; do rs $u.service; done

echo "-- user@0 (root's user manager; root's screens keep it alive, so it will not end by itself)"
if systemctl list-units --all --plain --no-legend user@0.service | grep -q .; then
  systemctl restart user@0.service 2>/dev/null || { systemctl reset-failed user@0.service; systemctl start user@0.service; }
  printf '%-36s %-8s implant-mappers=%s\n' user@0.service "$(systemctl is-active user@0.service)" "$(mapchk user@0.service)"
  [ "$(mapchk user@0.service)" = 0 ] || FAILED="$FAILED user@0(still-mapped)"
fi

echo "-- PHP-FPM pools"
for u in $(systemctl list-units --plain --no-legend --state=active 'ea-php*-php-fpm.service' | awk '{print $1}'); do
  rs "$u"; echo "   site $D=$(site)"
done

echo "-- dovecot (IMAP clients reconnect)"
/scripts/restartsrv_dovecot >/dev/null 2>&1; r=$?; sleep 2
recover dovecot; echo "dovecot rc=$r $(systemctl is-active dovecot) imaps=$(imap) implant-mappers=$(mapchk dovecot.service)"
[ "$(imap)" = ok ] || { echo "!! IMAPS does not answer"; FAILED="$FAILED dovecot"; }

echo "-- httpd (sites down for seconds)"
o=$(systemctl show -p MainPID httpd | cut -d= -f2); t0=$(date +%s.%N)
/scripts/restartsrv_httpd --stop >/dev/null 2>&1; /scripts/restartsrv_httpd --start >/dev/null 2>&1; r=$?
waitsite || recover httpd; t1=$(date +%s.%N)
echo "httpd rc=$r parent $o -> $(systemctl show -p MainPID httpd | cut -d= -f2), site after: $(site), down ~$(awk -v a=$t0 -v b=$t1 'BEGIN{printf "%.1f", b-a}') s, implant-mappers=$(mapchk httpd.service)"
[ "$(site)" = 000 ] && { echo "!! site does not answer"; FAILED="$FAILED httpd"; }

echo "-- cpsrvd (cPanel/WHM UI, seconds). It re-executes in place: judge it by its maps, not its pid"
/scripts/restartsrv_cpsrvd >/dev/null 2>&1; r=$?; sleep 3
recover cpanel; echo "cpsrvd rc=$r $(systemctl is-active cpanel 2>/dev/null) whm=$(whm) implant-mappers=$(mapchk cpanel.service)"
[ "$(whm)" = 000 ] && { echo "!! WHM does not answer"; FAILED="$FAILED cpsrvd"; }
if [ "$(mapchk cpanel.service)" != 0 ]; then echo "!! cpsrvd still maps the implant: --hard"; /scripts/restartsrv_cpsrvd --hard >/dev/null 2>&1; sleep 3; recover cpanel
  [ "$(mapchk cpanel.service)" = 0 ] || FAILED="$FAILED cpsrvd(still-mapped)"; fi

echo "after: site $D=$(site)  whm=$(whm)  imaps=$(imap)"
echo "owner screen/tmux sessions listed in the dry run are NOT touched; they keep mapping the old .2 until the owner exits them"
[ -z "$FAILED" ] && echo "RESTARTS-OK" || echo "RESTARTS-FAILED:$FAILED"
