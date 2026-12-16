# rs-el9-cpanel-mail.sh -- TEMPLATE: R6 restarts for an AlmaLinux 9 + cPanel MAIL host.
# TEMPLATE - edit the unit list to the units the dry run lists before use; it restarts services as soon as it runs.
# Fed to the host by gen-finish.sh from CLEAN session B (bash -s). On EL9 the master sshd is clean: no sshd here.
# Typical units that map the implant (edit to the dry run): auditd, gssproxy, rpcbind, sw-engine, wp-toolkit x2,
# cpanel_php_fpm, ea-php*-php-fpm, httpd, dovecot (auth), exim, clamd. Check whether tailwatchd/chkservd is running:
# if not, nothing auto-recovers a unit (this script recovers the ones it restarts).
# Mail is the real service here: ports, queue and banners are checked before and after every mail restart.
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
rs() {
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
MAILPORTS="25 26 465 587 110 143 993 995 4190 2096"
ports()  { local l; l=$(ss -Hltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un); for p in $MAILPORTS; do echo "$l" | grep -qx $p && printf '%s ' $p; done; }
imap()   { timeout 6 openssl s_client -connect 127.0.0.1:993 -quiet </dev/null 2>/dev/null | head -1 | grep -q '^\* OK' && echo ok || echo FAIL; }
smtp()   { timeout 6 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25 && head -1 <&3' 2>/dev/null | grep -q '^220' && echo ok || echo FAIL; }
queue()  { exim -bpc 2>/dev/null; }
panic()  { stat -c %s /var/log/exim_paniclog 2>/dev/null || echo 0; }
D=$(grep -v '^\*' /etc/userdomains | grep -v ': nobody' | head -1 | cut -d: -f1)
IP=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
site()   { curl -s -o /dev/null -m 8 -w '%{http_code}' -k --resolve "$D:443:$IP" "https://$D/"; }
P0=$(ports); Q0=$(queue); PN0=$(panic)
echo "before: mail ports [$P0] smtp=$(smtp) imaps=$(imap) queue=$Q0 imap-sessions=$(doveadm who 2>/dev/null | tail -n +2 | wc -l) paniclog=${PN0}B site $D=$(site)"

echo "-- auditd (gated: never with failure 2, never when an audit action could halt this physical box)"
AU=$(auditctl -s 2>/dev/null)
ACT=$(grep -hiE '^[[:space:]]*(space_left|admin_space_left|disk_full|disk_error)_action' /etc/audit/auditd.conf 2>/dev/null | tr -s ' ' | tr '\n' ';')
echo "   $(echo "$AU" | grep -E '^(enabled|failure|pid)' | tr '\n' ' ')| $ACT | / $(df -P / | awk 'NR==2{print $5}') used"
if echo "$AU" | grep -q '^failure 2'; then echo "!! auditd NOT restarted: failure mode 2 (panic). Owner decides on auditctl -f 1"; FAILED="$FAILED auditd(skipped)"
elif echo "$ACT" | grep -qiE '=[[:space:]]*(halt|single)'; then echo "!! auditd NOT restarted: an audit action is halt/single; owner decides"; FAILED="$FAILED auditd(skipped)"
elif systemctl is-active -q auditd; then
  o=$(systemctl show -p MainPID auditd | cut -d= -f2); service auditd restart >/dev/null 2>&1; sleep 2
  [ "$(systemctl show -p MainPID auditd | cut -d= -f2)" = "$o" ] && { echo "!! auditd pid unchanged"; FAILED="$FAILED auditd(not-restarted)"; }
  echo "auditd $(systemctl is-active auditd) $o -> $(systemctl show -p MainPID auditd | cut -d= -f2) registered $(auditctl -s | awk '/^pid/{print $2}') implant-mappers=$(mapchk auditd.service)"
  systemctl is-active -q auditd || { echo "!! auditd is NOT active"; FAILED="$FAILED auditd"; }
fi

echo "-- user@0 (root's user manager: the survey's 'init.scope systemd' is user@0.service/init.scope on cgroup v2)"
if systemctl list-units --all --plain --no-legend user@0.service | grep -q .; then
  systemctl restart user@0.service 2>/dev/null || { systemctl reset-failed user@0.service; systemctl start user@0.service; }
  printf '%-36s %-8s implant-mappers=%s\n' user@0.service "$(systemctl is-active user@0.service)" "$(mapchk user@0.service)"
  [ "$(mapchk user@0.service)" = 0 ] || FAILED="$FAILED user@0(still-mapped)"
fi

echo "-- infrastructure"
for u in gssproxy rpcbind sw-engine wp-toolkit-background-tasks wp-toolkit-scheduled-tasks cpanel_php_fpm; do rs $u.service; done

echo "-- PHP-FPM pools"
for u in $(systemctl list-units --plain --no-legend --state=active 'ea-php*-php-fpm.service' | awk '{print $1}'); do rs "$u"; done

echo "-- httpd"
o=$(systemctl show -p MainPID httpd | cut -d= -f2); t0=$(date +%s.%N)
/scripts/restartsrv_httpd --stop >/dev/null 2>&1; /scripts/restartsrv_httpd --start >/dev/null 2>&1; r=$?
waitsite || recover httpd; t1=$(date +%s.%N)
echo "httpd rc=$r parent $o -> $(systemctl show -p MainPID httpd | cut -d= -f2), site after: $(site), down ~$(awk -v a=$t0 -v b=$t1 'BEGIN{printf "%.1f", b-a}') s, implant-mappers=$(mapchk httpd.service)"
[ "$(site)" = 000 ] && { echo "!! site does not answer"; FAILED="$FAILED httpd"; }

echo "-- dovecot"
/scripts/restartsrv_dovecot >/dev/null 2>&1; r=$?; sleep 3
recover dovecot; echo "dovecot rc=$r $(systemctl is-active dovecot) imaps=$(imap) ports [$(ports)] implant-mappers=$(mapchk dovecot.service)"
[ "$(imap)" = ok ] || { echo "!! IMAPS does not answer"; FAILED="$FAILED dovecot"; }

echo "-- exim"
/scripts/restartsrv_exim >/dev/null 2>&1; r=$?; sleep 3
recover exim; echo "exim rc=$r $(systemctl is-active exim) smtp=$(smtp) queue=$(queue) (was $Q0) paniclog=$(panic)B (was ${PN0}B) implant-mappers=$(mapchk exim.service)"
[ "$(smtp)" = ok ] || { echo "!! SMTP does not answer"; FAILED="$FAILED exim"; }
[ "$(panic)" != "$PN0" ] && { echo "!! exim paniclog grew:"; tail -5 /var/log/exim_paniclog; FAILED="$FAILED exim-paniclog"; }

echo "-- clamd LAST (signature load 30-90 s; mail is accepted meanwhile)"
if systemctl is-active -q clamd; then
  co=$(systemctl show -p MainPID clamd | cut -d= -f2); systemctl restart --no-block clamd
  for i in $(seq 1 75); do sleep 2; cn=$(systemctl show -p MainPID clamd | cut -d= -f2)
    systemctl is-active -q clamd && [ "$cn" != 0 ] && [ "$cn" != "$co" ] && [ -S "$(awk '/^LocalSocket /{print $2}' /etc/clamd.conf /etc/clamd.d/*.conf 2>/dev/null | head -1)" ] && break; done
  echo "clamd $(systemctl is-active clamd) after ~$((i*2)) s, implant-mappers=$(mapchk clamd.service)"
  systemctl is-active -q clamd || { systemctl reset-failed clamd; systemctl start --no-block clamd; echo "!! clamd was not active; started again"; FAILED="$FAILED clamd"; }
fi

P1=$(ports)
echo "after: mail ports [$P1] (before [$P0]) smtp=$(smtp) imaps=$(imap) queue=$(queue) site $D=$(site)"
[ "$P1" = "$P0" ] || { echo "!! mail ports changed"; FAILED="$FAILED mail-ports"; }
echo "owner screen/tmux sessions listed in the dry run are NOT touched; they keep mapping the old .2 until the owner exits them"
[ -z "$FAILED" ] && echo "RESTARTS-OK" || echo "RESTARTS-FAILED:$FAILED"
