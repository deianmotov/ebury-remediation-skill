#!/bin/bash
# gen-finish.sh <name> <host> <port> <expect NAME=SHA256> <sshd-unit> <restart-script-file>
# R4-R6 + R8: master sshd (only if IT maps the implant), clean session B, service restarts, verify.
# 30.11.2026 rev (audit findings, hosts without an on-demand console):
#  - needs <name>-apply.ok from gen-apply.sh and a running session A;
#  - judges the master sshd from the --whoami chain of a FRESH login (ControlPath=none): the line whose pid is the
#    unit's MainPID. Any OTHER infected line in a fresh chain = STOP (a restart cannot fix it; EL9 sshd-session case);
#  - restarts the master only when it is infected (or FORCE_SSHD=1 on CentOS 7, where --whoami cannot see libllz564);
#  - goes on only after TWO fresh logins print 'RESULT: clean', and session B (CM2) passes -O check and its own --whoami;
#  - NEVER closes the fallback sessions A and A2. Keep both until this verify (from session B) is clean, then close
#    both before post-cure.sh (it refuses while either is open); the exact -O exit commands are printed at the end.
set -u
N=$1; H=$2; P=$3; XS=$4; X="--expect-sha256 $XS"; SU=$5; RS=$6
. "$(dirname "$0")/ebury-common.sh"
CM=$CMDIR/cm-$N; CM2=$CMDIR/cm2-$N
S="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $P root@$H"
[ -f "$L/$N-apply.ok" ] || { echo "STOP: no $L/$N-apply.ok (gen-apply.sh did not pass its gate)"; exit 3; }
[ -r "$RS" ] || { echo "STOP: restart script $RS not readable"; exit 3; }
cm_alive $CM $H || { echo "STOP: session A is gone; no fallback. Do not continue without a console."; exit 3; }
cm_alive $CMDIR/cm-$N-a2 $H || echo "WARNING: second fallback A2 ($CMDIR/cm-$N-a2) is not running (required on hosts without a console)"
PYA=$($S -n "$PYSEL")
[ -n "$PYA" ] || { echo "STOP: the host did not name a python interpreter. Session A is still open."; exit 3; }
MPID=$($S -n "systemctl show -p MainPID $SU | cut -d= -f2")
[ -n "$MPID" ] && [ "$MPID" != 0 ] || { echo "STOP: $SU has no MainPID"; exit 3; }

# fresh: one new login without multiplexing; prints the --whoami chain and RESULT. Sets FRESH_OUT.
fresh() {
  local i out
  for i in 1 2 3 4 5 6 7 8; do
    out=$(ssh -n $K -o ControlMaster=no -o ControlPath=none -p $P root@$H "echo NEWCONN-OK; cd /root/ebury-cure && $PYA ebury_live_cure_v2.py --whoami $X 2>&1 | tail -12" 2>&1)
    echo "$out" | grep -q NEWCONN-OK && { FRESH_OUT=$out; return 0; }
    sleep 6
  done
  FRESH_OUT=""; return 1
}
judge() {   # prints: CLEAN | MASTER | OTHER   ($1 = master pid)
  # Chain lines: '  <pid> <comm> <INFECTED|LD_PRELOAD|clean> keyutils mapped: ...'. While an infected master runs, the
  # children of a fresh login show LD_PRELOAD=libkeyutils.so.1 (its execve hook); after the relink that name resolves to
  # the genuine library, so LD_PRELOAD alone is not OTHER. The two later checks require 'RESULT: clean' anyway.
  local m o
  m=$(echo "$FRESH_OUT" | awk -v mp="$1" '$1==mp && / INFECTED /' | wc -l | tr -d ' ')
  o=$(echo "$FRESH_OUT" | awk -v mp="$1" '$1 ~ /^[0-9]+$/ && $1!=mp && / INFECTED /' | wc -l | tr -d ' ')
  if [ "$o" != 0 ]; then echo OTHER; elif [ "$m" != 0 ]; then echo MASTER; else echo CLEAN; fi
}

echo "== fresh login #1 (master $SU pid $MPID)"
fresh || { echo "STOP: NEW CONNECTION FAILED. Session A is still open; investigate from it."; exit 3; }
echo "$FRESH_OUT" | grep -vE '^NEWCONN-OK$' | sed 's/^/   /'
echo "$FRESH_OUT" | grep -q '^RESULT:' && echo "$FRESH_OUT" | awk -v mp=$MPID '$1==mp' | grep -q . || { echo "STOP: --whoami printed no usable chain (no RESULT or no master line). Session A is still open."; exit 3; }
J=$(judge $MPID); [ "${FORCE_SSHD:-0}" = 1 ] && [ "$J" = CLEAN ] && J=MASTER
case $J in
  OTHER) echo "STOP: a fresh login's own processes still carry the implant after the relink. Nothing restarted."
         echo "      Investigate from session A ($CM). Do not restart sshd blindly."; exit 3 ;;
  MASTER)
    cm_alive $CM $H || { echo "STOP: session A is gone before the sshd restart"; exit 3; }
    echo "== master maps the implant -> restart $SU (KillMode=process keeps session A)"
    $S -n "sshd -t && systemctl restart $SU; echo restart-rc=\$?; sleep 2; systemctl is-active $SU; systemctl show -p MainPID $SU"
    MPID=$($S -n "systemctl show -p MainPID $SU | cut -d= -f2") ;;
  CLEAN) echo "== master is clean: no sshd restart" ;;
esac

ok=0
for n in 1 2; do
  echo "== fresh login check $n/2"
  fresh || { echo "STOP: NEW CONNECTION FAILED after the master step. Session A is still open."; exit 3; }
  echo "$FRESH_OUT" | grep -E '^RESULT|INFECTED|LD_PRELOAD' | sed 's/^/   /'
  [ "$(judge $MPID)" = CLEAN ] && echo "$FRESH_OUT" | grep -q '^RESULT: clean' && ok=$((ok+1))
  sleep 3
done
[ $ok = 2 ] || { echo "STOP: only $ok/2 fresh logins are clean. Session A is still open."; exit 3; }

echo "== session B"
cm_open $CM2 $H $P || { echo "STOP: cannot open session B ($CM2). Session A is still open."; exit 3; }
S2="ssh $K -o ControlPath=$CM2 -o ControlMaster=no -p $P root@$H"
$S2 -n "cd /root/ebury-cure && $PYA ebury_live_cure_v2.py --whoami $X 2>&1 | tail -3" | tee "$L/$N-sessionB-whoami.txt" | sed 's/^/   /'
grep -q '^RESULT: clean' "$L/$N-sessionB-whoami.txt" || { echo "STOP: session B is not clean. Session A is still open."; exit 3; }

cm_alive $CM2 $H || { echo "STOP: session B is gone"; exit 3; }
echo "== restarts ($RS)"
{ echo "$REMOTE_FUNCS"; echo 'pkg_busy || { echo "STOP: package activity; restarts NOT started"; exit 1; }'; cat "$RS"; } | $S2 'bash -s' 2>&1 | tee "$L/$N-restarts.txt"
RSOK=$(grep -c '^RESTARTS-OK' "$L/$N-restarts.txt")
sleep 2
cm_alive $CM2 $H || { echo "STOP: session B is gone after the restarts. Session A: $(cm_alive $CM $H && echo alive || echo GONE)"; exit 3; }
echo "== verify"
$S2 -n "cd /root/ebury-cure && $PYA ebury_live_cure_v2.py --verify ${VFLAGS:-} $X --watch 30 --trigger-sshd --report /root/ebury-cure/verify1.json > /root/ebury-cure/verify1.txt 2>&1; echo rc=\$?"
$S2 -n 'cat /root/ebury-cure/verify1.txt' > "$L/$N-verify1.txt"
grep -E '^== (Processes|IOC|Socket)|^RESULT|^!! ' "$L/$N-verify1.txt" | cut -c1-200 | head -30
grep -E 'MAPPED|CARRIER' "$L/$N-verify1.txt" | sed -E 's/.*comm=([^ ]+) unit=([^ ]+).*/\1 \2/' | sort | uniq -c
echo "full verify: $L/$N-verify1.txt"
[ "$RSOK" = 1 ] && echo "restarts: RESTARTS-OK" || { echo "!! restarts NOT OK:"; grep -E '^(!!|STOP|RESTARTS-FAILED)' "$L/$N-restarts.txt" | sed 's/^/   /'; }
echo "Sessions A ($CM) and A2 ($CMDIR/cm-$N-a2) are STILL OPEN on purpose. Their own sshd/bash map the implant and"
echo "show up as MAPPED above. When this verify is clean, close BOTH, then run post-cure.sh (it refuses while either is open):"
echo "   ssh -o ControlPath=$CM -O exit root@$H"
echo "   ssh -o ControlPath=$CMDIR/cm-$N-a2 -O exit root@$H"
