#!/bin/bash
# gen-apply.sh <name> <host> <port> <expect NAME=SHA256> <PID:STARTTIME,PID:STARTTIME,...> [extra tool flags]
# R3: apply from PID 1 (unique transient unit, no daemon-reload), kill exactly the listed helpers, 60 s respawn watch.
# 30.11.2026 rev:
#  - refuses when the tool on the host differs from the local copy, or session A is gone;
#  - package check on argv[0]/argv[1] (catches upcp/updatenow), cPanel update window guard, apt timers paused on Ubuntu
#    (names recorded in /root/ebury-cure/paused-timers.txt; post-cure.sh starts them again);
#  - one fresh login during the respawn watch (EL9 respawn path is a new sshd-session, --trigger-sshd does not cover it);
#  - success gate checks the WHOLE apply: files CLEAN, one signal per token, no KILL STOPPED / survivor / RESPAWN /
#    signal error, and the final IOC socket line is 'none'. Only then <name>-apply.ok is written (gen-finish needs it).
set -u
N=$1; H=$2; P=$3; XS=$4; X="--expect-sha256 $XS"; TOK=${5:-}; EXTRA=${6:-}
. "$(dirname "$0")/ebury-common.sh"
[ -n "$TOK" ] || { echo "STOP: no --kill-only tokens. Copy the 'suggested explicit set' (ALL helpers) from the dry run."; exit 1; }
CM=$CMDIR/cm-$N
cm_alive $CM $H || { echo "STOP: session A ($CM) is not running. Re-run gen-dry.sh first (it opens session A)."; exit 1; }
S="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $P root@$H"
RSHA=$($S -n 'sha256sum /root/ebury-cure/ebury_live_cure_v2.py' | cut -d' ' -f1)
[ "$RSHA" = "$(tool_sha_local)" ] || { echo "STOP: tool on the host (${RSHA:0:12}) differs from the local copy"; exit 1; }
PYA=$($S -n "$PYSEL")
[ -n "$PYA" ] || { echo "STOP: the host did not name a python interpreter (an empty one would fail the unit with rc 126)"; exit 1; }
rm -f "$L/$N-apply.ok" "$L/$N-watchlogin.txt"
U=ebury-cure-$(date -u +%Y%m%dT%H%M%SZ)
echo "unit $U  tokens $TOK"
# --- pre-flight + start (blocking) in the background; the watcher below adds a fresh login during the kill watch
$S 'bash -s' > "$L/$N-apply-run.txt" 2>&1 <<R &
set -u
$REMOTE_FUNCS
date -u +"start %H:%M:%S"
pkg_busy || exit 1
upcp_guard || exit 1
systemctl list-units --all --no-legend 'ebury-cure-*' 2>/dev/null | grep -qE ' (active|activating) ' && { echo 'STOP: another ebury-cure unit is running on this host'; exit 1; }
systemctl show-environment | grep -E '^LD_' && { echo 'STOP: LD_* in the manager environment'; exit 1; }
if grep -qiE '^ID=(ubuntu|debian)' /etc/os-release; then
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    systemctl is-active -q \$t && systemctl stop \$t && echo \$t >> /root/ebury-cure/paused-timers.txt && echo "paused \$t"
  done
fi
cat > /run/systemd/system/$U.service <<UNIT
[Unit]
Description=Ebury live cure one-shot $U
[Service]
Type=oneshot
TimeoutStartSec=3600
ExecStart=$PYA /root/ebury-cure/ebury_live_cure_v2.py --apply --kill-helpers $EXTRA --kill-only $TOK $X --watch 60 --trigger-sshd --report /root/ebury-cure/apply.json
UNIT
echo "unit written"
systemctl start $U.service; echo "rc=\$?"
journalctl -u $U.service -o cat --no-pager > /root/ebury-cure/apply.txt
date -u +"end %H:%M:%S"
R
APID=$!
# --- watcher: once the kill step starts, wait 10 s and open ONE fresh login (no ControlMaster) inside the 60 s watch
for i in $(seq 1 900); do
  kill -0 $APID 2>/dev/null || break
  # trigger on the act() line printed when the signal is sent (op=kill), after the evidence capture; then wait out
  # the death wait + socket baseline (~6 s) and log in fresh (up to 4 tries) INSIDE the 60 s respawn watch
  if $S -n "journalctl -u $U.service -o cat --no-pager 2>/dev/null | grep -c 'op=kill'" 2>/dev/null | grep -q '^[1-9]'; then
    sleep 7
    for t in 1 2 3 4; do
      ssh -n $K -o ControlMaster=no -o ControlPath=none -p $P root@$H 'echo "fresh login during the watch: ok"' 2>&1 | tail -1 | tee "$L/$N-watchlogin.txt" | grep -q ': ok' && break; sleep 4
    done
    break
  fi
  sleep 3
done
wait $APID
cm_alive $CM $H || { echo "STOP: session A died during the apply. Do NOT log in with a password. Re-open with cm_open and read: journalctl -u $U.service -o cat"; exit 3; }
cat "$L/$N-apply-run.txt"
grep -q '^unit written' "$L/$N-apply-run.txt" || { echo "APPLY-NOT-STARTED (pre-flight refused, see above)"; exit 3; }
$S -n "journalctl -u $U.service -o cat --no-pager" > "$L/$N-apply.txt"   # from the journal: apply.txt may be missing if the remote bash died
echo "full output: $L/$N-apply.txt"
grep -nE "^RESULT|REFUS|STOP|op=relink|op=smoke_test|op=quarantine|op=kill|SIGKILL sent|SIGTERM sent|RESPAWN|Post-fix file check|IOC sockets|Socket owners|still alive|MANIFEST" "$L/$N-apply.txt" | cut -c1-170 | head -30
# --- gate (apply_gate in ebury-common.sh; journald strips leading blanks, so no indent is assumed)
G="$L/$N-apply.txt"; fail=$(apply_gate "$G" "$TOK"); grep -q 'fresh login during the watch: ok' "$L/$N-watchlogin.txt" 2>/dev/null || fail="$fail no-fresh-login-during-watch"; nsig=$(apply_sigcount "$G"); ntok=$(printf '%s\n' "$TOK" | tr ',' '\n' | grep -c .)
if [ -z "$fail" ]; then
  echo "tool=$(tool_sha_local) tokens=$TOK $(date -u +%FT%TZ)" > "$L/$N-apply.ok"
  echo "APPLY-OK (files clean, $nsig/$ntok helpers signalled, no survivor, no respawn, no IOC socket). Session A stays open."
else
  echo "APPLY-NOT-OK:$fail"
  echo "Read $G by hand. Do NOT run gen-finish.sh. Session A stays open."
  exit 3
fi
