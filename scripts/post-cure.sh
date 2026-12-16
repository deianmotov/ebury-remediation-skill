#!/bin/bash
# post-cure.sh <name> <host> <port> <evidence-dir-basename> <expect NAME=SHA256>   (CentOS 7: VFLAGS=--deep)
# R8-R10 after gen-finish.sh. Runs from session B (CM2). 30.11.2026 rev (audit findings), 02.12.2026 rev:
#  - refuses while fallback session A or A2 is still open (their own sshd/bash map the implant and would pollute the
#    final verify); gen-finish.sh prints the -O exit commands for both;
#  - evidence tar -> the evidence host ($EVIDENCE_HOST) /srv/evidence; EVERY quarantined file and EVERY saved in-memory mapping (map_files/,
#    incl. older deleted first-wave .2 generations) -> /srv/samples, each compared with sample A (1.8.4a) and C (1.8.3);
#  - writes /etc/ebury-check/trusted-sha256 (600) after checking the live genuine file has that hash;
#  - installs the daily detectors from scripts/detectors: staged in a new root-only directory /root/.ebci-<ts> (checked
#    before use, never /tmp), sha256-checked against the local files before install, replaced files backed up to
#    /root/ebury-cure/detectors-bak-<ts>/, installed sha256 printed next to the local one;
#  - the timer is enabled only with ENABLE_TIMER=1, and only when the host has a usable /etc/ebury-check/alert.conf
#    (ALERT_CONF_SRC in the config = a local alert.conf, mode 600, copied to a host that has none). It then sends a
#    TEST message (ebury-daily-check --test): confirm that it arrived. ENABLE_TIMER=1 without a channel = STOP before
#    anything is changed, unless ALLOW_LOG_ONLY=1 (alerts go to syslog and a failed unit only). An alert.conf that is
#    not a root-owned regular file of mode 600/400 is never accepted, not even with ALLOW_LOG_ONLY=1: the wrapper sources
#    it as root (group/other write = code as root, group/other read = the private topic/token). 03.12.2026: the timer
#    stays off when the detectors of the --test run were not all clean (the test message is then the real alert);
#  - starts the apt timers that gen-apply.sh paused;
#  - final --verify with a JSON report. A baseline is written only with WRITE_BASELINE=1 and only when there is no
#    hard finding; the accepted keys are printed.
# 2.0.9 (16.12.2026): without ENABLE_TIMER=1 it reads whether an earlier install left the timer enabled (a re-cured host)
#    and says so: with no usable alert.conf the wrapper just installed only LOGS, while an older one may have alerted
#    through a URL in its code ('!! the timer was ALREADY enabled ... only LOGS'), so the re-cure must not turn alerting
#    off without a word. post-cure.sh --selftest: offline test of that message (contacts nothing).
#    The evidence copy is verified: the transfer pipeline must succeed (pipefail) and the sha256 of the tar on the
#    evidence host must equal the sha256 of the same tar made on the host; otherwise STOP before anything is changed.
set -u
# ev_match HOST_SHA EVIDENCE_SHA: 0 only when both are the same sha256 (64 lower-case hex characters)
ev_match() {
  case "$1" in ''|*[!0-9a-f]*) return 1 ;; esac
  [ ${#1} = 64 ] && [ "$1" = "$2" ]
}
# timer_note TIMER_STATE ALERT_STATE DETECTORS_OK: the timer line when ENABLE_TIMER is not 1. TIMER_STATE is
# 'systemctl is-enabled ebury-check.timer' on the host, ALERT_STATE alert_state() below, DETECTORS_OK 1 when this run
# installed the current detectors and wrapper.
timer_note() {
  case "$1" in
    enabled|enabled-runtime) ;;
    *) echo "timer not enabled (${1:-state unknown}; ENABLE_TIMER=1 enables it; it needs /etc/ebury-check/alert.conf or ALERT_CONF_SRC; alert.conf now: $2)"
       return 0 ;;
  esac
  if [ "$3" != 1 ]; then
    echo "!! the timer is ALREADY enabled by an earlier install, but the detectors were NOT installed cleanly (above): the"
    echo "   OLD detectors and wrapper keep running daily (alert.conf: $2). Fix the install and run post-cure.sh again."
  elif [ "$2" = ok ]; then
    echo "timer: already enabled by an earlier install; alert.conf ok (/usr/local/sbin/ebury-daily-check --test sends a TEST message)"
  elif [ "$2" = not-root-owned ] || [ "$2" = bad-mode ]; then
    echo "!! the timer is ALREADY enabled by an earlier install and /etc/ebury-check/alert.conf is '$2': the wrapper sources it"
    echo "   as root every day. Make it a regular root-owned file, mode 600, and check its content."
  else
    echo "!! the timer was ALREADY enabled by an earlier install and alert.conf is '$2': the wrapper just installed only LOGS."
    echo "   An older wrapper may have alerted through a URL in its code; that path is gone. Give the host an alert.conf"
    echo "   (root, 600), then /usr/local/sbin/ebury-daily-check --test and confirm that the message arrived."
  fi
}
if [ "${1:-}" = --selftest ]; then
  pass=0; fail=0
  tn() {   # tn NAME STATE AST DOK MUST_MATCH [MUST_NOT_MATCH]
    local o; o=$(timer_note "$2" "$3" "$4")
    if printf '%s\n' "$o" | grep -qE "$5" && { [ -z "${6:-}" ] || ! printf '%s\n' "$o" | grep -qE "$6"; }; then pass=$((pass+1))
    else fail=$((fail+1)); echo "FAIL $1: $o"; fi
  }
  tn disabled          disabled        missing  1 '^timer not enabled \(disabled; .*alert.conf now: missing\)$' '^!!'
  tn not-installed     ''              missing  1 '^timer not enabled \(state unknown;' '^!!'
  tn enabled-ok        enabled         ok       1 '^timer: already enabled by an earlier install; alert.conf ok' '^!!'
  tn enabled-missing   enabled         missing  1 "^!! the timer was ALREADY enabled .*alert.conf is 'missing'.*only LOGS"
  tn enabled-no-url    enabled         no-url   1 "^!! the timer was ALREADY enabled .*'no-url'.*only LOGS"
  tn enabled-runtime   enabled-runtime missing  1 'only LOGS'
  tn enabled-bad-mode  enabled         bad-mode 1 "^!! .*'bad-mode': the wrapper sources it" 'only LOGS'
  tn enabled-not-root  enabled         not-root-owned 1 "^!! .*'not-root-owned'"
  tn enabled-no-install enabled        missing  0 '^!! .*NOT installed cleanly' 'only LOGS'
  em() {   # em NAME WANT_RC HOST_SHA EVIDENCE_SHA
    ev_match "$3" "$4"; if [ $? = "$2" ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1"; fi
  }
  h=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  em ev-same 0 $h $h
  em ev-differ 1 $h ${h%f}e
  em ev-empty 1 '' ''
  em ev-short 1 ${h%??} ${h%??}
  em ev-not-hex 1 "x${h#0}" "x${h#0}"
  echo "post-cure selftest: $pass passed, $fail failed"
  [ $fail = 0 ]; exit $?
fi
N=$1; H=$2; P=$3; EV=$4; XS=$5; X="--expect-sha256 $XS"
. "$(dirname "$0")/ebury-common.sh"
CM=$CMDIR/cm-$N; CM2=$CMDIR/cm2-$N; CMA2=$CMDIR/cm-$N-a2
[ -n "$EVIDENCE_HOST" ] || { echo "STOP: EVIDENCE_HOST is not set in $EBURY_CONF (evidence must leave the host)"; exit 3; }
cm_alive $CM2 $H || { echo "STOP: session B ($CM2) is not running"; exit 3; }
open=""; for c in $CM $CMA2; do cm_alive $c $H && open="$open $c"; done
if [ -n "$open" ]; then
  echo "STOP: fallback session(s) still open:$open. They map the implant and would pollute the final verify."
  echo "      Close them first (only after gen-finish's verify from session B was clean):"
  for c in $open; do echo "      ssh -o ControlPath=$c -O exit root@$H"; done
  exit 3
fi
S2="ssh $K -o ControlPath=$CM2 -o ControlMaster=no -p $P root@$H"
TS=${EV#ebury-live-cure-}
RUN=$(date -u +%Y%m%dT%H%M%SZ)
$S2 -n "test -d /root/$EV" || { echo "STOP: /root/$EV not found on $H"; exit 3; }

# ---- local detectors and alert channel pre-checks: nothing on the host has been changed yet
DFILES="ebury_check2.py ebury_deep.py ebury_maps.py sockets.py implant_maps.py ebury-daily-check ebury-check.service ebury-check.timer"
EXP=$(cd "$DETECTORS" && sha256_local $DFILES | awk '{print $1 "  " $2}')
[ "$(printf '%s\n' "$EXP" | grep -c .)" = 8 ] || { echo "STOP: cannot hash the local detectors in $DETECTORS"; exit 3; }
if [ -n "$ALERT_CONF_SRC" ]; then
  { [ -f "$ALERT_CONF_SRC" ] && [ ! -L "$ALERT_CONF_SRC" ]; } || { echo "STOP: ALERT_CONF_SRC=$ALERT_CONF_SRC is not a regular file"; exit 3; }
  case "$(ls -ln "$ALERT_CONF_SRC" | cut -c1-10)" in -rw-------|-r--------) ;; *) echo "STOP: ALERT_CONF_SRC must be mode 600 (it holds the private topic/token): chmod 600 $ALERT_CONF_SRC"; exit 3 ;; esac
  grep -qE "^[[:space:]]*ALERT_URL=[\"']?https?://" "$ALERT_CONF_SRC" || { echo "STOP: ALERT_CONF_SRC has no ALERT_URL=https://... line"; exit 3; }
fi
# alert_state: ok | missing | not-root-owned | bad-mode | no-url  (of /etc/ebury-check/alert.conf on the host).
# bad-mode = any group/other permission (only 600 and 400 pass): the daily wrapper sources the file as root. It is
# checked BEFORE the file is sourced here.
alert_state() { $S2 -n 'f=/etc/ebury-check/alert.conf; if [ ! -e $f ] && [ ! -L $f ]; then echo missing; elif [ -L $f ] || [ ! -f $f ] || [ "$(stat -c %u $f)" != 0 ]; then echo not-root-owned; elif m=$(stat -c %a $f) && [ "$m" != 600 ] && [ "$m" != 400 ]; then echo bad-mode; elif (ALERT_URL=""; . $f >/dev/null 2>&1; [ -n "$ALERT_URL" ]); then echo ok; else echo no-url; fi'; }
AST=$(alert_state)
# not-root-owned / bad-mode: the wrapper would source it as root, so no timer on top of it, ALLOW_LOG_ONLY or not
alert_unsafe() { case "$1" in not-root-owned|bad-mode) return 0 ;; *) return 1 ;; esac; }
if [ "${ENABLE_TIMER:-0}" = 1 ] && alert_unsafe "$AST"; then
  echo "STOP: ENABLE_TIMER=1 but /etc/ebury-check/alert.conf on the host is '$AST': the daily wrapper sources it as root."
  echo "      Make it a regular root-owned file, mode 600 (chown root:root; chmod 600), and check its content first."
  echo "      Nothing was changed on the host."
  exit 3
fi
if [ "${ENABLE_TIMER:-0}" = 1 ] && [ "${ALLOW_LOG_ONLY:-0}" != 1 ]; then
  if [ "$AST" != ok ] && { [ "$AST" != missing ] || [ -z "$ALERT_CONF_SRC" ]; }; then
    echo "STOP: ENABLE_TIMER=1 but there is no usable alert channel: /etc/ebury-check/alert.conf on the host is '$AST'"
    [ "$AST" = missing ] && echo "      and ALERT_CONF_SRC is not set in $EBURY_CONF."
    echo "      A daily check without a channel only writes to syslog and fails its unit: a reinfection reaches nobody."
    echo "      Set ALERT_CONF_SRC (a local alert.conf, mode 600), fix the host's file by hand, or run with ALLOW_LOG_ONLY=1."
    echo "      Nothing was changed on the host."
    exit 3
  fi
fi

echo "== evidence -> the evidence host ($EVIDENCE_HOST) /srv/evidence/$N-$TS.tar"
# 2.0.9: a failed or truncated copy used to pass unnoticed; the sha256 of a second tar of the unchanged directory on the
# host must equal the copy's (GNU tar output is the same for unchanged files)
DSHA=$(set -o pipefail; $S2 -n "tar -C /root -cf - $EV" | $VM_HELPER "umask 077; cat > /srv/evidence/$N-$TS.tar && sha256sum < /srv/evidence/$N-$TS.tar | cut -c1-64"); TRC=$?
HSHA=$($S2 -n "tar -C /root -cf - $EV | sha256sum | cut -c1-64")
if [ $TRC != 0 ] || ! ev_match "$HSHA" "$DSHA"; then
  echo "STOP: the evidence copy is not verified (transfer rc $TRC; sha256 on the host ${HSHA:-none}, on the evidence host"
  echo "      ${DSHA:-none}). Nothing on the host was changed and /root/$EV is still there: fix the transfer, run again."
  exit 3
fi
echo "   $DSHA  /srv/evidence/$N-$TS.tar (same sha256 as on the host)"
echo "== samples (quarantine + saved mappings) -> /srv/samples, compared with A=$SAMPLE_A and C=$SAMPLE_C"
$VM_HELPER 'bash -s' <<R
set -u
cd /srv/samples || exit 1
st=\$(mktemp -d /srv/samples/.staging-$N-XXXX) && [ -d "\$st" ] || { echo "STOP: mktemp failed"; exit 1; }; chmod 700 \$st
tar -C \$st -xf /srv/evidence/$N-$TS.tar $EV/quarantine $EV/map_files 2>&1 | grep -v 'Not found in archive' | head -3
cnt=0
for f in \$(find \$st -type f ! -name 'INDEX.txt' ! -name '*.txt' ! -name '*.json' 2>/dev/null); do
  head -c 4 \$f | grep -q 'ELF' || continue
  b=\$(basename \$f); d=\$(basename \$(dirname \$f)); t=/srv/samples/${N}_\${d}_\${b}
  [ -e \$t ] || { cp \$f \$t; chown root:analyst \$t 2>/dev/null; chmod 0440 \$t; }
  cnt=\$((cnt+1))
  line="\$(sha256sum \$t | cut -c1-16) \$(stat -c %s \$t) \$(basename \$t | cut -c1-70)"
  for ref in $SAMPLE_A $SAMPLE_C; do
    if [ ! -f \$ref ]; then line="\$line | \$ref missing"
    elif [ \$(stat -c %s \$ref) != \$(stat -c %s \$t) ]; then line="\$line | vs \${ref%%_*}: size differs"
    else n=\$(cmp -l \$ref \$t 2>/dev/null | wc -l); r=\$(cmp -l \$ref \$t 2>/dev/null | awk 'NR==1{a=\$1} {b=\$1} END{if (NR) printf " @0x%x-0x%x", a-1, b-1}'); line="\$line | vs \${ref%%_*}: \$n bytes differ\$r"; fi
  done
  echo "  \$line"
done
rm -rf \$st
echo "  \$cnt ELF file(s). Same size as A or C with a few bytes differing in ONE small range = the known build with a per-host"
echo "  config (A copies differ in 8 bytes); a spread of differences or an unknown size -> analyse before calling the host cleaned"
R

echo "== trusted-sha256"
NAME=${XS%%=*}; SHA=${XS#*=}
$S2 'bash -s' <<R
set -u
f=\$(ls /usr/lib64/$NAME /usr/lib/x86_64-linux-gnu/$NAME /lib/x86_64-linux-gnu/$NAME 2>/dev/null | head -1)
[ -n "\$f" ] || { echo "STOP: $NAME not found"; exit 1; }
live=\$(sha256sum "\$f" | cut -d' ' -f1)
[ "\$live" = "$SHA" ] || { echo "STOP: \$f has \${live:0:12}, expected ${SHA:0:12}; trusted file NOT written"; exit 1; }
install -d -m 700 /etc/ebury-check
grep -q "^$SHA " /etc/ebury-check/trusted-sha256 2>/dev/null || echo "$SHA $NAME off-host package hash, owner-verified; written by post-cure.sh $(date -u +%F)" >> /etc/ebury-check/trusted-sha256
chmod 600 /etc/ebury-check/trusted-sha256; echo "trusted-sha256: \$(wc -l < /etc/ebury-check/trusted-sha256) line(s), \$f = ${SHA:0:12}"
R

echo "== daily detectors (root-only staging, sha256-checked; timer only with ENABLE_TIMER=1 and an alert channel)"
ST=/root/.ebci-$RUN
# mkdir without -p fails on anything already there; the directory must be root's, 0700 and not a symlink before use
STG=$(COPYFILE_DISABLE=1 tar -C "$DETECTORS" -cf - $DFILES | $S2 "umask 077; mkdir -m 700 $ST && [ ! -L $ST ] && [ \"\$(stat -c %u:%a $ST)\" = 0:700 ] && tar -C $ST -xf - && echo STAGED")
DOK=0
if [ "$STG" = STAGED ]; then
  $S2 'bash -s' <<R 2>&1 | tee "$L/$N-detectors-install.txt"
set -u
T=$ST; B=/root/ebury-cure/detectors-bak-$RUN
{ [ -d \$T ] && [ ! -L \$T ] && [ "\$(stat -c %u:%a \$T)" = 0:700 ]; } || { echo "STOP: staging \$T is not a root-only directory; nothing installed"; exit 1; }
cd \$T || exit 1
printf '%s\n' "$EXP" | sha256sum -c --quiet - || { echo "STOP: staged files differ from the local copies; nothing installed"; cd /; rm -rf \$T; exit 1; }
dst() { case \$1 in *.py) echo /usr/local/lib/ebury-check/\$1 ;; ebury-daily-check) echo /usr/local/sbin/\$1 ;; *) echo /etc/systemd/system/\$1 ;; esac; }
for f in $DFILES; do d=\$(dst \$f); if [ -e \$d ] && ! cmp -s \$f \$d; then mkdir -p -m 700 \$B && cp -p \$d \$B/ && echo "   backup: \$d -> \$B/"; fi; done
install -d -m 755 /usr/local/lib/ebury-check
for f in $DFILES; do d=\$(dst \$f); m=644; [ \$f = ebury-daily-check ] && m=755; install -m \$m \$f \$d || { echo "STOP: install \$f failed"; exit 1; }; done
cd /; rm -rf \$T
systemctl daemon-reload
echo "   installed sha256 (host | local):"
printf '%s\n' "$EXP" | while read -r h f; do i=\$(sha256sum "\$(dst \$f)" 2>/dev/null | cut -d' ' -f1); [ "\$i" = "\$h" ] && ok=same || ok=DIFFERS; echo "   \$f  host \${i:0:16}  local \${h:0:16}  \$ok"; done
echo "   timer: \$(systemctl is-enabled ebury-check.timer 2>&1) \$(systemctl is-active ebury-check.timer 2>&1)"
R
  if ! grep -qE 'STOP|DIFFERS' "$L/$N-detectors-install.txt" && [ "$(grep -c ' same$' "$L/$N-detectors-install.txt")" = 8 ]; then DOK=1; fi
else
  echo "STOP: could not create and fill the root-only staging directory $ST on the host; detectors NOT installed"
fi
[ $DOK = 1 ] || echo "!! detectors NOT installed cleanly (see above / $L/$N-detectors-install.txt): the timer is not enabled"

if [ -n "$ALERT_CONF_SRC" ]; then
  if [ "$AST" = missing ]; then
    r=$($S2 'umask 077; install -d -m 700 /etc/ebury-check && [ ! -e /etc/ebury-check/alert.conf ] && cat > /etc/ebury-check/alert.conf.new && chmod 600 /etc/ebury-check/alert.conf.new && mv /etc/ebury-check/alert.conf.new /etc/ebury-check/alert.conf && sha256sum /etc/ebury-check/alert.conf' < "$ALERT_CONF_SRC" | cut -d' ' -f1)
    if [ -n "$r" ] && [ "$r" = "$(sha256_local "$ALERT_CONF_SRC" | cut -d' ' -f1)" ]; then echo "alert.conf: installed from ALERT_CONF_SRC (600, sha256 ${r:0:12})"
    else echo "!! alert.conf: copy from ALERT_CONF_SRC did not verify"; fi
  else
    echo "alert.conf: the host already has one ($AST); ALERT_CONF_SRC not copied (replace it by hand if it is wrong)"
  fi
  AST=$(alert_state)
fi
if [ "${ENABLE_TIMER:-0}" = 1 ] && [ $DOK = 1 ]; then
  if [ "$AST" = ok ]; then
    echo "== alert channel test (ebury-daily-check --test runs the detectors once, then sends a TEST message)"
    $S2 -n 'since=$(date "+%Y-%m-%d %H:%M:%S"); nice -n 10 ionice -c2 -n7 timeout 3600 /usr/local/sbin/ebury-daily-check --test; echo "test rc=$?"; journalctl -t ebury-check --since "$since" -o cat --no-pager 2>/dev/null | sed "s/^/   /"' 2>&1 | tee "$L/$N-alert-test.txt"
    # the detectors' summary of that run (journal line 'result: ...'); anything but clean / clean-partial / SKIPPED and
    # sockets:none = the host is not clean, and the message that went out was the real alert (03.12.2026)
    TRES=$(grep -E '^[[:space:]]*result:' "$L/$N-alert-test.txt" | tail -1 | sed -E 's/^[[:space:]]*result:[[:space:]]*//')
    TBAD=$(printf '%s\n' "$TRES" | tr ' ' '\n' | grep -v '^$' | grep -vE ':(clean|clean-partial|SKIPPED)$|^sockets:none$')
    if grep -q 'send FAILED' "$L/$N-alert-test.txt"; then
      echo "!! STOP: the alert channel refused the test message: timer NOT enabled. Fix /etc/ebury-check/alert.conf, then:"
      echo "   /usr/local/sbin/ebury-daily-check --test && systemctl enable --now ebury-check.timer"
    elif [ -z "$TRES" ]; then
      echo "!! STOP: no 'result:' line from the test run in the journal (journalctl -t ebury-check): the detectors' outcome"
      echo "   is unknown, timer NOT enabled. Read $L/$N-alert-test.txt; run /usr/local/sbin/ebury-daily-check --test by hand."
    elif [ -n "$TBAD" ]; then
      echo "!! STOP: the detectors were NOT clean in the test run: $(printf '%s' "$TBAD" | tr '\n' ' ')"
      echo "   The message that went out was the real alert ('POSSIBLE EBURY (during --test)'). Timer NOT enabled:"
      echo "   read $L/$N-alert-test.txt and the detector output before calling this host cured."
    else
      $S2 -n 'systemctl enable --now ebury-check.timer >/dev/null 2>&1; echo "timer: $(systemctl is-enabled ebury-check.timer 2>&1) $(systemctl is-active ebury-check.timer 2>&1)"'
      echo "CONFIRM: a TEST message 'Ebury check: <host>' must have arrived on your alert channel. If it did not, the"
      echo "         daily check alerts nobody: fix alert.conf (or systemctl disable --now ebury-check.timer)."
    fi
  elif alert_unsafe "$AST"; then
    echo "!! STOP: /etc/ebury-check/alert.conf is '$AST' (the wrapper sources it as root): timer NOT enabled"
  elif [ "${ALLOW_LOG_ONLY:-0}" = 1 ]; then
    $S2 -n 'systemctl enable --now ebury-check.timer >/dev/null 2>&1; echo "timer: $(systemctl is-enabled ebury-check.timer 2>&1) $(systemctl is-active ebury-check.timer 2>&1)"'
    echo "!! LOG ONLY (ALLOW_LOG_ONLY=1, alert.conf '$AST'): a reinfection shows up only in syslog (tag ebury-check) and a failed unit"
  else
    echo "!! STOP: no usable alert channel (alert.conf '$AST'): timer NOT enabled"
  fi
elif [ "${ENABLE_TIMER:-0}" != 1 ]; then
  # 2.0.9: a re-cured host usually still has the timer enabled from its first cure (see timer_note)
  timer_note "$($S2 -n 'systemctl is-enabled ebury-check.timer 2>/dev/null' | head -1)" "$AST" "$DOK"
fi
echo "== apt timers paused by gen-apply.sh"
$S2 -n 'f=/root/ebury-cure/paused-timers.txt; if [ -s $f ]; then for t in $(sort -u $f); do systemctl start $t && echo "started $t"; done; mv $f $f.done-$(date -u +%Y%m%dT%H%M%SZ); else echo "none"; fi'
echo "== sshd unit: $($S2 -n 'for u in ssh sshd; do systemctl list-unit-files --no-legend $u.service 2>/dev/null | grep -q . && echo "$u.service $(systemctl is-active $u.service)"; done')"

echo "== final verify"
PYC=$($S2 -n "$PYSEL")
[ -n "$PYC" ] || { echo "STOP: the host did not name a python interpreter; final verify NOT run"; exit 3; }
$S2 -n "cd /root/ebury-cure; rm -f verify-final.json; $PYC ebury_live_cure_v2.py --verify ${VFLAGS:-} $X --report /root/ebury-cure/verify-final.json > /root/ebury-cure/verify-final.txt 2>&1; echo rc=\$?"
$S2 -n 'cat /root/ebury-cure/verify-final.txt' > "$L/$N-verify-final.txt"
grep -E '^RESULT|^!! ' "$L/$N-verify-final.txt" | cut -c1-220 | head -30
HARD=$($S2 -n "cd /; $PYC -c \"import json; print(len(json.load(open('/root/ebury-cure/verify-final.json')).get('hard') or []))\" 2>/dev/null || echo NO-REPORT")
echo "hard findings: $HARD   (full: $L/$N-verify-final.txt)"
if [ "${WRITE_BASELINE:-0}" = 1 ]; then
  if [ "$HARD" = 0 ]; then
    $S2 -n "install -d -m 700 /etc/ebury-check; cd /root/ebury-cure; $PYC ebury_live_cure_v2.py --verify ${VFLAGS:-} $X --write-baseline /etc/ebury-check/baseline.json --baseline-days 14 >/dev/null 2>&1; cd /; $PYC -c \"from __future__ import print_function; import json; [print('  accepted:', k, '->', v[:120]) for k, v in sorted(json.load(open('/etc/ebury-check/baseline.json'))['keys'].items())]\""
  else echo "baseline NOT written: $HARD hard finding(s)"; fi
else
  echo "baseline not written (WRITE_BASELINE=1 after reading the verify; accept only the owner's screens and known review items)"
fi
