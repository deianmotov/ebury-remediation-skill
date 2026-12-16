#!/bin/bash
# deploy-detectors.sh HOSTS_FILE  -- bring the INSTALLED daily Ebury check up to the skill's detector set.
# DRY RUN by default: per host it compares the installed sha256 with the local files, reports the alert channel and the
# timer, and runs the NEW detectors once directly over stdin (nothing is written) so that new FLAG classes show up
# BEFORE the next timer run (write /etc/ebury-check/allow-maps.txt entries first, e.g. packed vendor programs).
# APPLY=1 installs. Only hosts that already have /usr/local/lib/ebury-check are touched (first installs: post-cure.sh,
# or by hand per references/post-cure.md); a host whose probe did not run (sudo -n wants a password, the session dropped) is PROBE-FAILED and counted
# as failed, never as not installed. Per host: stage in a root-only dir under /root, check the staged files' sha256 against the local ones,
# back up to /usr/local/lib/ebury-check.bak-<date> and /usr/local/sbin/ebury-daily-check.bak-<date> (the first run of
# the day keeps the pre-deploy state), install the five detectors, replace ebury-daily-check ONLY where
# /etc/ebury-check/alert.conf has an ALERT_URL (elsewhere the generic wrapper would only log: reported as
# no-alert-channel; a kept wrapper with a URL written into its code is shown as wrapper=kept(HARD-CODED URL): an old
# wrapper may post hostnames to a public topic, replace or neutralise it by hand), compare the installed sha256 again, then run every detector once DIRECTLY with nice/ionice (no
# alert is sent). The service is NOT started (a service run can raise a real alert on a race): RUN_SERVICE=1 starts it
# once, only when every direct run is clean. Units and timer state are left as they are; "installed but timer off"
# is reported as UNMONITORED. HOSTS_FILE lines: "name user host port" (user != root -> sudo -n). One connection per
# host, serial (CSF/cPHulk). Before APPLY the local detector tests must pass (SKIP_TESTS=1 to skip; run them under
# python2.7 too when EL7 hosts are in the list).
set -u
. "$(dirname "$0")/ebury-common.sh"
HF=${1:?usage: [APPLY=1] [RUN_SERVICE=1] deploy-detectors.sh HOSTS_FILE}
[ -r "$HF" ] || { echo "STOP: cannot read $HF"; exit 2; }
grep -vE '^[[:space:]]*(#|$)' "$HF" | grep -q . || { echo "STOP: $HF has no host lines (name user host port)"; exit 2; }
APPLY=${APPLY:-0}; RUN_SERVICE=${RUN_SERVICE:-0}
DETS="ebury_check2.py ebury_deep.py ebury_maps.py sockets.py implant_maps.py"
FILES="$DETS ebury-daily-check"
for f in $FILES; do [ -s "$DETECTORS/$f" ] || { echo "STOP: $DETECTORS/$f is missing or empty"; exit 2; }; done
lsha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -c1-64; }
EXP=$(for f in $FILES; do printf '%s %s\n' "$(lsha "$DETECTORS/$f")" "$f"; done)
printf '%s\n' "$EXP" | awk 'length($1)!=64{bad=1} END{exit bad}' || { echo "STOP: could not hash the local files"; exit 2; }
if [ "$APPLY" = 1 ] && [ "${SKIP_TESTS:-0}" != 1 ]; then
  command -v python3 >/dev/null 2>&1 || { echo "STOP: python3 not found for the detector tests (SKIP_TESTS=1 to skip)"; exit 2; }
  nt=0
  for t in "$DETECTORS"/tests/*.py; do
    [ -f "$t" ] || continue
    python3 -I "$t" >/dev/null 2>&1 || { echo "STOP: detector test failed: $t (run it by hand)"; exit 2; }
    nt=$((nt+1))
  done
  for f in $DETS; do python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$DETECTORS/$f" || { echo "STOP: $f does not parse"; exit 2; }; done
  echo "local detector tests: $nt passed; detectors parse"
fi
TS=$(date -u +%Y%m%d)
O="$L/deploy-detectors-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$O"
printf '%s\n' "$EXP" > "$O/expected-sha256.txt"
TOBIN=$(command -v timeout || command -v gtimeout || true)
[ "$APPLY" = 1 ] && echo "== APPLY: installing on hosts that already run the check (service runs: $([ "$RUN_SERVICE" = 1 ] && echo 'once, if clean' || echo none))" \
                || echo "== DRY RUN (APPLY=1 installs): installed vs local, alert channel, timer, and a direct run of the NEW set"

# Read-only probe of the installed check (POSIX sh, as root).
PROBE='cd /; L=/usr/local/lib/ebury-check; W=/usr/local/sbin/ebury-daily-check
[ -d "$L" ] && [ ! -L "$L" ] && echo "detdir yes" || echo "detdir no"
for f in ebury_check2.py ebury_deep.py ebury_maps.py sockets.py implant_maps.py; do
  if [ -f "$L/$f" ]; then echo "sha $(sha256sum "$L/$f" | cut -c1-64) $f"; else echo "sha none $f"; fi; done
if [ -f "$W" ]; then echo "sha $(sha256sum "$W" | cut -c1-64) ebury-daily-check"; else echo "sha none ebury-daily-check"; fi
if [ -f "$W" ] && grep -vE "^[[:space:]]*#" "$W" | grep -qE "https?://"; then echo "wrapperurl yes"; else echo "wrapperurl no"; fi
if [ -r /etc/ebury-check/alert.conf ] && grep -Eq "^[[:space:]]*(export[[:space:]]+)?ALERT_URL=[\"'"'"']?[^\"'"'"'[:space:]#]" /etc/ebury-check/alert.conf; then echo "alert yes"; else echo "alert no"; fi
echo "timer $(systemctl is-enabled ebury-check.timer 2>/dev/null | head -1) $(systemctl is-active ebury-check.timer 2>/dev/null | head -1)"
echo "allowmaps $(grep -c . /etc/ebury-check/allow-maps.txt 2>/dev/null || echo 0)"'

# Install + verify + direct run (POSIX sh, as root). Variables T TS RUN_SERVICE EXP are prepended by the driver.
INSTALL='cd /; L=/usr/local/lib/ebury-check; W=/usr/local/sbin/ebury-daily-check
DETS="ebury_check2.py ebury_deep.py ebury_maps.py sockets.py implant_maps.py"
case "$T" in /root/.ebci-*) ;; *) echo "STOP: unexpected staging dir $T"; exit 3 ;; esac
if [ ! -d "$T" ] || [ -L "$T" ] || [ "$(stat -c %u "$T")" != 0 ]; then echo "STOP: staging dir $T is not a root-owned directory"; exit 3; fi
fail=""
printf "%s\n" "$EXP" | while read -r h f; do
  [ -n "$f" ] || continue
  [ -f "$T/$f" ] && [ ! -L "$T/$f" ] && [ "$(sha256sum "$T/$f" | cut -c1-64)" = "$h" ] || echo "BAD $f"
done > "$T/.check"
if grep -q . "$T/.check"; then echo "STOP: staged files differ from the local ones: $(tr "\n" " " < "$T/.check")"; rm -rf "$T"; exit 3; fi
[ -d "$L" ] && [ ! -L "$L" ] || { echo "STOP: $L is missing (first installs: post-cure.sh)"; rm -rf "$T"; exit 3; }
if [ -r /etc/ebury-check/alert.conf ] && grep -Eq "^[[:space:]]*(export[[:space:]]+)?ALERT_URL=[\"'"'"']?[^\"'"'"'[:space:]#]" /etc/ebury-check/alert.conf; then
  WR=replace; [ -f "$W" ] && [ "$(sha256sum "$W" | cut -c1-64)" = "$(sha256sum "$T/ebury-daily-check" | cut -c1-64)" ] && WR=same
else WR=kept-no-alert-channel; fi
if [ ! -e "$L.bak-$TS" ]; then cp -a "$L" "$L.bak-$TS" || { echo "STOP: backup of $L failed"; rm -rf "$T"; exit 3; }; fi
if [ "$WR" = replace ] && [ -f "$W" ] && [ ! -e "$W.bak-$TS" ]; then cp -a "$W" "$W.bak-$TS" || { echo "STOP: backup of $W failed"; rm -rf "$T"; exit 3; }; fi
echo "backup: $L.bak-$TS$([ "$WR" = replace ] && [ -e "$W.bak-$TS" ] && echo " $W.bak-$TS")"
for f in $DETS; do install -m 644 -o root -g root "$T/$f" "$L/$f" || fail="$fail $f"; done
if [ "$WR" = replace ]; then install -m 755 -o root -g root "$T/ebury-daily-check" "$W" || fail="$fail ebury-daily-check"; fi
rm -rf "$T"
[ -z "$fail" ] || echo "!! install failed:$fail (backup: $L.bak-$TS)"
echo "== installed"
for f in $DETS; do echo "$(sha256sum "$L/$f" | cut -c1-64) $f"; done
[ -f "$W" ] && echo "$(sha256sum "$W" | cut -c1-64) ebury-daily-check"
echo "== wrapper $WR"
echo "== direct run"
if command -v python3 >/dev/null 2>&1 && python3 -I -c 1 >/dev/null 2>&1; then PY="python3 -I"
elif [ -x /usr/libexec/platform-python ] && /usr/libexec/platform-python -I -c 1 >/dev/null 2>&1; then PY="/usr/libexec/platform-python -I"
else PY="python -E -s"; fi
NI="nice -n 10"; command -v ionice >/dev/null 2>&1 && NI="$NI ionice -c3"
ALL=clean
for d in ebury_check2 ebury_deep ebury_maps implant_maps; do
  R=$($NI timeout 900 $PY "$L/$d.py" 2>&1); RC=$?
  RES=$(printf "%s\n" "$R" | grep "^RESULT:" | tail -1); echo "$d: ${RES:-NO RESULT rc=$RC}"
  case "$RES" in "RESULT: clean"*|"RESULT: SKIPPED"*) [ "$RC" = 0 ] || ALL=dirty ;;
    *) ALL=dirty; printf "%s\n" "$R" | grep -E "^(!! |FLAG |HIDDEN|SYMLINK|MAPPED)" | head -8 ;; esac
done
SO=$(timeout 60 $PY "$L/sockets.py" 2>&1); echo "sockets: ${SO:-none}"; [ -z "$SO" ] || ALL=dirty
echo "ALL=$ALL"
echo "timer: $(systemctl is-enabled ebury-check.timer 2>/dev/null | head -1) $(systemctl is-active ebury-check.timer 2>/dev/null | head -1)"
if [ "$ALL" = clean ] && [ "$RUN_SERVICE" = 1 ]; then systemctl start --no-block ebury-check.service && echo "service started (no-block)"; fi'

n_ok=0; n_skip=0; n_bad=0
while read -r n u h p rest <&3; do   # fd 3: an ssh in the loop must never eat the host list
  case "$n" in ''|'#'*) continue;; esac
  case "$p" in ''|*[!0-9]*) printf '%-16s BAD-LINE (want: name user host port)\n' "$n"; n_bad=$((n_bad+1)); continue;; esac
  S=""; [ "$u" != root ] && S="sudo -n"
  CM=$CMDIR/dd-$n; F=$O/$n.txt; : > "$F"
  ok=0; for i in 1 2 3; do ssh $K -p "$p" -o ControlMaster=yes -o ControlPath="$CM" -o ControlPersist=300 -fN "$u@$h" >/dev/null 2>>"$F" </dev/null && { ok=1; break; }; sleep 5; done
  [ $ok = 1 ] || { printf '%-16s UNREACHABLE %s\n' "$n" "$(tail -1 "$F" | cut -c1-80)"; n_bad=$((n_bad+1)); continue; }
  X="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $p $u@$h"
  echo "### probe" >> "$F"; printf '%s\n' "$PROBE" | $X "$S sh -s" >> "$F" 2>&1
  pr=$(awk '/^### probe/{f=1;next} /^###/{f=0} f' "$F")
  # only an explicit 'detdir no' means not installed; no detdir line = the probe did not run (sudo -n asking for a
  # password, a dropped session): a failure, not a skip (03.12.2026 review)
  case "$(printf '%s\n' "$pr" | awk '$1=="detdir"{print $2}' | tail -1)" in
    yes) ;;
    no) printf '%-16s not-installed (skipped; first installs: post-cure.sh)\n' "$n"; n_skip=$((n_skip+1))
        ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null; continue ;;
    *) printf '%-16s PROBE-FAILED %s\n' "$n" "$(printf '%s\n' "$pr" | grep -v '^[[:space:]]*$' | head -1 | cut -c1-80)"; n_bad=$((n_bad+1))
       ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null; continue ;;
  esac
  alert=$(printf '%s\n' "$pr" | awk '$1=="alert"{print $2}')
  wurl=$(printf '%s\n' "$pr" | awk '$1=="wrapperurl"{print $2}')   # the INSTALLED wrapper has a URL in its code
  timer=$(printf '%s\n' "$pr" | awk '$1=="timer"{print $2"/"$3}')
  stale=$(printf '%s\n' "$EXP" | while read -r hh ff; do [ "$(printf '%s\n' "$pr" | awk -v f="$ff" '$1=="sha" && $3==f {print $2}')" = "$hh" ] || printf '%s ' "$ff"; done)
  mon=""; [ "$timer" = enabled/active ] || mon=" UNMONITORED(installed but timer $timer)"
  if [ "$APPLY" != 1 ]; then
    # DRY: the NEW detectors, read-only, straight from the operator's copy
    PYR='cd /; if command -v python3 >/dev/null 2>&1 && python3 -I -c 1 >/dev/null 2>&1; then P="python3 -I"; elif [ -x /usr/libexec/platform-python ] && /usr/libexec/platform-python -I -c 1 >/dev/null 2>&1; then P="/usr/libexec/platform-python -I"; else P="python -E -s"; fi; N="nice -n 10"; command -v ionice >/dev/null 2>&1 && N="$N ionice -c3"; exec '"$S"' $N $P -'
    ALL=clean; dirty=""
    for t in ebury_check2.py ebury_deep.py ebury_maps.py implant_maps.py sockets.py; do
      echo "### new $t" >> "$F"; ${TOBIN:+$TOBIN 900} $X "$PYR" < "$DETECTORS/$t" >> "$F" 2>&1
      sec=$(awk -v s="### new $t" '$0==s{f=1;next} /^###/{f=0} f' "$F")
      if [ "$t" = sockets.py ]; then [ -z "$sec" ] || { ALL=dirty; dirty="$dirty sockets:$(printf '%s' "$sec" | tr '\n' ' ' | cut -c1-60)"; }; continue; fi
      res=$(printf '%s\n' "$sec" | grep '^RESULT:' | tail -1)
      case "$res" in "RESULT: clean-partial"*) dirty="$dirty ${t%.py}:clean-partial";; "RESULT: clean"*|"RESULT: SKIPPED"*) ;;
        *) ALL=dirty; dirty="$dirty ${t%.py}:$(printf '%s' "${res:-NO RESULT}" | cut -d' ' -f2)";; esac
    done
    wr=same; case " $stale " in *" ebury-daily-check "*) [ "$alert" = yes ] && wr=would-replace || wr=would-keep\(no-alert-channel\);; esac
    [ "$wr" = would-keep\(no-alert-channel\) ] && [ "$wurl" = yes ] && wr="would-keep(HARD-CODED URL)"
    printf '%-16s DRY would-update=[%s] wrapper=%s alert=%s timer=%s new-set: ALL=%s%s%s\n' "$n" "${stale% }" "$wr" "$alert" "$timer" "$ALL" "$dirty" "$mon"
    n_ok=$((n_ok+1)); ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null; continue
  fi
  # APPLY: stage in a fresh root-only dir under /root, then install from it
  st=$(COPYFILE_DISABLE=1 tar -C "$DETECTORS" -cf - $FILES | $X "$S sh -c 'umask 077; T=\$(mktemp -d /root/.ebci-XXXXXXXX) && tar -C \"\$T\" -xf - 2>/dev/null; echo \"STAGED \$T\"'" 2>>"$F")
  T=$(printf '%s\n' "$st" | awk '$1=="STAGED"{print $2}' | tail -1)
  case "$T" in /root/.ebci-[A-Za-z0-9]*) ;; *) printf '%-16s STOP staging failed (%s)\n' "$n" "$(printf '%s' "$st" | tr '\n' ' ' | cut -c1-60)"; n_bad=$((n_bad+1)); ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null; continue;; esac
  case "$T" in *[!A-Za-z0-9/._-]*) printf '%-16s STOP odd staging path\n' "$n"; n_bad=$((n_bad+1)); ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null; continue;; esac
  echo "### apply" >> "$F"
  { printf 'T=%s\nTS=%s\nRUN_SERVICE=%s\nEXP="%s"\n' "$T" "$TS" "$RUN_SERVICE" "$EXP"; printf '%s\n' "$INSTALL"; } | $X "$S sh -s" >> "$F" 2>&1
  ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null
  ap=$(awk '/^### apply/{f=1;next} f' "$F")
  wr=$(printf '%s\n' "$ap" | awk '$1=="==" && $2=="wrapper"{print $3}')
  got=$(printf '%s\n' "$ap" | awk '/^== installed/{f=1;next} /^== /{f=0} f{print $1, $2}')
  if [ "$wr" = replace ] || [ "$wr" = same ]; then want=$EXP; gotc=$(printf '%s\n' "$got" | grep -v '^$')
  else want=$(printf '%s\n' "$EXP" | grep -v ' ebury-daily-check$'); gotc=$(printf '%s\n' "$got" | grep -v '^$' | grep -v ' ebury-daily-check$'); fi
  if printf '%s\n' "$ap" | grep -q '^STOP'; then shaok="STOP($(printf '%s\n' "$ap" | grep -m1 '^STOP' | cut -c7-80))"
  elif [ "$gotc" = "$want" ]; then shaok=sha-ok; else shaok=SHA-MISMATCH; fi
  case "$shaok" in sha-ok) n_ok=$((n_ok+1));; *) n_bad=$((n_bad+1));; esac
  case "$wr" in kept-no-alert-channel) if [ "$wurl" = yes ]; then wr="kept(HARD-CODED URL)"; else wr="kept(no-alert-channel)"; fi;; replace) wr=replaced;; esac
  printf '%-16s %s %s wrapper=%s timer=%s%s%s | %s\n' "$n" "$shaok" "$(printf '%s\n' "$ap" | grep -E '^ALL=' | tail -1)" "${wr:-?}" \
    "$(printf '%s\n' "$ap" | awk '/^timer:/{print $2"/"$3}' | tail -1)" "$mon" "$(printf '%s\n' "$ap" | grep -q 'service started' && echo ' service-started')" \
    "$(printf '%s\n' "$ap" | grep -E '^(ebury_|implant_maps)' | grep -vE 'RESULT: clean( |$)' | tr '\n' ' ' | cut -c1-120)"
done 3< "$HF"
echo "done: $n_ok ok, $n_skip not installed, $n_bad failed/unreachable. full output: $O"
[ "$APPLY" = 1 ] || echo "next: read the FLAG lines of the new set; write allow-maps entries BEFORE the next timer run; then APPLY=1"
