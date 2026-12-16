#!/bin/bash
# sweep.sh HOSTS_FILE  -- READ-ONLY Ebury status of many hosts, one at a time (one TCP connection per host: CSF and
# cPHulk ban parallel logins). HOSTS_FILE lines: "name user host port" (user != root -> sudo -n).
# Pipes the five raw-syscall detectors over stdin (ebury_check2, ebury_deep, sockets, ebury_maps, implant_maps) and
# reads the installed daily check's state; nothing is written on the hosts. Output: one line per host and
# $EBURY_LOGDIR/sweep-<ts>/<name>.txt with the full detector output.
#
# Verdict (sweep_verdict below; offline test: tests/test_sweep_verdict.sh). Every class that applies is printed, the
# strongest first, so a row starts with "clean" only when nothing at all needs a look:
#   INFECTED(...)   implant evidence: ebury_check2 SUSPICIOUS; an IOC socket; implant_maps MAPPED; ebury_deep '!!' for a
#                   setuid/setgid keyutils file, a libkeyutils.so.1.N.2 file, a keyutils file of a known implant size
#                   ('<N>-byte keyutils file': 64600 = 1.8.4a, 67480 = 1.8.5, older builds; 2.0.9), the known trojan
#                   libkeyutils (KNOWN_BAD hash), a keyutils file inside a hwcap/tls directory, a hidden file/PID/socket
#                   or a process mapping an Ebury-style library; an ebury_maps FLAG with an Ebury marker
#   SUSPECT(maps:keyutils)  an ebury_maps FLAG naming keyutils/keystats/llz5 (e.g. a deleted keyutils at a packaged path
#                   that differs from the installed file): restart the holders, compare with the official package, sweep again
#   INCOMPLETE(...) a detector gave no RESULT (timeout, no python, lost connection) or sockets.py printed an error
#   not-checked(...) a detector does not support this arch (RESULT: SKIPPED) - not clean
#   partial(maps)   ebury_maps RESULT: clean-partial (no package database: only the memfd/anonymous-ELF/temp-dir checks ran)
#   partial(deep)   ebury_deep's raw-vs-libc walk stopped at its budget ('INFO WALK truncated ...', RESULT: clean-partial):
#                   the roots after the cut were not compared
#   review(...)     other ebury_deep '!!' lines (LD_PRELOAD env, dpkg MISMATCH, ld.so.cache, module mismatch, ld.so.preload)
#                   or other ebury_maps FLAGs: read them in the full output, never count them as clean
# Daily-check columns: daily=enabled|OFF|none (OFF = installed but the timer is not enabled+active: unmonitored),
# last=<date> clean|partial|DIRTY of the last ebury-check run (partial = a SKIPPED or clean-partial detector;
# OLD = older than 2 days), det=ok|STALE(...)|none and
# tool=ok|STALE|none = installed detectors/wrapper and /root/ebury-cure tool against the skill's files (sha256).
# Only for an enabled timer (2.0.9): alert=NONE = no alert.conf and no URL in the installed wrapper (it only logs);
# alert=HARD-CODED = no alert.conf, but the installed wrapper posts to a URL written in its code (an old install, maybe
# a public topic: it does alert, there; post-cure.sh replaces such a wrapper with one that only logs without alert.conf).

# ---- pure functions (sourced by the offline test with SWEEP_LIB=1) ----
# sweep_sect FILE NAME: the lines of one '### NAME' section
sweep_sect() { awk -v s="### $2" '$0==s{f=1;next} /^### /{f=0} f' "$1"; }
sweep_res() { printf '%s\n' "$1" | awk '/^RESULT:/{r=$2} END{print r}'; }
# ebury_deep '!!' lines that are on-disk or hidden implant evidence (INFECTED). Other '!!' lines are review items:
# LD_PRELOAD in an environment is a harmless carrier on cured LXC nodes, ld.so.cache can be stale without ldconfig.
# 2.0.9: '<N>-byte keyutils file' for every known implant size (ebury_deep 16.12.2026; older ones print only 64600)
SWEEP_DEEP_INF='^!! (setuid/setgid bit on |Ebury-style extra library file |[0-9]+-byte keyutils file |known trojan libkeyutils |keyutils file inside a hwcap/tls directory |HIDDEN FILE |HIDDEN PID |socket hidden from libc|process maps Ebury-style )'

# sweep_verdict FILE: sets SV_VERDICT SV_C2 SV_DEEP SV_SO SV_MP SV_IM
sweep_verdict() {
  local F=$1 c2s ds ss ms is inf="" sus="" inc="" nc="" part="" rev="" bang flags v
  c2s=$(sweep_sect "$F" ebury_check2.py); ds=$(sweep_sect "$F" ebury_deep.py); ss=$(sweep_sect "$F" sockets.py)
  ms=$(sweep_sect "$F" ebury_maps.py); is=$(sweep_sect "$F" implant_maps.py)
  SV_C2=$(sweep_res "$c2s"); SV_DEEP=$(sweep_res "$ds"); SV_MP=$(sweep_res "$ms")
  SV_IM=$(printf '%s\n' "$is" | awk '/^RESULT:/{$1=""; r=$0} END{sub(/^ +/, "", r); print r}')
  SV_SO=$(printf '%s\n' "$ss" | grep -oE '@(event|tmp)-[A-Za-z0-9]{10}|@UDEV-[A-Za-z0-9]{6,12}' | sort -u | tr '\n' ' ')
  SV_SO=${SV_SO% }
  # ebury_check2: hidden files/PIDs/symlinks from libc (anything but clean/SKIPPED with a RESULT is SUSPICIOUS)
  case "$SV_C2" in clean) ;; SKIPPED) nc="$nc,check2" ;; '') inc="$inc,check2" ;; *) inf="$inf,check2" ;; esac
  # ebury_deep: on-disk implant evidence counts even without a RESULT line (a timeout after the library scan)
  # (no "grep -vq": the macOS grep (ugrep) returns a different status for -v with -q; use grep -v | grep -q .)
  bang=$(printf '%s\n' "$ds" | grep -E '^!! ')
  printf '%s\n' "$bang" | grep -qE "$SWEEP_DEEP_INF" && inf="$inf,deep"
  printf '%s\n' "$bang" | grep -E '^!! ' | grep -vE "$SWEEP_DEEP_INF" | grep -q . && rev="$rev,deep"
  case "$SV_DEEP" in
    clean) ;; SKIPPED) nc="$nc,deep" ;; '') inc="$inc,deep" ;; clean-partial) ;;
    *) [ -n "$bang" ] || rev="$rev,deep" ;;                       # SUSPICIOUS without '!!' lines: read the output
  esac
  # the walk stopped at its budget: never clean by silence (03.12.2026), with or without findings
  { [ "$SV_DEEP" = clean-partial ] || printf '%s\n' "$ds" | grep -q '^INFO WALK truncated'; } && part="$part,deep"
  # sockets.py prints only IOC socket names; anything else there is an error, not a clean result
  if [ -n "$SV_SO" ]; then inf="$inf,sockets"
  elif printf '%s\n' "$ss" | grep -q '[^[:space:]]'; then inc="$inc,sockets"; fi
  # ebury_maps: marker -> INFECTED, implant-family names -> SUSPECT, other FLAGs -> review
  flags=$(printf '%s\n' "$ms" | grep -E '^FLAG ')
  printf '%s\n' "$flags" | grep -q 'carries an Ebury marker' && inf="$inf,maps:marker"
  printf '%s\n' "$flags" | grep -v 'carries an Ebury marker' | grep -qiE 'keyutils|keystats|llz5' && sus="$sus,maps:keyutils"
  printf '%s\n' "$flags" | grep -E '^FLAG ' | grep -v 'carries an Ebury marker' | grep -viE 'keyutils|keystats|llz5' | grep -q . && rev="$rev,maps"
  case "$SV_MP" in
    clean) ;; SKIPPED) nc="$nc,maps" ;; '') inc="$inc,maps" ;; clean-partial) part="$part,maps" ;;
    *) [ -n "$flags" ] || rev="$rev,maps" ;;
  esac
  # implant_maps: any process mapping an implant-family file
  if printf '%s\n' "$is" | grep -qE '^MAPPED pid=' || printf '%s\n' "$SV_IM" | grep -q '^MAPPED'; then inf="$inf,implant_maps"
  else case "$SV_IM" in clean*) ;; SKIPPED*) nc="$nc,implant_maps" ;; '') inc="$inc,implant_maps" ;; *) rev="$rev,implant_maps" ;; esac; fi
  v=""
  [ -n "$inf" ] && v="$v INFECTED(${inf#,})"
  [ -n "$sus" ] && v="$v SUSPECT(${sus#,})"
  [ -n "$inc" ] && v="$v INCOMPLETE(${inc#,})"
  [ -n "$nc" ] && v="$v not-checked(${nc#,})"
  [ -n "$part" ] && v="$v partial(${part#,})"
  [ -n "$rev" ] && v="$v review(${rev#,})"
  v=${v# }; SV_VERDICT=${v:-clean}
}

# sweep_daily FILE: sets SD_DAILY SD_LAST SD_DET SD_TOOL SD_ALERT SD_ALCOL from the '### daily' section. Needs LOCAL_SHAS
# ("<sha256> <file>" lines for the detectors + ebury-daily-check), LOCAL_TOOL_SHA and SWEEP_OLD (YYYY-MM-DD; a last run
# before it is OLD).
sweep_daily() {
  local ds e a ld lr f h want got stale="" short
  ds=$(sweep_sect "$1" daily)
  e=$(printf '%s\n' "$ds" | awk '$1=="timer"{print $2}'); a=$(printf '%s\n' "$ds" | awk '$1=="timer"{print $3}')
  if [ "$(printf '%s\n' "$ds" | awk '$1=="detdir"{print $2}')" != yes ]; then SD_DAILY=none
  elif [ "$e" = enabled ] && [ "$a" = active ]; then SD_DAILY=enabled
  else SD_DAILY="OFF(${e:-?}/${a:-?})"; fi
  ld=$(printf '%s\n' "$ds" | awk '$1=="last"{print $2}')
  lr=$(printf '%s\n' "$ds" | awk '$1=="last"{$1=""; $2=""; sub(/^ +/, ""); print}')
  if [ -z "$ld" ] || [ "$ld" = none ]; then SD_LAST=none
  else
    if [ -z "$lr" ]; then SD_LAST="$ld ?"
    elif printf '%s\n' "$lr" | tr ' ' '\n' | grep -v '^$' | grep -vE ':(clean|clean-partial|SKIPPED)$|^sockets:none$' | grep -q .; then SD_LAST="$ld DIRTY"
    elif printf '%s\n' "$lr" | grep -qE ':(SKIPPED|clean-partial)( |$)'; then SD_LAST="$ld partial"
    else SD_LAST="$ld clean"; fi
    case "$ld" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) [ -n "${SWEEP_OLD:-}" ] && [[ "$ld" < "$SWEEP_OLD" ]] && SD_LAST="$SD_LAST(OLD)" ;; esac
  fi
  if [ "$(printf '%s\n' "$ds" | awk '$1=="detdir"{print $2}')" != yes ]; then SD_DET=none
  else
    while read -r h f; do
      [ -n "$f" ] || continue
      case "$f" in ebury-daily-check) want=/usr/local/sbin/ebury-daily-check ;; *) want=/usr/local/lib/ebury-check/$f ;; esac
      got=$(printf '%s\n' "$ds" | awk -v p="$want" '$1=="sha" && $3==p {print $2}')
      if [ "$got" != "$h" ]; then
        case "$f" in ebury_check2.py) short=check2 ;; ebury_deep.py) short=deep ;; ebury_maps.py) short=maps ;;
          implant_maps.py) short=implant_maps ;; sockets.py) short=sockets ;; ebury-daily-check) short=wrapper ;; *) short=$f ;; esac
        stale="$stale,$short"
      fi
    done <<EOF
${LOCAL_SHAS:-}
EOF
    if [ -n "$stale" ]; then SD_DET="STALE(${stale#,})"; else SD_DET=ok; fi
  fi
  got=$(printf '%s\n' "$ds" | awk '$1=="sha" && $3=="/root/ebury-cure/ebury_live_cure_v2.py" {print $2}')
  if [ -z "$got" ] || [ "$got" = none ]; then SD_TOOL=none
  elif [ "$got" = "${LOCAL_TOOL_SHA:-}" ]; then SD_TOOL=ok
  else SD_TOOL=STALE; fi
  SD_ALERT=$(printf '%s\n' "$ds" | awk '$1=="alert"{print $2}')
  # 2.0.9: the alert column, only for an enabled timer: '' (alert.conf), ' alert=HARD-CODED' (no alert.conf, a URL in the
  # installed wrapper's code), ' alert=NONE' (neither: it only logs; also an older sweep's 'alert no')
  SD_ALCOL=""
  if [ "$SD_DAILY" = enabled ]; then
    case "${SD_ALERT:-}" in yes) ;; hardcoded) SD_ALCOL=" alert=HARD-CODED" ;; *) SD_ALCOL=" alert=NONE" ;; esac
  fi
}

# Read-only state of the installed daily check (POSIX sh, run as root on the host). 2.0.9: defined here, above the
# SWEEP_LIB return, so that the offline test runs its alert probe on fake files.
DAILY_SH='cd /
e=$(systemctl is-enabled ebury-check.timer 2>/dev/null | head -1); a=$(systemctl is-active ebury-check.timer 2>/dev/null | head -1)
echo "timer ${e:-absent} ${a:-unknown}"
l=$(journalctl -t ebury-check -n 500 -o short-iso --no-pager 2>/dev/null | grep "result:" | tail -1)
if [ -n "$l" ]; then d=$(printf "%s" "$l" | cut -c1-10)
else l=$(grep -h "ebury-check.*result:" /var/log/messages /var/log/syslog 2>/dev/null | tail -1); d=$(date -d "$(printf "%s" "$l" | cut -c1-15)" +%F 2>/dev/null); fi
if [ -n "$l" ]; then echo "last ${d:-?} $(printf "%s" "$l" | sed "s/.*result: *//" | cut -c1-200)"; else echo "last none"; fi
if [ -r /etc/ebury-check/alert.conf ] && grep -Eq "^[[:space:]]*(export[[:space:]]+)?ALERT_URL=[\"'"'"']?[^\"'"'"'[:space:]#]" /etc/ebury-check/alert.conf; then echo "alert yes"; elif [ -f /usr/local/sbin/ebury-daily-check ] && grep -vE "^[[:space:]]*#" /usr/local/sbin/ebury-daily-check | grep -qE "https?://"; then echo "alert hardcoded"; else echo "alert no"; fi
echo "kernel $(uname -r)"; echo "up $(uptime -p 2>/dev/null || uptime)"
[ -d /usr/local/lib/ebury-check ] && echo "detdir yes" || echo "detdir no"
for f in /usr/local/lib/ebury-check/ebury_check2.py /usr/local/lib/ebury-check/ebury_deep.py /usr/local/lib/ebury-check/ebury_maps.py \
         /usr/local/lib/ebury-check/sockets.py /usr/local/lib/ebury-check/implant_maps.py /usr/local/sbin/ebury-daily-check \
         /root/ebury-cure/ebury_live_cure_v2.py; do
  if [ -f "$f" ]; then echo "sha $(sha256sum "$f" | cut -c1-64) $f"; else echo "sha none $f"; fi
done'

if [ "${SWEEP_LIB:-0}" = 1 ]; then return 0 2>/dev/null || exit 0; fi

# ---- driver ----
set -u
. "$(dirname "$0")/ebury-common.sh"
HF=${1:?usage: sweep.sh HOSTS_FILE}
[ -r "$HF" ] || { echo "STOP: cannot read $HF"; exit 2; }
grep -vE '^[[:space:]]*(#|$)' "$HF" | grep -q . || { echo "STOP: $HF has no host lines (name user host port)"; exit 2; }
TOBIN=$(command -v timeout || command -v gtimeout || true)   # macOS may lack timeout
lsha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -c1-64; }
DFILES="ebury_check2.py ebury_deep.py ebury_maps.py sockets.py implant_maps.py ebury-daily-check"
for f in $DFILES; do [ -s "$DETECTORS/$f" ] || { echo "STOP: $DETECTORS/$f missing"; exit 2; }; done
LOCAL_SHAS=$(for f in $DFILES; do printf '%s %s\n' "$(lsha "$DETECTORS/$f")" "$f"; done)
LOCAL_TOOL_SHA=$(lsha "$TOOL" 2>/dev/null)
SWEEP_OLD=$(date -u -v-2d +%F 2>/dev/null || date -u -d '2 days ago' +%F 2>/dev/null || true)
O="$L/sweep-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$O"
printf '%s\n' "$LOCAL_SHAS" > "$O/local-sha256.txt"; echo "$LOCAL_TOOL_SHA ebury_live_cure_v2.py" >> "$O/local-sha256.txt"
printf '%-16s %-34s | %s\n' host verdict "detector results | daily check"
while read -r n u h p rest <&3; do   # fd 3: an ssh in the loop must never eat the host list
  case "$n" in ''|'#'*) continue;; esac
  case "$p" in ''|*[!0-9]*) printf '%-16s BAD-LINE (want: name user host port)\n' "$n"; continue;; esac
  S=""; [ "$u" != root ] && S="sudo -n"
  CM=$CMDIR/sw-$n; F=$O/$n.txt; : > "$F"
  ok=0; for i in 1 2 3; do ssh $K -p "$p" -o ControlMaster=yes -o ControlPath="$CM" -o ControlPersist=120 -fN "$u@$h" >/dev/null 2>>"$F" </dev/null && { ok=1; break; }; sleep 4; done
  if [ $ok = 0 ]; then printf '%-16s UNREACHABLE %s\n' "$n" "$(tail -1 "$F" | cut -c1-80)"; continue; fi
  X="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $p $u@$h"
  # interpreter: python3 -I, else EL8 platform-python -I, else python2 -E -s (never empty: an empty one gives rc=126)
  PY='cd /; if command -v python3 >/dev/null 2>&1 && python3 -I -c 1 >/dev/null 2>&1; then P="python3 -I"; elif [ -x /usr/libexec/platform-python ] && /usr/libexec/platform-python -I -c 1 >/dev/null 2>&1; then P="/usr/libexec/platform-python -I"; else P="python -E -s"; fi; exec '"$S"' $P -'
  for t in ebury_check2.py ebury_deep.py sockets.py ebury_maps.py implant_maps.py; do
    T=600; [ "$t" = ebury_deep.py ] && T=900        # ebury_deep walks the file system (the daily wrapper allows 900 s)
    echo "### $t" >> "$F"; ${TOBIN:+$TOBIN $T} $X "$PY" < "$DETECTORS/$t" >> "$F" 2>&1
  done
  echo "### daily" >> "$F"; printf '%s\n' "$DAILY_SH" | ${TOBIN:+$TOBIN 120} $X "$S sh -s" >> "$F" 2>&1
  ssh -o ControlPath="$CM" -O exit "$u@$h" 2>/dev/null </dev/null
  sweep_verdict "$F"; sweep_daily "$F"
  al=$SD_ALCOL
  printf '%-16s %-34s | check2=%s deep=%s sockets=[%s] maps=%s implant_maps=%s | daily=%s last=%s det=%s tool=%s%s\n' \
    "$n" "$SV_VERDICT" "${SV_C2:-?}" "${SV_DEEP:-?}" "$SV_SO" "${SV_MP:-?}" "${SV_IM:-?}" "$SD_DAILY" "$SD_LAST" "$SD_DET" "$SD_TOOL" "$al"
done 3< "$HF"
echo "full output: $O"
echo "verdicts: INFECTED = implant evidence | SUSPECT = keyutils-family ebury_maps FLAG: restart the holders, compare with the"
echo "  official package, sweep again | INCOMPLETE = no result: sweep again | not-checked = unsupported arch | partial(maps) ="
echo "  ebury_maps had no package database, partial(deep) = ebury_deep's walk stopped at its budget | review = read the"
echo "  '!!'/FLAG lines in the full output. daily=OFF: installed but not running (unmonitored); alert=NONE: no alert.conf, logs only;"
echo "  alert=HARD-CODED: no alert.conf, an old wrapper posts to a URL in its code (check where it goes; post-cure.sh replaces it)."
