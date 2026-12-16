#!/bin/bash
# entry-window.sh NAME HOST PORT CTIME_EPOCH [PRE_H POST_H]  -- READ-ONLY: the logins around the implant's ctime.
# The implant's ctime (references/implant.md) is the real infection time; the key or password used around it is the
# first credential to rotate. Prints, from the host (root, session B $CMDIR/cm2-NAME when open, else a fresh login):
#   - where the logs start (auth.log / secure incl. rotated and .gz, journal): a window older than that is gone,
#   - Accepted / Failed / Invalid user / session-opened lines in [ctime-PRE_H, ctime+POST_H] (default 6 h before, 1 h
#     after) from the auth logs and the journal, and wtmp logins of that day and the day before,
#   - every login line, at any time, from ATTACKER_IPS (config; space separated, a trailing dot = a prefix),
#   - "Accepted publickey ... SHA256:..." fingerprints matched against STOLEN_KEY_FPS (config) when it is set; the list
#     is validated like in the other drivers (a malformed or too short entry is a STOP, never used silently).
# An empty window proves little: Ebury's backdoor logins write no auth-log entry, and logs rotate away.
# Nothing on the host is changed. Output: $EBURY_LOGDIR/<name>-entry-window.txt
# entry-window.sh --selftest: offline test of the STOLEN_KEY_FPS validation and the fingerprint matching (no host).
set -u
# 2.0.9: --selftest is hermetic: the operator config is not read and run logs go to a throwaway directory
if [ "${1:-}" = --selftest ]; then EBURY_CONF=/dev/null; EBURY_LOGDIR=$(mktemp -d "${TMPDIR:-/tmp}/ebury-selftest.XXXXXX") || exit 2; fi
. "$(dirname "$0")/ebury-common.sh"
# fp_hits FINGERPRINT: '  <<< KIND (LABEL)' for every validated site entry ($SITE) whose SHA256: prefix it starts with;
# key-body (AAAA...) entries cannot match a log fingerprint and are skipped
fp_hits() {
  local pfx kind lab hit=""
  while read -r pfx kind lab; do
    case "$pfx" in SHA256:?*) case "$1" in "$pfx"*) hit="$hit  <<< $kind${lab:+ ($lab)}";; esac;; esac
  done <<EOF
$SITE
EOF
  printf '%s' "$hit"
}
ew_selftest() {
  local pass=0 fail=0
  ck() { if [ "$1" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $2"; fi; }
  STOLEN_KEY_FPS=( "SHA256:AbCd1234 stolen admin key" "SHA256:x stolen too short" )
  site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "a too short entry is refused, not used"
  local e
  for e in AAAAB3NzaC1yc2EAAAADAQABAAAAgQ AAAAB3NzaC1yc2EAAAADAQABAAAEAQ AAAAB3NzaC1yc2EAAAABJQAAAQEA AAAAB3NzaC1yc2EAAAABIwAAAIEA; do
    STOLEN_KEY_FPS=( "SHA256:AbCd1234 stolen admin key" "$e stolen bare header" )   # 03.12.2026 review
    site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "a bare key-type header ($e) is refused"
  done
  STOLEN_KEY_FPS=( "SHA256:AbCd1234 stolen admin key" "SHA256:AbCd12 review older copy" "AAAAIP13pPAmXy attacker body" )
  SITE=$(site_key_iocs 2>/dev/null); ck $? "valid list accepted"
  [ "$(fp_hits SHA256:AbCd1234zzzz)" = "  <<< stolen (admin key)  <<< review (older copy)" ]; ck $? "every matching prefix is listed"
  [ -z "$(fp_hits SHA256:Zzzz1234)" ]; ck $? "no match: nothing"
  [ -z "$(fp_hits SHA256:AbCd)" ]; ck $? "a shorter fingerprint does not match a longer prefix"
  SITE=""; [ -z "$(fp_hits SHA256:AbCd1234)" ]; ck $? "empty list: nothing"
  echo "entry-window selftest: $pass passed, $fail failed"
  [ $fail = 0 ]
}
if [ "${1:-}" = --selftest ]; then ew_selftest; rc=$?; rm -rf "$EBURY_LOGDIR"; exit $rc; fi
N=${1:-}; H=${2:-}; P=${3:-}; T=${4:-}; PRE=${5:-6}; POST=${6:-1}
[ -n "$T" ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
case "$N" in ''|*[!A-Za-z0-9_.-]*) echo "STOP: NAME must be [A-Za-z0-9_.-]"; exit 2;; esac
case "$P" in ''|*[!0-9]*) echo "STOP: PORT must be a number"; exit 2;; esac
case "$T" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]|[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) echo "STOP: CTIME_EPOCH must be seconds since 1970 (stat -c %Z of the implant, or the ctime the tool printed)"; exit 2;; esac
for v in "$PRE" "$POST"; do case "$v" in ''|*[!0-9]*) echo "STOP: PRE_H/POST_H must be whole hours"; exit 2;; esac; done
[ "$PRE" -le 720 ] && [ "$POST" -le 720 ] || { echo "STOP: PRE_H/POST_H above 720 h: use several windows"; exit 2; }
# 03.12.2026: the validated "PREFIX KIND LABEL" lines (site_key_iocs, ebury-common.sh); a bad entry stops before the host
SITE=$(site_key_iocs) || { echo "STOP: fix STOLEN_KEY_FPS in $EBURY_CONF (each entry: \"SHA256:prefix kind label\")"; exit 2; }
[ -n "$SITE" ] || echo "NOTE: STOLEN_KEY_FPS is empty: accepted key fingerprints are listed but matched against nothing"
# attacker IPs -> one extended regex with the dots escaped; anything that is not an address (prefix) is skipped
IOC=""
for ip in ${ATTACKER_IPS:-}; do
  case "$ip" in *[!0-9a-fA-F.:]*|'') echo "WARNING: ATTACKER_IPS entry '$ip' ignored (not an address or prefix)"; continue;; esac
  e=$(printf '%s' "$ip" | sed 's/\./\\./g')
  case "$ip" in *.|*:) IOC="$IOC|(^|[^0-9a-fA-F.:])$e" ;; *) IOC="$IOC|(^|[^0-9a-fA-F.:])$e([^0-9a-fA-F.:]|\$)" ;; esac
done
IOC=${IOC#|}
CM2=$CMDIR/cm2-$N
if cm_alive "$CM2" "$H"; then R="ssh $K -o ControlPath=$CM2 -o ControlMaster=no -p $P root@$H"
else R="ssh $K -o ControlMaster=no -o ControlPath=none -p $P root@$H"; echo "(no session B: using a fresh login)"; fi
OUT="$L/$N-entry-window.txt"
{ printf 'T=%s\nPRE=%s\nPOST=%s\nIOC=%s\n' "$T" "$PRE" "$POST" "'$IOC'"; cat <<'REMOTE'
export LC_ALL=C
LOGS=$(ls -1 /var/log/secure* /var/log/auth.log* 2>/dev/null | sort)
allogs() { for f in $LOGS; do zcat -f "$f" 2>/dev/null; done; }
echo "== host $(hostname) now $(date -u +%FT%TZ)  tz $(date +%Z)  implant ctime $(date -u -d @$T '+%F %T UTC') = $(date -d @$T '+%F %T %Z')"
echo "== log start (first line of each file; the journal):"
for f in $LOGS; do echo "   $f: $(zcat -f "$f" 2>/dev/null | head -1 | cut -c1-32)"; done
echo "   journal: $(journalctl -q --no-pager -o short-iso 2>/dev/null | head -1 | cut -c1-25)"
FROM=$(date -d @$((T - PRE * 3600)) '+%F %T'); TO=$(date -d @$((T + POST * 3600)) '+%F %T')
echo "== window $FROM .. $TO ($(date +%Z)); syslog lines carry no year: an old year with the same date matches too"
PFX=""; h=$((0 - PRE))
while [ $h -le $POST ]; do e=$((T + h * 3600)); PFX="$PFX|^$(date -d @$e '+%b %e %H'):|^$(date -d @$e '+%Y-%m-%dT%H'):"; h=$((h + 1)); done
PFX=${PFX#|}
PAT='Accepted |Failed (password|publickey)|Invalid user|session opened for user|authentication failure'
W=$(allogs | grep -E "$PFX" | grep -E "$PAT" | grep -vE 'session opened for user [^ ]+ by \(uid=0\)$|CRON\[|crond\[')
echo "== auth-log lines in the window: $(printf '%s' "$W" | grep -c .)"
printf '%s\n' "$W" | grep . | head -60 | cut -c1-220 | sed 's/^/   /'
echo "== journal lines in the window:"
journalctl -q --no-pager -o short-iso --since "$FROM" --until "$TO" 2>/dev/null | grep -E "$PAT" | grep -vE 'session opened for user [^ ]+ by \(uid=0\)$|CRON\[|crond\[' | head -40 | cut -c1-220 | sed 's/^/   /'
echo "== wtmp logins on $(date -d @$T '+%b %e') and the day before (all wtmp files):"
D1=$(date -d @$T '+%b %e'); D0=$(date -d @$((T - 86400)) '+%b %e')
for w in /var/log/wtmp /var/log/wtmp.1 /var/log/wtmp-*; do
  [ -f "$w" ] || continue
  last -i -F -f "$w" 2>/dev/null | grep -E "$D1|$D0" | grep -vE '^(reboot|shutdown)' | head -20 | sed "s|^|   ${w##*/}: |"
done
if [ -n "$IOC" ]; then
  echo "== attacker IPs anywhere (auth logs, journal, wtmp):"
  allogs | grep -E "$IOC" | grep -E 'Accepted|session opened|Failed|Invalid user' | head -30 | cut -c1-220 | sed 's/^/   LOG /'
  journalctl -q --no-pager -o short-iso 2>/dev/null | grep -E "$IOC" | grep -E 'Accepted|Failed' | head -20 | cut -c1-220 | sed 's/^/   JRN /'
  for w in /var/log/wtmp /var/log/wtmp.1 /var/log/wtmp-*; do [ -f "$w" ] && last -i -F -f "$w" 2>/dev/null | grep -E "$IOC" | head -10 | sed "s|^|   WTMP ${w##*/}: |"; done
else
  echo "== attacker IPs: none configured (ATTACKER_IPS in the config)"
fi
REMOTE
} | $R 'bash -s' 2>&1 | tee "$OUT"
# Fingerprints accepted in the window vs the configured stolen keys (STOLEN_KEY_FPS: "SHA256:prefix kind label")
FPS=$(grep -oE 'SHA256:[A-Za-z0-9+/]{8,}' "$OUT" | sort -u)
if [ -n "$FPS" ]; then
  echo "== key fingerprints seen above:" | tee -a "$OUT"
  for f in $FPS; do
    echo "   $f$(fp_hits "$f")" | tee -a "$OUT"
  done
fi
echo "saved: $OUT  (an empty window proves little: backdoor logins leave no auth-log entry)"
