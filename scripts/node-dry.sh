#!/bin/bash
# node-dry.sh <name> <host> <port> <python> "<tool flags without --apply/--kill-*>"
# Dry run with arbitrary flags (CentOS 7 nodes: "--deep --replace-genuine NAME=FILE:SHA --expect-sha256 NAME=SHA").
# Copies the tool and the site IOC file key-iocs (push_site_files) to /root/ebury-cure/, prints the pre-flight facts
# (package activity, cPanel update window), opens session A (+A2) and leaves them open.
set -u
N=$1; H=$2; P=$3; PY=$4; F=$5
. "$(dirname "$0")/ebury-common.sh"
site_iocs_text >/dev/null || exit 1   # refuse a malformed STOLEN_KEY_FPS / FIRST_INFECTION before touching the host
case "$PY" in ''|' '*) echo "STOP: no python interpreter given (4th argument, e.g. '/usr/bin/python -E -s -S')"; exit 1 ;; esac
CM=$CMDIR/cm-$N
cm_open $CM $H $P || { echo "STOP: cannot open session A"; exit 1; }
cm_open $CMDIR/cm-$N-a2 $H $P || echo "WARNING: no second fallback session A2"
S="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $P root@$H"
$S 'umask 077; mkdir -p -m 700 /root/ebury-cure; cat > /root/ebury-cure/ebury_live_cure_v2.py.new && mv /root/ebury-cure/ebury_live_cure_v2.py.new /root/ebury-cure/ebury_live_cure_v2.py' < "$TOOL"
RSHA=$($S -n 'sha256sum /root/ebury-cure/ebury_live_cure_v2.py' | cut -d' ' -f1)
[ "$RSHA" = "$(tool_sha_local)" ] || { echo "STOP: tool on the host differs from the local copy"; exit 1; }
push_site_files "$S" || exit 1        # /root/ebury-cure/key-iocs from STOLEN_KEY_FPS + FIRST_INFECTION (config)
echo "tool ${RSHA:0:12}"
$S 'bash -s' <<R
$REMOTE_FUNCS
echo "up \$(uptime -p 2>/dev/null)  now \$(date -u +%H:%M) UTC  manager env LD_*: \$(systemctl show-environment 2>/dev/null | grep -c '^LD_')"
upcp_guard >/dev/null 2>&1 && echo "cPanel update window now: OK" || echo "cPanel update window now: NOT OK (gen-apply would refuse)"
pkg_busy >/dev/null && echo "package activity: none" || pkg_busy
R
$S -n "cd /root/ebury-cure && timeout 3000 $PY ebury_live_cure_v2.py $F --report /root/ebury-cure/dryrun-final.json > /root/ebury-cure/dryrun-final.txt 2>&1; echo rc=\$?"
$S -n 'cat /root/ebury-cure/dryrun-final.txt' > "$L/$N-dryrun-final.txt"
echo "full output: $L/$N-dryrun-final.txt"
grep -nE "^RESULT|REFUS|^  !! |genuine .*VERIFIED|helper\]|dud|AUTO |manual KILL|suggested|--kill-only|backdoor|resident pid|^  \[|session-.*->|IOC sockets|deep:|DEEP|interposer|companion|KNOWN-BAD|site key IOCs|first infection" "$L/$N-dryrun-final.txt" | cut -c1-200 | head -60
