#!/bin/bash
# gen-dry.sh <name> <host> <port> <expect NAME=SHA256>  -- R1/R2: copy the tool, pre-flight facts, read-only dry run.
# Writes: the tool and the site IOC file key-iocs (push_site_files) to /root/ebury-cure/ (and, only with ALLOWLIST=1,
# a cPHulk whitelist record for OPERATOR_IP).
# 30.11.2026 rev: full tool hash check, Ubuntu crontab path, full-cmdline package check, dpkg-on-EL count, logs off iCloud.
# Opens session A (ControlMaster $CMDIR/cm-<name>) and leaves it open: it is the fallback for the whole cure.
set -u
N=$1; H=$2; P=$3; XS=$4; X="--expect-sha256 $XS"
. "$(dirname "$0")/ebury-common.sh"
site_iocs_text >/dev/null || exit 1   # refuse a malformed STOLEN_KEY_FPS / FIRST_INFECTION before touching the host
CM=$CMDIR/cm-$N
cm_open $CM $H $P || { echo "STOP: cannot open session A to $H:$P"; exit 1; }
cm_open $CMDIR/cm-$N-a2 $H $P || { echo "STOP: cannot open the second fallback session A2"; exit 1; }   # hosts without a console keep TWO
S="ssh $K -o ControlPath=$CM -o ControlMaster=no -p $P root@$H"
$S 'umask 077; mkdir -p -m 700 /root/ebury-cure && cat > /root/ebury-cure/ebury_live_cure_v2.py.new && mv /root/ebury-cure/ebury_live_cure_v2.py.new /root/ebury-cure/ebury_live_cure_v2.py' < "$TOOL"
RSHA=$($S -n 'sha256sum /root/ebury-cure/ebury_live_cure_v2.py' | cut -d' ' -f1); LSHA=$(tool_sha_local)
echo "######## $N  tool local ${LSHA:0:12} remote ${RSHA:0:12}"
[ "$RSHA" = "$LSHA" ] || { echo "STOP: the tool on the host differs from the local copy"; exit 1; }
push_site_files "$S" || exit 1        # /root/ebury-cure/key-iocs from STOLEN_KEY_FPS + FIRST_INFECTION (config)
$S 'bash -s' <<R
$REMOTE_FUNCS
cat /etc/redhat-release 2>/dev/null || grep PRETTY /etc/os-release
(rpm -q keyutils-libs 2>/dev/null || dpkg-query -W libkeyutils1) | head -1
for s in csf lfd cphulkd fail2ban imunify360 tailwatchd; do printf "%s=%s " \$s "\$(systemctl is-active \$s 2>/dev/null)"; done; echo
[ "${ALLOWLIST:-0}" = 1 ] && [ -n "$OPERATOR_IP" ] && command -v whmapi1 >/dev/null && whmapi1 create_cphulk_record list_name=white ip=$OPERATOR_IP comment="operator (ebury cure)" 2>&1 | grep -E "iptable_bans_removed|result:" | tr -s " " | tr "\n" " "; echo
[ -n "$OPERATOR_IP" ] && test -x /usr/sbin/csf && systemctl is-active -q csf && echo "csf allow: \$(grep -c "^$OPERATOR_IP" /etc/csf/csf.allow) ignore: \$(grep -c "^$OPERATOR_IP" /etc/csf/csf.ignore) (add the operator IP to both if 0)"
echo "audit: \$(auditctl -s 2>/dev/null | grep -E '^(pid|failure)' | tr '\n' ' ')"
echo "cPanel update cron (local time; now \$(date +%H:%M) local, \$(date -u +%H:%M) UTC):"
grep -hE '(upcp|updatenow)' /var/spool/cron/root /var/spool/cron/crontabs/root /etc/cron.d/* 2>/dev/null | grep -v lve | sed 's/^/   /'
upcp_guard >/dev/null 2>&1 && echo "   window now: OK" || echo "   window now: NOT OK (gen-apply would refuse)"
pkg_busy >/dev/null && echo "package activity: none" || pkg_busy
[ -f /etc/redhat-release ] && echo "dpkg info entries on this EL host: \$(ls /var/lib/dpkg/info 2>/dev/null | wc -l) (non-zero = daily ebury_maps uses the wrong package DB)"
grep -qiE '^ID=(ubuntu|debian)' /etc/os-release && echo "apt timers: \$(systemctl is-active apt-daily.timer apt-daily-upgrade.timer | tr '\n' ' ')"
echo "sshd: \$(sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication) ' | tr '\n' ' ')"
R
PYC=$($S -n "$PYSEL")
[ -n "$PYC" ] || { echo "STOP: the host did not name a python interpreter"; exit 1; }
echo "using: $PYC"
$S -n "cd /root/ebury-cure && timeout 1500 $PYC ebury_live_cure_v2.py $X --report /root/ebury-cure/dryrun.json > /root/ebury-cure/dryrun.txt 2>&1; echo rc=\$?"
$S -n 'cat /root/ebury-cure/dryrun.txt' > "$L/$N-dryrun.txt"
echo "full output: $L/$N-dryrun.txt"
grep -nE "^RESULT|^  !! |genuine .*VERIFIED|-> libkeyutils|implant  |helper\]| dud|AUTO |manual KILL|suggested|--kill-only|allow-init|backdoor|resident pid|^  \[|session-.*->|CARRIER|stolen key|PERSIST|transient|site key IOCs|first infection" "$L/$N-dryrun.txt" | cut -c1-190 | head -60
