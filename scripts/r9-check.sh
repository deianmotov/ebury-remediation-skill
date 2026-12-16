#!/bin/bash
# r9-check.sh <name> <host> <port>  -- R9 persistence checklist, READ-ONLY, from clean session B (or a fresh login when
# CM2 is not open). Nothing on the host is changed and no binary of a container is executed.
# 30.11.2026: transient units incl. per-user, ld.so.preload/LD_ env, cron/at, PAM, sshd -T, BMC/IPMI, libguestfs
#   supermin.d, kernel taint, dpkg-on-EL, every process that still maps an implant.
# 02.12.2026: key IOCs from the config (built-in = only incident-independent attacker keys; STOLEN_KEY_FPS = this
#   fleet's stolen/unknown keys), each hit labelled attacker/stolen/review; SINCE window from FIRST_INFECTION; PAM
#   without a date filter; running LXC/docker containers read from the host (authorized_keys, sshd_config, LD_PRELOAD).
# 03.12.2026: an empty STOLEN_KEY_FPS is a STOP (only the built-in attacker keys would be matched) unless NO_SITE_IOCS=1.
# 2.0.9 (16.12.2026): accounts with UID 0 besides root, on the host and in each container (one node had a stock system
#   account at UID 0 with home /root and a login shell: root under a second name, with root's authorized_keys); the
#   authorized_keys of such an account whose home the usual globs miss are listed too.
# Per-run settings (environment):
#   SINCE=YYYY-MM-DD  start of the cron/at/rc window; default FIRST_INFECTION from the config. Unset = no date filter
#                     (every file is listed) and a loud warning.
#   R9_SCRIPT=/path   an unattributed root script to describe by shape (its content is never printed); unset = skipped.
# Full output: $L/<name>-r9.txt. The screen shows at most 40 lines per section plus every line flagged '<<<'.
# r9-check.sh --selftest: offline test of the config validation and of the key/IOC/container helpers (no host).
set -u
# 2.0.9: --selftest is hermetic: the operator config is not read and run logs go to a throwaway directory
if [ "${1:-}" = --selftest ]; then EBURY_CONF=/dev/null; EBURY_LOGDIR=$(mktemp -d "${TMPDIR:-/tmp}/ebury-selftest.XXXXXX") || exit 2; fi
. "$(dirname "$0")/ebury-common.sh"
# incident-independent attacker keys (the same ones the tool has built in); everything fleet-specific comes from the config
BUILTIN_KEY_IOCS='SHA256:KlICz/B59619CpuQdGzgmmvzWBfTMUJ77EwihTYobuo attacker Ebury operator ssh-rsa key
SHA256:OfLY0uF9SwOW9xVjiMXZGDfk6Atmz6CbHy4epknLm8Y attacker Ebury operator ssh-ed25519 key
SHA256:YQmy1hKF attacker nerat/widdow attacker key
AAAAIP13pPAm attacker nerat/widdow attacker key body'
# The script that runs on the host (bash -s). Its variables R9_SCRIPT, SINCE, NSITE and KEYIOCS are sent in front of
# it, and the call 'r9main </dev/null' after it (stdin /dev/null: no command can eat the rest of the script).
IFS= read -r -d '' REMOTE_R9 <<'REMOTE'
# ---- helpers. Read-only: no here-documents either (older bash writes them to a temp file)
PYH=""; if (cd / && python3 -I -c 1) </dev/null >/dev/null 2>&1; then PYH="python3 -I"; elif (cd / && /usr/libexec/platform-python -I -c 1) </dev/null >/dev/null 2>&1; then PYH="/usr/libexec/platform-python -I"; elif (cd / && python -E -s -c 1) </dev/null >/dev/null 2>&1; then PYH="python -E -s"; fi
UNAME=$(command -v uname)
# rd FILE [MIB]: read at most MIB MiB (default 1); never follows a final symlink (O_NOFOLLOW), never blocks on a FIFO
rd() { dd if="$1" iflag=nofollow,nonblock bs=1048576 count="${2:-1}" 2>/dev/null; }
# kfp BASE64-BLOB: SHA256 fingerprint as ssh-keygen prints it (computed here: an old ssh-keygen prints MD5)
kfp() {
  local h
  h=$(set -o pipefail; printf '%s' "$1" | base64 -d 2>/dev/null | openssl dgst -sha256 -binary 2>/dev/null | base64 | tr -d '=\n') || h=""
  if [ ${#h} -ne 43 ] && [ -n "$PYH" ]; then
    h=$(cd / && $PYH -c 'import sys, base64, hashlib; sys.stdout.write(base64.b64encode(hashlib.sha256(base64.b64decode(sys.argv[1])).digest()).decode("ascii").rstrip("="))' "$1" 2>/dev/null)
  fi
  if [ ${#h} -eq 43 ]; then echo "SHA256:$h"; else echo "SHA256:?"; fi
}
# ioc_match FP BLOB OPTIONS: '  <<< KIND: label' for every IOC that matches (same rules as the tool:
#   attacker = hard everywhere; stolen = hard unless the line has from=; review = always a review item)
ioc_match() {
  printf '%s\n' "$KEYIOCS" | {
    out=""
    while read -r pfx kind label; do
      case "$pfx" in
        SHA256:*) case "$1" in "$pfx"*) ;; *) continue ;; esac ;;
        AAAA*) case "$2" in *"$pfx"*) ;; *) continue ;; esac ;;
        *) continue ;;
      esac
      case "$kind" in
        attacker) out="$out  <<< ATTACKER KEY: $label" ;;
        stolen) case "$3" in *from=*) out="$out  <<< stolen key, restricted by from= (review): $label" ;; *) out="$out  <<< STOLEN KEY: $label" ;; esac ;;
        review) out="$out  <<< review key: $label" ;;
      esac
    done
    printf '%s' "$out"
  }
}
# keys_of LABEL FILE: one line per key: fingerprint, type, from=/command=/environment= flags, comment, IOC verdicts.
# A symlink or a non-regular file is reported, never opened.
keys_of() {
  local w=$1 f=$2
  if [ -L "$f" ]; then echo "   $w: symlink -> $(readlink "$f"): NOT read, check it by hand  <<< review"; return; fi
  if [ ! -f "$f" ]; then [ -e "$f" ] && echo "   $w: not a regular file: NOT read  <<< review"; return; fi
  rd "$f" | {
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    t=${line#"${line%%[![:space:]]*}"}
    case "$t" in ''|'#'*) continue ;; esac
    m=$(printf '%s\n' "$t" | grep -oE '(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-[A-Za-z0-9@.-]+)[[:space:]]+[A-Za-z0-9+/=]{16,}' | head -1)
    [ -n "$m" ] || continue
    n=$((n+1)); typ=${m%%[[:space:]]*}; b64=${m##*[[:space:]]}
    opts=${t%%"$m"*}; fl=""
    case "$opts" in *from=*) fl="$fl from=" ;; esac
    case "$opts" in *command=*) fl="$fl command=" ;; esac
    case "$opts" in *environment=*) fl="$fl environment=" ;; esac
    fp=$(kfp "$b64")
    echo "   $w: $fp $typ${fl:+ [${fl# }]} $(printf '%s' "${t#*"$m"}" | sed 's/^[[:space:]]*//' | cut -c1-50)$(ioc_match "$fp" "$b64" "$opts")"
  done
  [ $n -gt 0 ] || echo "   $w: no keys"
  }
}
# akf_scan < TOKENS: the AuthorizedKeysFile tokens of 'sshd -T', one per line or space separated (03.12.2026 review: the
# loop kept only absolute paths, so '.ssh/.ak' or '%h/.ssh/k2' went unread and unflagged). Every token that is not a
# default (.ssh/authorized_keys[2], %h/.ssh/authorized_keys[2], none) is a review item, as in ct_scan; relative and %h/
# ones are read under /root, /home*/* and /var/lib/* (the homes the glob above covers), absolute ones as written; %u/%U
# = every user; %h elsewhere = by hand. AKSEEN: files already read ('|path|' list). AKR: a root prefix (selftest only).
akf_scan() {
  local t r g a lab
  tr -s ' \t' '\n\n' | while IFS= read -r t; do
    case "$t" in ''|.ssh/authorized_keys|.ssh/authorized_keys2|%h/.ssh/authorized_keys|%h/.ssh/authorized_keys2|none) continue ;; esac
    r=${t#%h/}
    case "$r" in *%h*) echo "   AuthorizedKeysFile $t: NOT read, read it by hand  <<< review: non-default AuthorizedKeysFile"; continue ;; esac
    r=$(printf '%s' "$r" | sed 's/%[uU]/*/g; s/%%/%/g')
    case "$r" in
      /*) g="${AKR:-}$r"; echo "   AuthorizedKeysFile $t: its files are listed below  <<< review: non-default AuthorizedKeysFile" ;;
      *) g="${AKR:-}/root/$r ${AKR:-}/home*/*/$r ${AKR:-}/var/lib/*/$r"
         echo "   AuthorizedKeysFile $t: listed below for /root, /home*/* and /var/lib/* (other homes: by hand)  <<< review: non-default AuthorizedKeysFile" ;;
    esac
    for a in $g; do
      { [ -e "$a" ] || [ -L "$a" ]; } || continue
      lab=${a#"${AKR:-}"}
      case "${AKSEEN:-}" in *"|$lab|"*) continue ;; esac
      AKSEEN="${AKSEEN:-}|$lab|"; keys_of "$lab" "$a" </dev/null
    done
  done
}
# uid0_of LABEL FILE: every account in passwd FILE with UID 0 other than root (2.0.9). Such an account is root under
# another name: a password or key for it is a root login, and with home /root it uses root's authorized_keys. A symlink
# or a non-regular file is reported, never opened. A numeric UID field equal to 0 counts ('00' too, as libc reads it).
uid0_of() {
  local w=$1 f=$2
  if [ -L "$f" ]; then echo "   $w: symlink -> $(readlink "$f"): NOT read, check it by hand  <<< review"; return; fi
  if [ ! -f "$f" ]; then echo "   $w: missing or not a regular file: NOT read  <<< review"; return; fi
  rd "$f" 64 | awk -F: -v w="$w" '
    $1 != "root" && $3 ~ /^[0-9]+$/ && $3 + 0 == 0 {
      n++; ak = ($6 == "/root" || $6 == "/root/") ? ", it uses root'"'"'s authorized_keys" : ""
      print "   " w ": " $1 " uid=" $3 " gid=" $4 " home=" $6 " shell=" $7 "  <<< review: a second UID-0 account (root under another name" ak ")" }
    END { if (!n) print "   " w ": none besides root" }'
}
# uid0_homes FILE: the home directories of those accounts, one per line (their authorized_keys are read in r9main)
uid0_homes() { rd "$1" 64 | awk -F: '$1 != "root" && $3 ~ /^[0-9]+$/ && $3 + 0 == 0 && $6 ~ /^\// {print $6}' | sort -u; }
# ct_walk ROOT REL: prints ROOT/REL only when every component below ROOT is a real directory: no symlink is followed
# and '.'/'..' are refused (read through /proc/PID/root, an absolute symlink of a container resolves on the HOST).
ct_walk() {
  local cur=$1 rest=$2 c
  while [ -n "$rest" ]; do
    c=${rest%%/*}; if [ "$c" = "$rest" ]; then rest=""; else rest=${rest#*/}; fi
    [ -n "$c" ] || continue
    case "$c" in .|..) return 2 ;; esac
    cur=$cur/$c
    [ -L "$cur" ] && return 2
    [ -d "$cur" ] || return 1
  done
  printf '%s\n' "$cur"
}
pstart() { sed 's/.*) //' /proc/$1/stat 2>/dev/null | cut -d' ' -f20; }   # field 22 (starttime); comm may hold spaces
ct_pid() {
  case $1 in
    lxc) timeout 20 lxc-info -n "$2" -p </dev/null 2>/dev/null | awk '{print $NF}' | head -1 ;;
    docker) timeout 20 docker inspect -f '{{.State.Pid}}' "$2" </dev/null 2>/dev/null ;;
  esac
}
# cg_names NAME < /proc/PID/cgroup: true when a path segment is NAME, lxc.payload.NAME, or one of them with -<digits>. LXC adds
# the -N suffix when an earlier cgroup of the same name could not be removed at stop (03.12.2026: a VPN container on an EL9
# node ran in lxc.payload.NAME-1 after the cure's stop/start; the old one was empty). LXC <= 3 on cgroup v1 (pattern
# lxc/%n) adds the same suffix: /lxc/NAME-1 (03.12.2026 review). Plain string compares, no regex on NAME.
cg_names() {
  cut -d: -f3- 2>/dev/null | tr '/' '\n' | awk -v n="$1" '
    { if ($0 == n || $0 == "lxc.payload." n) f = 1
      p = "lxc.payload." n "-"
      if (index($0, p) == 1 && substr($0, length(p) + 1) ~ /^[0-9]+$/) f = 1
      p = n "-"
      if (index($0, p) == 1 && substr($0, length(p) + 1) ~ /^[0-9]+$/) f = 1 }
    END { exit f ? 0 : 1 }'
}
# ct_ident PID KIND ID NAME UTS IPS: prints why PID is NOT that container's init (pids are reused); empty = confirmed.
# Required: own mount namespace, a cgroup that names the container, every reported IPv4 local in its network
# namespace, and at least one of (an IPv4 matched, the UTS name matched). The UTS name is read by running the HOST's
# uname in the container's UTS namespace only (nsenter -u): nothing of the container is executed.
ct_ident() {
  local P=$1 kind=$2 id=$3 name=$4 uts=$5 ips=$6 why="" ip loc got conf=0
  case "$P" in ''|*[!0-9]*|0|1) echo "no init pid"; return ;; esac
  [ -r /proc/$P/stat ] || { echo "pid $P gone"; return; }
  [ "$(readlink /proc/$P/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ] || why="$why shares-the-host-mount-namespace"
  if [ "$kind" = lxc ]; then
    cg_names "$name" < /proc/$P/cgroup 2>/dev/null || why="$why cgroup-does-not-name-$name"
  else
    grep -qF "$id" /proc/$P/cgroup 2>/dev/null || why="$why cgroup-does-not-carry-its-id"
  fi
  if [ "$(readlink /proc/$P/ns/net)" != "$(readlink /proc/1/ns/net)" ]; then
    loc=$(awk '/\|--/ {ip=$2} /\/32 host LOCAL/ {print ip}' /proc/$P/net/fib_trie 2>/dev/null | sort -u)
    for ip in $ips; do
      if printf '%s\n' "$loc" | grep -qxF "$ip"; then conf=1; else why="$why ip-$ip-not-local-in-its-netns"; fi
    done
  fi
  if [ -n "$UNAME" ] && command -v nsenter >/dev/null 2>&1; then
    got=$(timeout 10 nsenter -t "$P" -u -- "$UNAME" -n </dev/null 2>/dev/null)
    [ -n "$uts" ] && [ "$got" = "$uts" ] && conf=1
  fi
  [ $conf = 1 ] || why="$why neither-ip-nor-uts-name-confirms-it(uts=${got:-?},expected=${uts:-?})"
  printf '%s' "$why"
}
# ct_scan LABEL PID: authorized_keys of root and /home/* users, sshd_config, ld.so.preload, LD_PRELOAD (read-only)
ct_scan() {
  local lab=$1 P=$2 R=/proc/$2/root d f t hd u n=0 es cfg rc pns
  d=$(ct_walk "$R" root/.ssh); rc=$?
  if [ $rc = 0 ]; then
    for f in "$d"/authorized_keys*; do { [ -e "$f" ] || [ -L "$f" ]; } && keys_of "$lab:${f#"$R"}" "$f"; done
  elif [ $rc = 2 ]; then echo "   $lab: /root or /root/.ssh is a symlink: NOT followed, check it by hand  <<< review"; fi
  hd=""
  if [ -L "$R/home" ]; then
    t=$(readlink "$R/home"); hd=$(ct_walk "$R" "${t#/}") && echo "   $lab: /home -> $t (resolved inside the container)" \
      || { hd=""; echo "   $lab: /home -> $t: not resolvable without leaving the container, NOT read  <<< review"; }
  else hd=$(ct_walk "$R" home) || hd=""; fi
  if [ -n "$hd" ]; then
    for u in "$hd"/*; do
      [ -d "$u" ] && [ ! -L "$u" ] || continue
      n=$((n+1)); [ $n -le 20000 ] || { echo "   $lab: more than 20000 home directories: the rest NOT read  <<< review"; break; }
      if [ -L "$u/.ssh" ]; then echo "   $lab: ${u#"$R"}/.ssh is a symlink: NOT followed  <<< review"; continue; fi
      [ -d "$u/.ssh" ] || continue
      for f in "$u"/.ssh/authorized_keys*; do { [ -e "$f" ] || [ -L "$f" ]; } && keys_of "$lab:${f#"$R"}" "$f"; done
    done
  fi
  # the container's own sshd configuration (its sshd -T would execute a container binary: read the files instead)
  if es=$(ct_walk "$R" etc/ssh); then
    set -- "$es/sshd_config"
    d=$(ct_walk "$R" etc/ssh/sshd_config.d) && set -- "$@" "$d"/*.conf
    cfg=$(for f in "$@"; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      rd "$f" | grep -iE '^[[:space:]]*(Port|ListenAddress|PermitRootLogin|PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication|AuthorizedKeysFile|AuthorizedKeysCommand|Match|Include)[[:space:]]' | awk -v p="${f#"$R"}" '{ sub(/^[ \t]*/, ""); print p ": " $0 }'
    done)
    [ -n "$cfg" ] && printf '%s\n' "$cfg" | while IFS= read -r x; do
      lc=$(printf '%s' "${x#*: }" | tr 'A-Z' 'a-z' | tr -s ' \t' '  '); fl=""
      case "$lc" in
        "permitrootlogin yes"*|"passwordauthentication yes"*|"authorizedkeyscommand "*) fl="  <<< review" ;;
        "authorizedkeysfile "*) for t in $(printf '%s' "$lc" | cut -d' ' -f2-); do case "$t" in .ssh/authorized_keys|.ssh/authorized_keys2|%h/.ssh/authorized_keys|%h/.ssh/authorized_keys2|none) ;; *) fl="  <<< review: non-default AuthorizedKeysFile, read those files by hand" ;; esac; done ;;
      esac
      echo "   $lab sshd $(printf '%s' "$x" | cut -c1-130)$fl"
    done
    printf '%s\n' "$cfg" | grep -qiE ': permitrootlogin[[:space:]]' || echo "   $lab sshd: no PermitRootLogin line (OpenSSH default: prohibit-password; very old sshd: yes)"
    printf '%s\n' "$cfg" | grep -qiE ': passwordauthentication[[:space:]]' || echo "   $lab sshd: no PasswordAuthentication line (OpenSSH default: yes)  <<< review"
  else echo "   $lab: no /etc/ssh directory (or a symlink: not followed)"; fi
  if d=$(ct_walk "$R" etc); then
    uid0_of "$lab:/etc/passwd" "$d/passwd"
    if [ -L "$d/ld.so.preload" ]; then echo "   $lab: /etc/ld.so.preload is a symlink -> $(readlink "$d/ld.so.preload")  <<< review"
    elif [ -e "$d/ld.so.preload" ]; then echo "   $lab: /etc/ld.so.preload EXISTS: $(rd "$d/ld.so.preload" | head -5 | tr '\n' ' ' | cut -c1-120)  <<< review"; fi
  fi
  echo "   $lab: init environ LD_PRELOAD entries: $(tr '\0' '\n' < /proc/$P/environ 2>/dev/null | grep -c '^LD_PRELOAD=') $(tr '\0' '\n' < /proc/$P/environ 2>/dev/null | grep '^LD_' | cut -c1-80 | tr '\n' ' ')"
  pns=$(readlink /proc/$P/ns/pid)
  printf '%s\n' "$PROCNS" | {
    np=0; nld=0; sshp=""
    while read -r x l p c; do                  # pid-namespace LD_PRELOAD-flag pid comm (comm may hold spaces)
      [ "$x" = "$pns" ] || continue
      np=$((np+1)); [ "$l" = 1 ] && nld=$((nld+1))
      case "$c" in sshd*) sshp="$sshp $p" ;; esac
    done
    echo "   $lab: $np process(es); sshd pid(s):${sshp:- none}; with LD_PRELOAD in their environment: $nld$([ $nld -gt 0 ] && echo '  <<< review')"
  }
}
# ct_one KIND ID NAME UTS IPS: confirm identity, read, re-check that the pid is still the same process, then print
ct_one() {
  local kind=$1 id=$2 name=$3 uts=$4 ips=$5 lab P st why out P2 st2
  lab="$kind:$name"; ips=$(echo $ips)
  P=$(ct_pid $kind "$id"); st=$(pstart "$P")
  why=$(ct_ident "$P" "$kind" "$id" "$name" "$uts" "$ips")
  if [ -n "$why" ]; then echo "   $lab: IDENTITY NOT CONFIRMED (pid ${P:-?}:$why): NOT read, check it by hand  <<< review"; return; fi
  out=$(ct_scan "$lab" "$P")
  P2=$(ct_pid $kind "$id"); st2=$(pstart "$P2")
  if [ "$P2" != "$P" ] || [ -z "$st" ] || [ "$st2" != "$st" ]; then echo "   $lab: init pid changed during the read ($P -> ${P2:-none}): results discarded  <<< review"; return; fi
  echo "   $lab: init pid $P, ips [${ips:-none}], uts $uts: identity confirmed"
  printf '%s\n' "$out"
}

r9main() {
echo "== host $(hostname) $(date -u +%FT%TZ)"
if [ -n "$SINCE" ]; then echo "== window start SINCE=$SINCE (first infection)"
else echo "!! SINCE is not set (no FIRST_INFECTION in the config, no SINCE=YYYY-MM-DD): cron/at/rc listed WITHOUT a date filter"; fi
echo "== key IOCs: 4 built-in attacker entries + $NSITE from STOLEN_KEY_FPS (config)"
if [ -n "$R9_SCRIPT" ]; then
  f=$R9_SCRIPT
  echo "== unattributed root script: $f"
  if [ -e "$f" ]; then
    stat -c '%n size=%s mode=%a owner=%U mtime=%y ctime=%z' "$f"; sha256sum "$f" | cut -c1-16
    # content is NOT printed (it may hold credentials); only its shape: interpreter, line count, commands, hosts it contacts
    echo "   lines=$(wc -l < "$f") interpreter: $(head -1 "$f" | cut -c1-60)"
    echo "   commands: $(grep -vE '^[[:space:]]*(#|$)' "$f" | awk '{print $1}' | sed 's|.*/||' | sort -u | head -30 | tr '\n' ' ')"
    echo "   hosts/urls: $(grep -oE '(https?|ftp)://[^/[:space:]\"'"'"']+' "$f" | sort -u | head -10 | tr '\n' ' ')"
    echo "   risky patterns: $(grep -cE 'base64|eval|/dev/tcp|nc |curl[^|]*\||wget[^|]*\||chattr|ld\.so\.preload|LD_PRELOAD|authorized_keys' "$f") line(s)"
    echo "   referenced by: $(grep -rlsIF "$(basename "$f")" /etc /var/spool/cron /var/spool/at /root/.bashrc /root/.profile /usr/local/cpanel/hooks 2>/dev/null | tr '\n' ' ')"
  else echo "   not present"; fi
else
  echo "== unattributed root script: none given (R9_SCRIPT=/path describes one), skipped"
fi
echo "== authorized_keys on the host (every key printed; '<<<' = an IOC from the list above or a review item)"
AKSEEN=""; AKR=""
for a in /root/.ssh/authorized_keys* /etc/ssh/authorized_keys /home*/*/.ssh/authorized_keys* /var/lib/*/.ssh/authorized_keys*; do
  { [ -e "$a" ] || [ -L "$a" ]; } || continue
  AKSEEN="$AKSEEN|$a|"; keys_of "$a" "$a"
done
sshd -T 2>/dev/null | awk '$1 == "authorizedkeysfile" {for (i = 2; i <= NF; i++) print $i}' | akf_scan
if [ -n "$SINCE" ]; then
  for a in /root/.ssh/authorized_keys*; do
    [ -f "$a" ] && [ ! -L "$a" ] || continue
    [ -n "$(find "$a" -maxdepth 0 -newermt "$SINCE" 2>/dev/null)" ] && echo "   $a modified $(stat -c %y "$a" | cut -c1-16), after $SINCE  <<< review"
  done
fi
echo "== containers (read from the host through /proc/<init>/root; nothing inside a container is executed)"
PROCNS=""
if command -v lxc-ls >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
  PROCNS=$(for x in /proc/[0-9]*; do n=$(readlink $x/ns/pid 2>/dev/null) || continue; c=""; { read -r c < $x/comm; } 2>/dev/null; l=0; grep -qaz '^LD_PRELOAD=' $x/environ 2>/dev/null && l=1; echo "$n $l ${x#/proc/} ${c:-?}"; done)
fi
nct=0
if command -v lxc-ls >/dev/null 2>&1; then
  for c in $( (timeout 20 lxc-ls --running -1 || timeout 20 lxc-ls --running) </dev/null 2>/dev/null); do
    nct=$((nct+1))
    ips=$(timeout 20 lxc-info -n "$c" -i </dev/null 2>/dev/null | awk '{print $NF}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | tr '\n' ' ')
    uts=$(timeout 20 lxc-info -n "$c" -c lxc.uts.name </dev/null 2>/dev/null | sed -n 's/^lxc\.uts\.name *= *//p')
    [ -n "$uts" ] || uts=$(timeout 20 lxc-info -n "$c" -c lxc.utsname </dev/null 2>/dev/null | sed -n 's/^lxc\.utsname *= *//p')
    ct_one lxc "$c" "$c" "${uts:-$c}" "$ips"
  done
fi
if command -v docker >/dev/null 2>&1; then
  for id in $(timeout 20 docker ps -q --no-trunc </dev/null 2>/dev/null); do
    nct=$((nct+1))
    info=$(timeout 20 docker inspect -f '{{.Name}}|{{.Config.Hostname}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$id" </dev/null 2>/dev/null)
    name=${info%%|*}; info=${info#*|}; uts=${info%%|*}; ips=${info#*|}
    ct_one docker "$id" "${name#/}" "$uts" "$ips"
  done
fi
for x in lxd incus podman vzlist; do command -v $x >/dev/null 2>&1 && echo "   $x is present: its containers are NOT enumerated here, check them by hand  <<< review"; done
[ $nct -gt 0 ] || echo "   no running LXC or docker container"
echo "== transient and control units (LD_ lines flagged)"
for d in /run/systemd/transient /run/user/*/systemd/transient /etc/systemd/system.control /run/systemd/system.control; do
  [ -d "$d" ] || continue
  for u in "$d"/*; do [ -e "$u" ] || continue; echo "   $u $(grep -lE 'LD_(PRELOAD|AUDIT|LIBRARY_PATH)' "$u" -r 2>/dev/null | head -1 | sed 's/^/  <<< LD_ in /')"; done
done
echo "== preload / environment"
[ -e /etc/ld.so.preload ] && { echo "   /etc/ld.so.preload EXISTS:  <<<"; sed 's/^/   | /' /etc/ld.so.preload; } || echo "   no /etc/ld.so.preload"
echo "   manager env LD_*: $(systemctl show-environment 2>/dev/null | grep -c '^LD_')"
echo "   LD_ in units/profile: $(grep -rlsE 'LD_(PRELOAD|AUDIT)' /etc/systemd /usr/lib/systemd/system /run/systemd/system /etc/environment /etc/profile /etc/profile.d /etc/bashrc /etc/bash.bashrc 2>/dev/null | tr '\n' ' ')"
if [ -n "$SINCE" ]; then echo "== cron / at / rc / systemd files changed since $SINCE (ctime), newest first"; NEWER="-newerct $SINCE"
else echo "== cron / at / rc / systemd files: ALL of them (no date filter: SINCE not set), newest first"; NEWER=""; fi
find /etc/cron* /etc/anacrontab /var/spool/cron /var/spool/at /etc/rc.d /etc/rc.local /etc/init.d /etc/systemd/system -xdev -type f $NEWER -printf '%CY-%Cm-%Cd %CH:%CM %p\n' 2>/dev/null | sort -r | sed 's/^/   /'
echo "== PAM modules (no date filter): every pam_*.so that no package owns, and package-verify failures of the owned ones"
if [ -f /etc/redhat-release ] && command -v rpm >/dev/null 2>&1; then PM=rpm; else PM=dpkg; fi
seen=" "; tot=0; nown=0; pkgs=""
for m in $(find /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/*-linux-gnu/security /usr/lib/*-linux-gnu/security -maxdepth 1 -name 'pam_*.so' \( -type f -o -type l \) 2>/dev/null); do
  di=$(stat -c '%d:%i' "$m" 2>/dev/null); case "$seen" in *" $di "*) continue ;; esac; seen="$seen$di "
  tot=$((tot+1))
  o=""   # the path as found, its directory resolved (merged /usr), and the /usr <-> / twin: package DBs record one of them
  for v in "$m" "$(readlink -f "$(dirname "$m")")/${m##*/}" "${m#/usr}" "/usr$m"; do
    if [ $PM = rpm ]; then o=$(rpm -qf "$v" 2>/dev/null | grep -v 'not owned by any package' | head -1)
    else o=$(dpkg -S "$v" 2>/dev/null | grep -v '^diversion' | head -1 | sed 's/: .*//'); fi
    [ -n "$o" ] && break
  done
  if [ -z "$o" ]; then
    nown=$((nown+1)); echo "   $(stat -c '%z' "$m" | cut -c1-16) $m$([ -L "$m" ] && echo " -> $(readlink "$m")")  NOT OWNED by a package  <<<"
  else pkgs="$pkgs $(echo "$o" | tr ',' ' ')"; fi
done
nv=0
for k in $(printf '%s\n' $pkgs | sort -u); do
  if [ $PM = rpm ]; then v=$(rpm -V "$k" 2>/dev/null | grep -E '/security/pam_[^/]*\.so$')
  elif dpkg --help 2>/dev/null | grep -q -- '--verify'; then v=$(dpkg --verify "$k" 2>/dev/null | grep -E '/security/pam_[^/]*\.so$')
  else v=""; echo "   dpkg has no --verify: compare $k's modules by hand  <<< review"; fi
  [ -z "$v" ] || { nv=$((nv+$(printf '%s\n' "$v" | grep -c .))); printf '%s\n' "$v" | sed "s|^|   VERIFY $k: |; s|\$|  <<<|"; }
done
echo "   $tot module(s), $nown not owned by a package, $nv failing their package verify ($PM)"
grep -rnsE '^[[:space:]]*-?(auth|account|password|session)[[:space:]]+(\[[^]]*\]|[a-z_]+)[[:space:]]+(/|pam_exec)' /etc/pam.d 2>/dev/null | sed 's/^/   pam.d (absolute module path or pam_exec): /; s/$/  <<< review/'
echo "== sshd effective"
sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|usepam|authorizedkeysfile|authorizedkeyscommand|authorizedkeyscommanduser) ' | sed 's/^/   /'
echo "== accounts with UID 0 besides root (root under another name; one with home /root uses root's authorized_keys)"
uid0_of /etc/passwd /etc/passwd
for h in $(uid0_homes /etc/passwd); do
  for a in "$h"/.ssh/authorized_keys*; do
    { [ -e "$a" ] || [ -L "$a" ]; } || continue
    case "$AKSEEN" in *"|$a|"*) continue ;; esac
    AKSEEN="$AKSEEN|$a|"; keys_of "$a" "$a"
  done
done
echo "== BMC / IPMI"
ls /dev/ipmi* 2>/dev/null | sed 's/^/   /' || true
if ls /dev/ipmi* >/dev/null 2>&1 && command -v ipmitool >/dev/null; then ipmitool user list 1 2>&1 | sed 's/^/   /'; else echo "   no /dev/ipmi* or no ipmitool"; fi
echo "== libguestfs supermin.d (a planted zz-keydepends was found on one node)"
ls -la /usr/lib64/guestfs/supermin.d /usr/lib/x86_64-linux-gnu/guestfs/supermin.d /usr/lib/guestfs/supermin.d 2>/dev/null | sed 's/^/   /' | grep -vE 'total|^   $' || echo "   none"
echo "== kernel: tainted=$(cat /proc/sys/kernel/tainted) modules=$(wc -l < /proc/modules)"
[ -f /etc/redhat-release ] && echo "== dpkg info entries on this EL host: $(ls /var/lib/dpkg/info 2>/dev/null | wc -l)"
echo "== processes that still map an implant (keyutils .2, deleted or not, libllz564, libkeystats, quarantine)"
for p in /proc/[0-9]*; do
  l=$(awk '{ if (NF >= 7) print $6, $7; else print $6 }' $p/maps 2>/dev/null | grep -iE 'libkeyutils\.so\.1\.[0-9]+\.2( \(deleted\))?$|llz564|keystats|/quarantine/|ebury' | sort -u | tr '\n' ' ')
  [ -n "$l" ] && echo "   pid ${p#/proc/} $(cat $p/comm 2>/dev/null) $(tail -1 $p/cgroup 2>/dev/null | cut -d: -f3 | cut -c1-60) :: $l  <<<"
done
echo "== IOC sockets: $(grep -oE '@(event|tmp)-[A-Za-z0-9]{10}$|@UDEV-[A-Za-z0-9]{6,12}$' /proc/net/unix 2>/dev/null | sort -u | tr '\n' ' ')"
}
REMOTE
# screen_summary LOG: the first 40 lines of each section, plus every flagged line; the log keeps everything
screen_summary() {
  awk -v max=40 '
    function more() { if (n > max) printf "   ... %d more line(s) in the log\n", n - max - shown }
    /^(==|!!) / { more(); n = 0; shown = 0; print; next }
    { n++; if (n <= max) print; else if (/<<</) { print; shown++ } }
    END { more() }' "$1"
}

# r9_gate: rc 1 + STOP when no site key IOCs are configured (NSITE=0) and NO_SITE_IOCS is not 1 (03.12.2026)
r9_gate() {
  [ "${NSITE:-0}" != 0 ] && return 0
  if [ "$NO_SITE_IOCS" = 1 ]; then
    echo "!! NOTE: STOLEN_KEY_FPS is empty (NO_SITE_IOCS=1): only the built-in attacker keys are matched; every fingerprint is still printed"
    return 0
  fi
  echo "STOP: STOLEN_KEY_FPS is empty in $EBURY_CONF: only the built-in attacker keys would be matched, this fleet's stolen"
  echo "      keys would NOT be flagged. Fill it in (assets/config.example.sh), or NO_SITE_IOCS=1 when the fleet has none."
  return 1
}
# ---- offline self-test (no host): config validation + the remote helpers, run here against generated keys
r9_selftest() {
  local d pass=0 fail=0 out e t fa fs fr b2 n
  d=$(mktemp -d "${TMPDIR:-/tmp}/r9selftest.XXXXXX") || return 1
  ck() { if [ "$1" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $2"; fi; }
  # 1. config validation (ebury-common.sh)
  STOLEN_KEY_FPS=( "SHA256:AbCd1234 stolen admin key" "SHA256:Ef/+ review unknown" "AAAAIP13pPAmXy attacker body" )
  out=$(site_key_iocs 2>&1); ck $? "valid STOLEN_KEY_FPS accepted"
  [ "$(printf '%s\n' "$out" | grep -c .)" = 3 ]; ck $? "3 validated lines"
  for e in "SHA256:Abc stolen x" "SHA256:AbCd1234:stolen" "sha256:AbCd1234 stolen x" "SHA256:AbCd1234 owned x" "SHA256:AbCd1234" \
           "AAAAC3NzaC1lZDI1 stolen x" "AAAAC3NzaC1lZDI1NTE5AAAAIA stolen x" "AAAAshort stolen x" "XYZW1234 stolen x"; do
    STOLEN_KEY_FPS=( "$e" ); site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "rejects '$e'"
  done
  # 03.12.2026 review: bare headers the old 11-entry list lacked (RSA-1024/8192/16384, PuTTYgen e=37, e=35, DSA-2048, an
  # unlisted RSA size) would have matched every such key
  for e in AAAAB3NzaC1yc2EAAAADAQABAAAAgQ AAAAB3NzaC1yc2EAAAADAQABAAAEAQ AAAAB3NzaC1yc2EAAAADAQABAAAIAQ AAAAB3NzaC1yc2EAAAABJQAAAQEA \
           AAAAB3NzaC1yc2EAAAABIwAAAIEA AAAAB3NzaC1kc3MAAAEBA AAAAB3NzaC1yc2EAAAADAQABAAABdwCxyz; do
    STOLEN_KEY_FPS=( "$e stolen x" ); site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "rejects the bare header '$e'"
  done
  STOLEN_KEY_FPS=( "AAAAB3NzaC1yc2EAAAADAQABAAAAgQCxyzab0 stolen rsa1024" "AAAAB3NzaC1yc2EAAAADAQABAAABdwCxyz1234 stolen rsa3000" )
  site_key_iocs >/dev/null 2>&1; ck $? "6 characters past those headers are accepted"
  STOLEN_KEY_FPS=( "SHA256:Good1234 stolen fine" "SHA256:x stolen bad" ); site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "one bad entry refuses the whole list"
  STOLEN_KEY_FPS=( "$(printf 'SHA256:Good1234 stolen a\nSHA256:Evil stolen b')" ); site_key_iocs >/dev/null 2>&1; [ $? = 1 ]; ck $? "rejects an entry with a newline"
  valid_date 2020-06-17; ck $? "valid date"
  ! valid_date 2026-13-01; ck $? "rejects month 13"
  ! valid_date 21-08-24; ck $? "rejects a short year"
  ! valid_date 2023-02-30; ck $? "rejects 30 February"
  ! valid_date 2099-01-01; ck $? "rejects a future date"
  # 03.12.2026: missing site IOCs are a STOP unless NO_SITE_IOCS=1
  NO_SITE_IOCS=0; STOLEN_KEY_FPS=(); FIRST_INFECTION=""
  out=$(site_iocs_text 2>&1); [ $? = 1 ]; ck $? "empty config refused without NO_SITE_IOCS=1"
  printf '%s\n' "$out" | grep -q 'STOP: STOLEN_KEY_FPS and FIRST_INFECTION empty'; ck $? "the STOP names both values"
  NO_SITE_IOCS=1; out=$(site_iocs_text 2>&1); [ $? = 0 ] && [ -z "$out" ]; ck $? "NO_SITE_IOCS=1: empty config accepted, no key-iocs text"
  NO_SITE_IOCS=0; FIRST_INFECTION=2020-01-01; site_iocs_text >/dev/null 2>&1; [ $? = 1 ]; ck $? "date without keys refused"
  NO_SITE_IOCS=1; site_iocs_text 2>/dev/null | grep -qx 'since 2020-01-01'; ck $? "NO_SITE_IOCS=1: since line alone"
  NO_SITE_IOCS=0; STOLEN_KEY_FPS=( "SHA256:AbCd1234 stolen admin key" ); FIRST_INFECTION=""
  out=$(site_iocs_text 2>&1); [ $? = 1 ]; ck $? "keys without a date refused"
  printf '%s\n' "$out" | grep -q 'STOP: FIRST_INFECTION empty'; ck $? "the STOP names FIRST_INFECTION only"
  FIRST_INFECTION=2020-01-01; out=$(site_iocs_text 2>&1); ck $? "keys + date accepted"
  printf '%s\n' "$out" | grep -qx 'SHA256:AbCd1234 stolen admin key' && printf '%s\n' "$out" | grep -qx 'since 2020-01-01'; ck $? "key and since lines"
  FIRST_INFECTION=2022-2-19; site_iocs_text >/dev/null 2>&1; [ $? = 1 ]; ck $? "bad FIRST_INFECTION refused"
  NO_SITE_IOCS=1; site_iocs_text >/dev/null 2>&1; [ $? = 1 ]; ck $? "bad FIRST_INFECTION refused with NO_SITE_IOCS=1 too"
  NO_SITE_IOCS=0; STOLEN_KEY_FPS=(); FIRST_INFECTION=""
  # push_site_files refuses before it runs anything on the host (the ssh command is a stub that must not be called)
  out=$(push_site_files "ss_stub_must_not_run" 2>&1); [ $? = 1 ]; ck $? "push_site_files refuses an empty config"
  printf '%s\n' "$out" | grep -q 'ss_stub_must_not_run'; [ $? = 1 ]; ck $? "push_site_files ran nothing on the host"
  out=$(r9_gate); [ $? = 1 ] && printf "%s\n" "$out" | grep -q "^STOP: STOLEN_KEY_FPS is empty"; ck $? "r9 gate: empty STOLEN_KEY_FPS is a STOP"
  NSITE=0; NO_SITE_IOCS=1; r9_gate >/dev/null 2>&1; ck $? "r9 gate: NO_SITE_IOCS=1 lets it run"
  NSITE=2; NO_SITE_IOCS=0; r9_gate >/dev/null 2>&1; ck $? "r9 gate: site keys present"
  # 2. remote helpers
  eval "$REMOTE_R9"
  dd if=/dev/null of=/dev/null iflag=nofollow,nonblock count=0 2>/dev/null || rd() { head -c $((1048576 * ${2:-1})) "$1" 2>/dev/null; }   # BSD dd
  # 03.12.2026: container cgroup names, including LXC's -N suffix after a restart that left the old cgroup behind
  printf '0::/lxc.payload.ct101/init.scope\n' | cg_names ct101; ck $? "cgroup lxc.payload.NAME names the container"
  printf '0::/lxc.payload.ct101-1/init.scope\n' | cg_names ct101; ck $? "cgroup lxc.payload.NAME-1 names the container"
  printf '12:pids:/lxc/web01\n0::/lxc/web01\n' | cg_names web01; ck $? "cgroup v1 /lxc/NAME names the container"
  printf '4:pids:/lxc/web01-1\n1:name=systemd:/lxc/web01-1/init.scope\n' | cg_names web01; ck $? "cgroup v1 /lxc/NAME-1 names the container (LXC <= 3 suffix)"
  ! printf '4:pids:/lxc/web01-1a\n' | cg_names web01; ck $? "cgroup v1 /lxc/NAME-1a is another container"
  ! printf '4:pids:/lxc/web01-\n' | cg_names web01; ck $? "cgroup v1 /lxc/NAME- without digits is not it"
  ! printf '4:pids:/lxc/xweb01-1\n' | cg_names web01; ck $? "cgroup v1 /lxc/xNAME-1 is another container"
  ! printf '0::/lxc.payload.ct101x/init.scope\n' | cg_names ct101; ck $? "lxc.payload.NAMEx is another container"
  ! printf '0::/lxc.payload.ct101-1a/init.scope\n' | cg_names ct101; ck $? "lxc.payload.NAME-1a is another container"
  ! printf '0::/lxc.payload.ct101-/init.scope\n' | cg_names ct101; ck $? "lxc.payload.NAME- without digits is not it"
  ! printf '0::/lxc.payload.ct1011/init.scope\n' | cg_names ct101; ck $? "a longer name is another container"
  ! printf '0::/system.slice/sshd.service\n' | cg_names ct101; ck $? "a host cgroup is not the container"
  ! printf '0::/lxc.payload.a.c/init.scope\n' | cg_names a.b; ck $? "a dot in NAME is literal"
  if command -v ssh-keygen >/dev/null 2>&1; then
    for t in ed25519 rsa ecdsa ed2 other; do
      case $t in ed2|other) ssh-keygen -q -t ed25519 -N '' -C "c-$t" -f "$d/k$t" </dev/null >/dev/null 2>&1 ;; *) ssh-keygen -q -t $t -N '' -C "c-$t" -f "$d/k$t" </dev/null >/dev/null 2>&1 ;; esac
    done
    fa=$(ssh-keygen -lf "$d/ked25519.pub" | awk '{print $2}'); fs=$(ssh-keygen -lf "$d/krsa.pub" | awk '{print $2}'); fr=$(ssh-keygen -lf "$d/kecdsa.pub" | awk '{print $2}')
    b2=$(awk '{print $2}' "$d/ked2.pub")
    case "$fa" in SHA256:*)
      for t in ed25519 rsa ecdsa; do
        [ "$(kfp "$(awk '{print $2}' "$d/k$t.pub")")" = "$(ssh-keygen -lf "$d/k$t.pub" | awk '{print $2}')" ]; ck $? "kfp equals ssh-keygen ($t)"
      done
      KEYIOCS="${fa:0:15} attacker at-ed
${fs:0:15} stolen st-rsa
${fr:0:15} review rv-ecdsa
${b2:20:15} attacker body-ed"
      { echo "# comment"; echo; echo "   # $(cat "$d/krsa.pub")"; cat "$d/ked25519.pub"; cat "$d/krsa.pub"
        echo "from=\"192.0.2.1\",no-pty $(cat "$d/krsa.pub")"; echo "command=\"/bin/true\" $(cat "$d/kecdsa.pub")"
        cat "$d/ked2.pub"; printf '%s' "$(cat "$d/kother.pub")"; } > "$d/ak"
      out=$(keys_of ak "$d/ak")
      [ "$(printf '%s\n' "$out" | grep -c .)" = 6 ]; ck $? "6 keys listed (comments skipped, last line without newline read)"
      printf '%s\n' "$out" | sed -n 1p | grep -q '<<< ATTACKER KEY: at-ed'; ck $? "attacker fingerprint prefix"
      printf '%s\n' "$out" | sed -n 2p | grep -q '<<< STOLEN KEY: st-rsa'; ck $? "stolen key without from= is hard"
      printf '%s\n' "$out" | sed -n 3p | grep -q '\[from=\].*<<< stolen key, restricted by from= (review): st-rsa'; ck $? "stolen key with from= is review"
      printf '%s\n' "$out" | sed -n 4p | grep -q '\[command=\].*<<< review key: rv-ecdsa'; ck $? "review kind + command= flag"
      printf '%s\n' "$out" | sed -n 5p | grep -q '<<< ATTACKER KEY: body-ed'; ck $? "key-body fragment"
      printf '%s\n' "$out" | sed -n 6p | grep -q '<<<'; [ $? = 1 ]; ck $? "unlisted key not flagged"
      # 03.12.2026 review: non-default AuthorizedKeysFile entries on the host (relative, %h/, absolute with %u)
      mkdir -p "$d/akr/root/.ssh" "$d/akr/home/u1/.ssh" "$d/akr/etc/ssh/keys"
      cat "$d/krsa.pub" > "$d/akr/root/.ssh/.ak"; cat "$d/ked25519.pub" > "$d/akr/home/u1/.ssh/k2"; cat "$d/kother.pub" > "$d/akr/etc/ssh/keys/u1"
      out=$(printf '.ssh/authorized_keys .ssh/.ak %%h/.ssh/k2 /etc/ssh/keys/%%u %%h/x/%%h none\n' | AKR="$d/akr" AKSEEN="" akf_scan)
      [ "$(printf '%s\n' "$out" | grep -c '<<< review: non-default AuthorizedKeysFile')" = 4 ]; ck $? "akf_scan: 4 non-default AuthorizedKeysFile entries flagged"
      printf '%s\n' "$out" | grep -q '^   /root/.ssh/.ak: SHA256:.*<<< STOLEN KEY: st-rsa'; ck $? "akf_scan: relative entry read under /root"
      printf '%s\n' "$out" | grep -q '^   /home/u1/.ssh/k2: SHA256:.*<<< ATTACKER KEY: at-ed'; ck $? "akf_scan: %h/ entry read under /home"
      printf '%s\n' "$out" | grep -q '^   /etc/ssh/keys/u1: SHA256:'; ck $? "akf_scan: absolute entry with %u read"
      printf '%s\n' "$out" | grep -q 'AuthorizedKeysFile %h/x/%h: NOT read'; ck $? "akf_scan: %h inside a path is left to the operator"
      ! printf '%s\n' "$out" | grep -qE 'AuthorizedKeysFile (\.ssh/authorized_keys|none)'; ck $? "akf_scan: defaults are not flagged"
      out=$(printf '.ssh/.ak\n' | AKR="$d/akr" AKSEEN="|/root/.ssh/.ak|" akf_scan)
      ! printf '%s\n' "$out" | grep -q '/root/.ssh/.ak:'; ck $? "akf_scan: a file already read is not read twice"
      [ -z "$(printf '.ssh/authorized_keys .ssh/authorized_keys2\n' | akf_scan)" ]; ck $? "akf_scan: a default config prints nothing"
      ;;
    *) echo "SKIP: ssh-keygen here does not print SHA256 fingerprints" ;;
    esac
  else echo "SKIP: no ssh-keygen: fingerprint tests not run"; fi
  ln -s /etc/hosts "$d/lnk"; keys_of lnk "$d/lnk" | grep -q 'NOT read.*<<< review'; ck $? "symlinked authorized_keys not read"
  mkfifo "$d/fifo" && { keys_of fifo "$d/fifo" | grep -q 'not a regular file: NOT read'; ck $? "FIFO not opened"; }
  : > "$d/empty"; keys_of e "$d/empty" | grep -q 'no keys'; ck $? "empty file"
  mkdir -p "$d/ct/root/.ssh" "$d/ct/data/home"; ln -s /etc "$d/ct/etcl"; ln -s data/home "$d/ct/home"
  [ "$(ct_walk "$d/ct" root/.ssh)" = "$d/ct/root/.ssh" ]; ck $? "ct_walk plain path"
  ct_walk "$d/ct" etcl/ssh >/dev/null; [ $? = 2 ]; ck $? "ct_walk refuses a symlink component"
  ct_walk "$d/ct" home >/dev/null; [ $? = 2 ]; ck $? "ct_walk refuses a symlinked last component"
  ct_walk "$d/ct" root/../etc >/dev/null; [ $? = 2 ]; ck $? "ct_walk refuses .."
  ct_walk "$d/ct" nope/x >/dev/null; [ $? = 1 ]; ck $? "ct_walk missing path"
  [ "$(ct_walk "$d/ct" data/home)" = "$d/ct/data/home" ]; ck $? "ct_walk resolved /home target"
  # 2.0.9: accounts with UID 0 besides root
  printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' 'bin:x:1:1:bin:/bin:/sbin/nologin' 'operator:x:0:0:operator:/root:/bin/bash' \
    'toor:x:00:0::/var/toor:/bin/sh' 'user:x:1000:0::/home/user:/bin/bash' 'odd:x:0x0:0::/x:/bin/sh' 'short:x' > "$d/passwd"
  out=$(uid0_of passwd "$d/passwd")
  [ "$(printf '%s\n' "$out" | grep -c '<<< review: a second UID-0 account')" = 2 ]; ck $? "uid0_of: two extra UID-0 accounts flagged"
  printf '%s\n' "$out" | grep -q "^   passwd: operator uid=0 gid=0 home=/root shell=/bin/bash  <<< review: a second UID-0 account (root under another name, it uses root's authorized_keys)\$"; ck $? "uid0_of: operator with home /root, root's authorized_keys named"
  printf '%s\n' "$out" | grep -q '^   passwd: toor uid=00 .*home=/var/toor .*(root under another name)$'; ck $? "uid0_of: UID 00 counts, other home"
  ! printf '%s\n' "$out" | grep -qE 'passwd: (root|bin|user|odd|short) '; ck $? "uid0_of: root, other UIDs, GID 0 only, a non-numeric UID and a short line are not flagged"
  [ "$(uid0_homes "$d/passwd")" = "/root
/var/toor" ]; ck $? "uid0_homes: the homes whose authorized_keys r9main reads"
  printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' 'daemon:x:2:2::/:/sbin/nologin' > "$d/passwd2"
  [ "$(uid0_of passwd "$d/passwd2")" = "   passwd: none besides root" ]; ck $? "uid0_of: a normal passwd prints 'none besides root'"
  ln -s "$d/passwd" "$d/passwd-l"; uid0_of p "$d/passwd-l" | grep -q 'NOT read.*<<< review'; ck $? "uid0_of: a symlinked passwd is not read"
  { echo 'root:x:0:0:root:/root:/bin/bash'; awk 'BEGIN { for (i = 1; i <= 30000; i++) printf "u%d:x:%d:%d::/home/u%d:/bin/bash\n", i, 1000 + i, 1000 + i, i }'
    echo 'late:x:0:0::/root:/bin/sh'; } > "$d/passwd3"
  [ "$(wc -c < "$d/passwd3")" -gt 1048576 ] && uid0_of passwd "$d/passwd3" | grep -q '^   passwd: late uid=0 '; ck $? "uid0_of: an account past the first MiB of a large passwd is still read"
  printf '%s\n' "$REMOTE_R9" | grep -q '^uid0_of /etc/passwd /etc/passwd$' && printf '%s\n' "$REMOTE_R9" | grep -q 'uid0_of "$lab:/etc/passwd" "$d/passwd"'; ck $? "r9main and ct_scan call uid0_of"
  # 3. screen summary keeps flagged lines beyond the cut
  { echo "== s"; n=0; while [ $n -lt 60 ]; do n=$((n+1)); echo "   l$n"; done; echo "   late  <<< STOLEN KEY: x"; echo "== t"; } > "$d/log"
  out=$(screen_summary "$d/log")
  printf '%s\n' "$out" | grep -q 'late  <<< STOLEN KEY'; ck $? "flagged line past the cut is shown"
  printf '%s\n' "$out" | grep -q '\.\.\. 20 more line'; ck $? "cut count"
  rm -rf "$d"
  echo "r9-check selftest: $pass passed, $fail failed"
  [ $fail = 0 ]
}
if [ "${1:-}" = --selftest ]; then r9_selftest; rc=$?; rm -rf "$EBURY_LOGDIR"; exit $rc; fi

[ $# -ge 3 ] || { echo "usage: r9-check.sh <name> <host> <port>   (SINCE=YYYY-MM-DD R9_SCRIPT=/path optional; --selftest)"; exit 1; }
N=$1; H=$2; P=$3
SINCE=${SINCE:-$FIRST_INFECTION}
if [ -n "$SINCE" ]; then valid_date "$SINCE" || { echo "STOP: SINCE/FIRST_INFECTION '$SINCE' is not YYYY-MM-DD"; exit 1; }; fi
SITE=$(site_key_iocs) || { echo "STOP: fix STOLEN_KEY_FPS in $EBURY_CONF (each entry: \"SHA256:prefix kind label\")"; exit 1; }
KEYIOCS=$BUILTIN_KEY_IOCS; [ -z "$SITE" ] || KEYIOCS="$KEYIOCS
$SITE"
NSITE=$(printf '%s' "$SITE" | grep -c .)
r9_gate || exit 1
[ -n "$SINCE" ] || echo "!! WARNING: SINCE is not set (FIRST_INFECTION empty in the config, no SINCE=YYYY-MM-DD): cron/at/rc are listed WITHOUT a date filter"
CM2=$CMDIR/cm2-$N
if cm_alive $CM2 $H; then R="ssh $K -o ControlPath=$CM2 -o ControlMaster=no -p $P root@$H"; else R="ssh $K -o ControlMaster=no -o ControlPath=none -p $P root@$H"; echo "(no session B: using a fresh login)"; fi
LOGF="$L/$N-r9.txt"
{ printf 'R9_SCRIPT=%q\nSINCE=%q\nNSITE=%q\nKEYIOCS=%q\n' "${R9_SCRIPT:-}" "$SINCE" "$NSITE" "$KEYIOCS"; printf '%s\n' "$REMOTE_R9"; echo 'r9main </dev/null 2>&1'; } \
  | $R 'bash -s' > "$LOGF" 2>&1
screen_summary "$LOGF"
echo "flagged lines ('<<<'): $(grep -c '<<<' "$LOGF")   SINCE=${SINCE:-NOT SET}   site key IOCs: $NSITE"
echo "saved (full): $LOGF"
