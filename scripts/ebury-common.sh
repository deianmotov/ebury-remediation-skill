# ebury-common.sh -- sourced by every driver (gen-dry, gen-apply, gen-finish, post-cure, r9-check, node-dry, sweep).
# Runs on the operator's machine (bash, not zsh). Fleet-specific values come from the config file:
#   ${EBURY_CONF:-$HOME/.config/ebury-remediation/config.sh}   (template: ../assets/config.example.sh)
SKILL_SCRIPTS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
EBURY_CONF=${EBURY_CONF:-$HOME/.config/ebury-remediation/config.sh}
[ -r "$EBURY_CONF" ] && . "$EBURY_CONF"
SSH_KEY=${SSH_KEY:-$HOME/.ssh/id_ed25519}          # key that logs in as root on the fleet
OPERATOR_IP=${OPERATOR_IP:-}                         # address the fleet sees you from (cPHulk/CSF allowlists)
CLEAN_HOST=${CLEAN_HOST:-}                           # clean host for downloading + verifying official packages
EVIDENCE_HOST=${EVIDENCE_HOST:-}                     # isolated analysis host with /srv/evidence and /srv/samples
SAMPLE_A=${SAMPLE_A:-}                               # file name in /srv/samples: an Ebury 1.8.4a (64600 B) sample
SAMPLE_C=${SAMPLE_C:-}                               # file name in /srv/samples: an Ebury 1.8.3 (63368 B) sample
# Site IOCs (assets/config.example.sh): this fleet's own stolen/unknown keys, first infection date, attacker addresses.
declare -p STOLEN_KEY_FPS >/dev/null 2>&1 || STOLEN_KEY_FPS=()   # "PREFIX KIND LABEL" entries (indexed array)
FIRST_INFECTION=${FIRST_INFECTION:-}                 # YYYY-MM-DD
ATTACKER_IPS=${ATTACKER_IPS:-}                       # space separated
NO_SITE_IOCS=${NO_SITE_IOCS:-0}                      # 1 = run without STOLEN_KEY_FPS / FIRST_INFECTION (explicit choice)
ALERT_CONF_SRC=${ALERT_CONF_SRC:-}                   # optional local alert.conf (mode 600) that post-cure.sh installs
TOOL=${TOOL:-$SKILL_SCRIPTS/ebury_live_cure_v2.py}
DETECTORS=${DETECTORS:-$SKILL_SCRIPTS/detectors}
# Run logs (dry-run/apply/verify output) stay OUT of synced folders (iCloud, Dropbox).
L=${EBURY_LOGDIR:-$HOME/ebury-cure-runs}; mkdir -p "$L" && chmod 700 "$L"
CMDIR=${EBURY_CMDIR:-${TMPDIR:-/tmp}}; CMDIR=${CMDIR%/}  # ssh ControlMaster sockets (keep the path short)
K="-o IdentitiesOnly=yes -i $SSH_KEY -o BatchMode=yes -o ConnectTimeout=15 -o ForwardAgent=no -o ServerAliveInterval=20"
VM_HELPER="ssh $K root@${EVIDENCE_HOST:-EVIDENCE_HOST_NOT_SET}"

# cm_open PATH HOST PORT: open (or reuse) an ssh ControlMaster; returns 0 only when it is running
cm_open() {
  ssh -o ControlPath="$1" -O check root@"$2" 2>&1 | grep -q running && return 0
  [ -S "$1" ] && rm -f "$1"     # stale socket of a dead master: ssh would silently disable multiplexing
  local i; for i in 1 2 3 4 5; do
    ssh $K -p "$3" -o ControlMaster=yes -o ControlPath="$1" -o ControlPersist=8h -fN root@"$2" 2>/dev/null
    ssh -o ControlPath="$1" -O check root@"$2" 2>&1 | grep -q running && return 0
    sleep 6
  done; return 1
}
cm_alive() { ssh -o ControlPath="$1" -O check root@"$2" 2>&1 | grep -q running; }

# Interpreter for the tool on the host: CentOS 7 python2 -E -s -S; EL8 platform-python; otherwise the first of
# python3 -I, platform-python -I, python -E -s that starts. Never prints an empty line (an empty interpreter = rc 126).
PYSEL='if [ -f /etc/centos-release ] && grep -q "release 7" /etc/centos-release; then echo "/usr/bin/python -E -s -S"; elif [ -x /usr/libexec/platform-python ] && grep -q "release 8" /etc/redhat-release 2>/dev/null; then echo "/usr/libexec/platform-python -I -S"; elif cd / && /usr/bin/python3 -I -S -c 1 >/dev/null 2>&1; then echo "/usr/bin/python3 -I -S"; elif [ -x /usr/libexec/platform-python ]; then echo "/usr/libexec/platform-python -I -S"; elif cd / && /usr/bin/python -E -s -S -c 1 >/dev/null 2>&1; then echo "/usr/bin/python -E -s -S"; else echo "/usr/bin/python3 -I -S"; fi'

tool_sha_local() { shasum -a 256 "$TOOL" | cut -d' ' -f1; }
sha256_local() { shasum -a 256 "$@" 2>/dev/null || sha256sum "$@"; }   # operator side: macOS shasum, Linux sha256sum

# ---- site IOCs ----------------------------------------------------------------------------------------------------
# valid_date YYYY-MM-DD: a real calendar date, not in the future (the tool ignores any other 'since' line)
valid_date() {
  local c
  printf '%s' "$1" | grep -qE '^(19|20)[0-9][0-9]-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$' || return 1
  c=$(date -u -j -f '%Y-%m-%d' "$1" '+%Y-%m-%d' 2>/dev/null || date -u -d "$1" '+%Y-%m-%d' 2>/dev/null)   # BSD, GNU
  [ "$c" = "$1" ] || return 1
  [ ! "$1" \> "$(date -u +%Y-%m-%d)" ]
}
# Every key body starts with its key-type header. A body fragment that lies inside a header, or adds fewer than
# 6 characters to the end of one, would match many keys. 03.12.2026 review: the list is built from the SSH wire format
# (ssh-rsa e=65537/35/37 768-16384 bits, ssh-dss 1024/2048/3072, ECDSA, Ed25519, sk types; the same list as
# KEY_BODY_HEADERS in the tool); blob_header_len covers any other type, exponent or size when the fragment starts a blob.
KEY_BODY_HEADERS="AAAAB3NzaC1yc2EAAAADAQABAAAAgQ AAAAB3NzaC1yc2EAAAADAQABAAABAQ AAAAB3NzaC1yc2EAAAADAQABAAABgQ
AAAAB3NzaC1yc2EAAAADAQABAAACAQ AAAAB3NzaC1yc2EAAAADAQABAAAEAQ AAAAB3NzaC1yc2EAAAADAQABAAAAYQ
AAAAB3NzaC1yc2EAAAADAQABAAAAwQ AAAAB3NzaC1yc2EAAAADAQABAAAIAQ
AAAAB3NzaC1yc2EAAAABIwAAAIEA AAAAB3NzaC1yc2EAAAABIwAAAQEA AAAAB3NzaC1yc2EAAAABIwAAAYEA
AAAAB3NzaC1yc2EAAAABIwAAAgEA AAAAB3NzaC1yc2EAAAABIwAABAEA AAAAB3NzaC1yc2EAAAABIwAAAGEA
AAAAB3NzaC1yc2EAAAABIwAAAMEA AAAAB3NzaC1yc2EAAAABIwAACAEA
AAAAB3NzaC1yc2EAAAABJQAAAIEA AAAAB3NzaC1yc2EAAAABJQAAAQEA AAAAB3NzaC1yc2EAAAABJQAAAYEA
AAAAB3NzaC1yc2EAAAABJQAAAgEA AAAAB3NzaC1yc2EAAAABJQAABAEA AAAAB3NzaC1yc2EAAAABJQAAAGEA
AAAAB3NzaC1yc2EAAAABJQAAAMEA AAAAB3NzaC1yc2EAAAABJQAACAEA
AAAAB3NzaC1kc3MAAACBA AAAAB3NzaC1kc3MAAAEBA AAAAB3NzaC1kc3MAAAGBA
AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB
AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhB
AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFB
AAAAC3NzaC1lZDI1NTE5AAAAI AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAI
AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBB"
# b64_bytes BASE64: the decoded bytes as decimal numbers, one per line; rc 1 when nothing decodes
b64_bytes() {
  local d o
  for d in "base64 -d" "base64 -D" "openssl base64 -d -A"; do
    o=$(printf '%s' "$1" | $d 2>/dev/null | od -An -v -tu1 2>/dev/null | tr -s ' \t' '\n\n' | grep -v '^$') && [ -n "$o" ] && { printf '%s\n' "$o"; return 0; }
  done
  return 1
}
# blob_header_len FRAGMENT: when FRAGMENT starts a key blob, the number of its leading base64 characters that every key
# of that kind shares (type; ssh-rsa: exponent, modulus length, 0x00 pad; ssh-dss: p length, pad; ECDSA: curve name,
# point length, 0x04; Ed25519: key length; certificate: nonce length); length+6 when it ends before a length it needs;
# empty when it does not start with a key-type name. Same rule as blob_header_chars in the tool (03.12.2026 review).
blob_header_len() {
  local p=$1 q n tl t o c i big v
  local -a B
  q=${p:0:$(( ${#p} / 4 * 4 ))}
  i=${q%%=*}; case "$q" in '') return 0 ;; esac
  case "${q#"$i"}" in *[!=]*) return 0 ;; esac          # '=' only as the padding at the end of a whole blob
  B=( $(b64_bytes "$q") )
  n=${#B[@]}; big=$(( ${#p} + 6 ))
  [ $n -gt 0 ] || { echo $big; return 0; }            # no base64 decoder: refuse rather than guess
  _bh_u32() {   # _bh_u32 OFFSET: the big-endian uint32 at OFFSET of B (rc 1 past its end)
    [ $(( $1 + 4 )) -le $n ] || return 1
    echo $(( B[$1] * 16777216 + B[$1 + 1] * 65536 + B[$1 + 2] * 256 + B[$1 + 3] ))
  }
  tl=$(_bh_u32 0) || { echo $big; return 0; }
  [ "$tl" -ge 1 ] && [ "$tl" -le 64 ] || return 0
  t=""; i=4
  while [ $i -lt $(( 4 + tl )) ] && [ $i -lt $n ]; do
    c=${B[$i]}
    if [ $c -ge 97 -a $c -le 122 ] || [ $c -ge 48 -a $c -le 57 ] || [ $c = 64 ] || [ $c = 46 ] || [ $c = 45 ]; then
      t="$t$(printf "\\$(printf '%03o' $c)")"
    else return 0; fi
    i=$((i+1))
  done
  [ ${#t} -ge 1 ] || return 0
  [ ${#t} -eq $tl ] || { echo $big; return 0; }       # the fragment ends inside the type name
  o=$(( 4 + tl ))
  case "$t" in
    *-cert-v01@openssh.com) o=$(( o + 4 )) ;;
    ssh-rsa) v=$(_bh_u32 $o) || { echo $big; return 0; }; o=$(( o + 4 + v + 4 ))
             if [ $o -ge $n ] || [ "${B[$o]}" = 0 ]; then o=$(( o + 1 )); fi ;;
    ssh-dss) o=$(( o + 4 )); if [ $o -ge $n ] || [ "${B[$o]}" = 0 ]; then o=$(( o + 1 )); fi ;;
    ecdsa-sha2-*|sk-ecdsa-sha2-*) v=$(_bh_u32 $o) || { echo $big; return 0; }; o=$(( o + 4 + v + 4 + 1 )) ;;
    ssh-ed25519|sk-ssh-ed25519@openssh.com) o=$(( o + 4 )) ;;
  esac
  echo $(( o * 4 / 3 ))
}
# body_prefix_ok FRAGMENT: 0 when an AAAA... key-body fragment is specific enough to name one key
body_prefix_ok() {
  local p=$1 h i s rest=$1 hc
  printf '%s' "$p" | grep -qE '^AAAA[A-Za-z0-9+/=]{8,}$' || return 1
  for h in $KEY_BODY_HEADERS; do
    case "$h" in *"$p"*) return 1 ;; esac
    i=${#p}
    while [ $i -ge 4 ]; do                       # longest start of the fragment that is the END of this header
      s=${p:0:$i}
      case "$h" in *"$s") [ $(( ${#p} - i )) -lt ${#rest} ] && rest=${p:$i}; break ;; esac
      i=$((i-1))
    done
  done
  [ ${#rest} -ge 6 ] || return 1
  hc=$(blob_header_len "$p")
  [ -z "$hc" ] || [ $(( ${#p} - hc )) -ge 6 ]
}
# site_key_iocs: the validated "PREFIX KIND LABEL" lines of STOLEN_KEY_FPS on stdout. A malformed or ambiguous entry
# is never dropped silently: STOP on stderr and rc 1 (the caller refuses to go on).
site_key_iocs() {
  local e pfx kind label bad=0
  for e in ${STOLEN_KEY_FPS[@]+"${STOLEN_KEY_FPS[@]}"}; do
    case "$e" in *[[:cntrl:]]*) echo "STOP: STOLEN_KEY_FPS entry with a control character (newline?): $(printf '%s' "$e" | tr -d '[:cntrl:]' | cut -c1-60)" >&2; bad=1; continue ;; esac
    pfx=""; kind=""; label=""
    read -r pfx kind label <<SITE_ENTRY
$e
SITE_ENTRY
    case "$kind" in attacker|stolen|review) ;; *) echo "STOP: STOLEN_KEY_FPS entry '$e': KIND must be attacker, stolen or review" >&2; bad=1; continue ;; esac
    case "$pfx" in
      SHA256:*) printf '%s' "$pfx" | grep -qE '^SHA256:[A-Za-z0-9+/]{4,43}$' || { echo "STOP: STOLEN_KEY_FPS entry '$e': a fingerprint prefix is SHA256: plus 4 to 43 base64 characters" >&2; bad=1; continue; } ;;
      AAAA*) body_prefix_ok "$pfx" || { echo "STOP: STOLEN_KEY_FPS entry '$e': key-body fragment too short or inside a key-type header (it would match many keys)" >&2; bad=1; continue; } ;;
      *) echo "STOP: STOLEN_KEY_FPS entry '$e': PREFIX must start with SHA256: or AAAA" >&2; bad=1; continue ;;
    esac
    printf '%s %s %s\n' "$pfx" "$kind" "$label"
  done
  return $bad
}
# site_iocs_missing: rc 0 and a STOP on stderr when STOLEN_KEY_FPS (arg 1 = its validated lines) or FIRST_INFECTION is
# empty and NO_SITE_IOCS is not 1. 03.12.2026: an empty list is an explicit choice, never the default - without it the
# tool and r9-check.sh match only the built-in attacker keys (a stolen admin key in root's authorized_keys is no hard
# finding) and the tool skips the 'root key file modified after the first infection' review.
site_iocs_missing() {
  local miss=""
  [ "$NO_SITE_IOCS" = 1 ] && return 1
  [ -n "$1" ] || miss="STOLEN_KEY_FPS"
  [ -n "$FIRST_INFECTION" ] || miss="${miss:+$miss and }FIRST_INFECTION"
  [ -n "$miss" ] || return 1
  echo "STOP: $miss empty in $EBURY_CONF. Without them only the built-in attacker keys are matched: this fleet's stolen" >&2
  echo "      keys are NOT flagged and the 'root key file modified after the first infection' review is skipped." >&2
  echo "      Fill them in (template: assets/config.example.sh), or set NO_SITE_IOCS=1 (config or environment) when this" >&2
  echo "      fleet really has none." >&2
  return 0
}
# site_iocs_text: the content of key-iocs; rc 1 = bad config, or site IOCs missing without NO_SITE_IOCS=1 (the text is
# empty only with NO_SITE_IOCS=1 and both values empty)
site_iocs_text() {
  local keys
  keys=$(site_key_iocs) || { echo "STOP: fix STOLEN_KEY_FPS in $EBURY_CONF (each entry: \"SHA256:prefix kind label\")" >&2; return 1; }
  if [ -n "$FIRST_INFECTION" ] && ! valid_date "$FIRST_INFECTION"; then
    echo "STOP: FIRST_INFECTION='$FIRST_INFECTION' in $EBURY_CONF is not YYYY-MM-DD" >&2; return 1
  fi
  site_iocs_missing "$keys" && return 1
  [ -n "$keys" ] || [ -n "$FIRST_INFECTION" ] || return 0
  echo "# ebury-remediation site IOCs: PREFIX KIND LABEL (KIND attacker|stolen|review); 'since' = first infection date"
  echo "# written by push_site_files from the operator config; edit the config, not this file"
  [ -z "$keys" ] || printf '%s\n' "$keys"
  [ -z "$FIRST_INFECTION" ] || echo "since $FIRST_INFECTION"
}
# push_site_files "SSH-COMMAND": write /root/ebury-cure/key-iocs (0600, atomic, sha256 compared with the local text)
# next to the tool, which reads it on every run. rc 1 = refused: bad config, STOLEN_KEY_FPS or FIRST_INFECTION empty
# without NO_SITE_IOCS=1, or the written file does not match; the caller stops. With NO_SITE_IOCS=1 and both empty it
# writes nothing and says so.
push_site_files() {
  local S=$1 txt lsha rsha old nk
  txt=$(site_iocs_text) || return 1
  if [ -z "$txt" ]; then
    echo "site IOCs: NO_SITE_IOCS=1 and STOLEN_KEY_FPS, FIRST_INFECTION empty -> /root/ebury-cure/key-iocs NOT written"
    echo "           (built-in attacker keys only; the 'root key file modified after the first infection' check is skipped)"
    old=$($S -n 'f=/root/ebury-cure/key-iocs; [ -f $f ] && echo "$(grep -c . $f) line(s), sha256 $(sha256sum $f | cut -c1-12)"')
    [ -z "$old" ] || echo "WARNING: an older /root/ebury-cure/key-iocs is on the host ($old); the tool still reads it. Remove it by hand if it is stale."
    return 0
  fi
  lsha=$(printf '%s\n' "$txt" | sha256_local | cut -d' ' -f1)
  rsha=$(printf '%s\n' "$txt" | $S 'umask 077; mkdir -p -m 700 /root/ebury-cure && cat > /root/ebury-cure/key-iocs.new && chmod 600 /root/ebury-cure/key-iocs.new && mv -f /root/ebury-cure/key-iocs.new /root/ebury-cure/key-iocs && sha256sum /root/ebury-cure/key-iocs' | cut -d' ' -f1)
  if [ "$rsha" != "$lsha" ]; then
    echo "STOP: /root/ebury-cure/key-iocs on the host (${rsha:-not written}) differs from the local text (${lsha:0:12})"; return 1
  fi
  nk=$(printf '%s\n' "$txt" | grep -cE '^(SHA256:|AAAA)')
  echo "site IOCs: $nk key prefix(es) [$(printf '%s\n' "$txt" | awk '$1 ~ /^(SHA256:|AAAA)/ {c[$2]++} END {for (k in c) printf "%s=%d ", k, c[k]}')], since=${FIRST_INFECTION:-unset} -> /root/ebury-cure/key-iocs ${rsha:0:12}"
  [ -n "$FIRST_INFECTION" ] || echo "           FIRST_INFECTION unset (NO_SITE_IOCS=1): the tool skips the 'root key file modified after the first infection' check"
  printf '%s\n' "$txt" | grep -qE '^(SHA256:|AAAA)' || echo "           STOLEN_KEY_FPS empty (NO_SITE_IOCS=1): only the built-in attacker keys are matched"
  return 0
}

# Remote shell functions, sent in front of remote scripts.
REMOTE_FUNCS='
# pkg_busy: package tooling running? Matches the basename of argv[0] and argv[1] (interpreted scripts such as upcp),
# not just comm. Prints one STOP line per process and returns 1.
pkg_busy() {
  local p a0 a1 b c hit=0
  for p in /proc/[0-9]*; do
    [ "${p#/proc/}" = "$$" ] && continue
    c=$(tr "\0" " " 2>/dev/null < $p/cmdline)
    case "$c" in *upcp*|*updatenow*|*"cPanel Update"*) echo "STOP: cPanel update running: pid ${p#/proc/} $(echo "$c" | cut -c1-90)"; hit=1; continue ;; esac   # incl. sh -c "(...; upcp --cron)" and renamed $0
    a0=$(tr "\0" "\n" 2>/dev/null < $p/cmdline | sed -n 1p); a1=$(tr "\0" "\n" 2>/dev/null < $p/cmdline | sed -n 2p)
    for b in "${a0##*/}" "${a1##*/}"; do
      case "$b" in
        unattended-upgrade-shutdown*) ;;
        *"(upcp)"*|*"cPanel Update"*|*updatenow*) echo "STOP: cPanel update running: pid ${p#/proc/} $b"; hit=1; break ;;   # upcp rewrites $0
        apt|apt-get|aptitude|apt.systemd.daily|dpkg*|unattended-upgr*|needrestart|ldconfig|ldconfig.real|yum|yum-*|dnf|dnf-*|rpm|rpmdb|rpmup*|sysup*|upcp*|updatenow*|cpanel_updatenow*)
          echo "STOP: package activity: pid ${p#/proc/} $(tr "\0" " " 2>/dev/null < $p/cmdline | cut -c1-90)"; hit=1; break ;;
      esac
    done
  done
  return $hit
}
# upcp_guard: refuse inside the cPanel update windows of the root crontab / cron.d (cron uses local time).
# Hourly entries: start only 9..40 min after the scheduled minute. Daily entries: not from 60 min before to 120 min after.
upcp_guard() {
  local now f
  now=$(( 10#$(date +%H) * 60 + 10#$(date +%M) ))
  for f in /var/spool/cron/root /var/spool/cron/crontabs/root /etc/cron.d/*; do
    [ -r "$f" ] || continue
    grep -E "(upcp|updatenow)" "$f" 2>/dev/null | grep -vE "^[[:space:]]*#" | while read -r m h rest; do
      case "$m" in ""|*[!0-9]*) continue ;; esac
      if [ "$h" = "*" ]; then
        d=$(( ((now % 60) - m + 60) % 60 ))
        if [ $d -lt 9 ] || [ $d -gt 40 ]; then echo "STOP: hourly cPanel update at :$m ($f), now $(date +%H:%M) local; start 9-40 min after :$m"; fi
      else
        case "$h" in *[!0-9]*) echo "NOTE: unparsed cPanel update schedule in $f: $m $h"; continue ;; esac
        d=$(( (now - (10#$h * 60 + m) + 1440) % 1440 ))
        if [ $d -lt 120 ] || [ $d -gt 1380 ]; then echo "STOP: daily cPanel update at $h:$m local ($f), now $(date +%H:%M) local"; fi
      fi
    done
  done | tee /dev/stderr | grep -q "^STOP" && return 1
  return 0
}
'

# apply_sigcount LOG: helpers signalled by the apply. apply_gate LOG TOKENS: prints failure reasons, nothing when OK.
# The apply log is journalctl -o cat output: journald strips leading blanks, so patterns allow optional indent.
apply_sigcount() { grep -cE '^[[:space:]]*pid [0-9]+ .*\]: SIG(KILL|TERM) sent via' "$1"; }
apply_gate() {
  local G=$1 TOK=$2 fail="" ntok nsig
  ntok=$(printf '%s\n' "$TOK" | tr ',' '\n' | grep -c .); nsig=$(apply_sigcount "$G")
  grep -qE '^[[:space:]]*== Post-fix file check: CLEAN' "$G" || fail="$fail files-NOT-clean"
  grep -qE '^[[:space:]]*== Killing helpers' "$G" || fail="$fail kill-step-did-not-run"
  grep -qE '^[[:space:]]*!! (KILL STOPPED|still alive|RESPAWN|--kill-helpers refused|APPLY STOPPED)' "$G" && \
    fail="$fail $(grep -oE '!! (KILL STOPPED|still alive|RESPAWN|--kill-helpers refused|APPLY STOPPED)' "$G" | sort -u | tr '\n' ',')"
  grep -qE '^[[:space:]]*pid [0-9]+ .*\]: error ' "$G" && fail="$fail signal-error"
  [ "$nsig" = "$ntok" ] || fail="$fail signals-sent=$nsig/tokens=$ntok"
  [ "$(grep -E '^[[:space:]]*== IOC sockets:' "$G" | tail -1 | sed -E 's/^[[:space:]]*//' | cut -d' ' -f4)" = none ] || \
    fail="$fail IOC-socket-left"
  printf '%s' "$fail"
}
