#!/bin/bash
# check-host.sh - one-command, READ-ONLY Ebury check for people who do not use Claude Code (or any AI).
#
#   On the server, as root:      sudo bash scripts/check-host.sh
#   From your own machine:       bash scripts/check-host.sh root@server.example.com [port]
#                                (a non-root user needs passwordless sudo: sudo -n)
#
# It runs the same five raw-syscall detectors the skill uses (scripts/detectors/*.py) and prints one verdict with
# what to do next. Ebury hides itself from ls, ps, find, rpm -V and sha256sum (it hooks libc in user space), so the
# detectors read the kernel directly through raw system calls. Nothing is installed or changed on the server: in remote
# mode every detector is piped over stdin of ONE ssh connection (no files are written there); in local mode only the
# report file is written (mode 600). Needs python3, platform-python (EL8) or python 2.7 (CentOS 7) on the server and
# bash on the machine that runs this script. Most checks are for x86_64; on other architectures some print SKIPPED.
# Remote mode logs in with a key only (never a password: Ebury steals what is typed into an infected host) and
# without agent or X11 forwarding. Without a port, ssh's own configuration (~/.ssh/config) decides it.
#
# Exit codes: 0 clean | 1 needs a look (review / partial / suspect) | 2 POSSIBLY INFECTED | 3 incomplete or error.
# Options: -o FILE  write the full detector output there (default: ./ebury-check-<host>-<UTC time>.txt, or
#                   /root/ebury-check-<UTC time>.txt in local mode)
#          --selftest  offline test of the verdicts, exit codes, arguments and the server command (contacts nothing)
#          -h|--help
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
DET=$HERE/detectors
OUT=""; TARGET=""; PORT=""; NPOS=0; SELFTEST=0
usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -o) [ $# -ge 2 ] && [ -n "$2" ] || { echo "-o needs a file name" >&2; exit 3; }; OUT=$2; shift 2 ;;
    --selftest) SELFTEST=1; shift ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 3 ;;
    *) NPOS=$((NPOS+1))
       case $NPOS in 1) TARGET=$1 ;; 2) PORT=$1 ;; *) echo "too many arguments: $1 (want: [user@]host [port])" >&2; exit 3 ;; esac
       shift ;;
  esac
done
[ $NPOS -ne 2 ] || case "$PORT" in ''|*[!0-9]*) echo "bad port: $PORT" >&2; exit 3 ;; esac

# The verdict logic is the sweep's (scripts/sweep.sh, covered by scripts/tests/test_sweep_verdict.sh).
SWEEP_LIB=1 . "$HERE/sweep.sh" || { echo "cannot load $HERE/sweep.sh" >&2; exit 3; }

# What runs on the server for each detector (the detector itself arrives on stdin). One line of POSIX sh without a
# single quote: it is sent as  sh -c '<this>' , so a login shell of bash, dash, csh, tcsh or fish hands it to sh
# unchanged. The interpreter is named by its absolute path (sudo's secure_path may not search the user's PATH), and
# sudo -n is used only when the login user is not root (decided on the server: ~/.ssh/config may set User root).
SERVER_SH='cd / || exit 3; P=""; for c in python3 /usr/libexec/platform-python; do p=$(command -v "$c" 2>/dev/null) || continue; if "$p" -I -c 1 >/dev/null 2>&1; then P="$p -I"; break; fi; done; if [ -z "$P" ]; then p=$(command -v python 2>/dev/null) && P="$p -E -s"; fi; if [ -z "$P" ]; then echo "check-host: no python3, platform-python or python on this server"; exit 3; fi; S=""; [ "$(id -u)" = 0 ] || S="sudo -n"; exec $S $P -'
server_cmd() { printf "sh -c '%s'" "$SERVER_SH"; }

# explain VERDICT: prints the advice, sets RC
explain() {
  local v=$1
  case "$v" in
    *INFECTED*)
      RC=2
      cat <<'EOF'
VERDICT: POSSIBLY INFECTED - the detectors found implant evidence (see the lines above and the report file).
What to do now:
  1. Do NOT type any password on this server, do not run sudo with a password, do not use ssh agent forwarding to it:
     Ebury steals every credential that passes through an infected host.
  2. Do NOT reboot and do not close your session yet. If the provider has a console (KVM/IPMI/VNC), make sure it works.
  3. Keep the report file. Send it to whoever looks after the server.
  4. Plan to rotate every password and key that was used on or through this server, after it is clean.
  5. Remove the implant with the procedure in SKILL.md (Claude Code skill) or reinstall the server from clean media.
EOF
      ;;
    *INCOMPLETE*)
      RC=3
      echo "VERDICT: INCOMPLETE - at least one detector gave no result (timeout, no python, connection lost, sudo asked"
      echo "for a password). This is NOT a clean result. Fix the cause shown in the report and run the check again." ;;
    *SUSPECT*)
      RC=1
      echo "VERDICT: SUSPECT - a running program maps a keyutils-family library that no package owns or that differs from"
      echo "the installed file (often a library replaced by an update while programs still use the old copy). Restart the"
      echo "programs named in the FLAG lines, compare the library with the official package, then run the check again." ;;
    *review*|*partial*|*not-checked*)
      RC=1
      echo "VERDICT: NEEDS A LOOK - no implant evidence, but something could not be fully checked or needs a human:"
      case "$v" in *partial\(maps*) echo "  - partial(maps): no package database, so unowned-code checks were limited." ;; esac
      case "$v" in *partial\(deep*) echo "  - partial(deep): the file-system walk stopped at its time budget; parts were not compared." ;; esac
      case "$v" in *not-checked*) echo "  - not-checked: a detector does not support this CPU architecture." ;; esac
      case "$v" in *review*) echo "  - review: read the '!!' and 'FLAG' lines in the report (e.g. self-compiled or vendor programs"
                             echo "    that no package owns; an LD_PRELOAD in an environment; a stale ld.so.cache)." ;; esac ;;
    clean)
      RC=0
      echo "VERDICT: CLEAN - no sign of Ebury from the five raw-syscall detectors."
      echo "This does not prove the server was never broken into. Run it again regularly (or install the daily check:"
      echo "scripts/detectors/ebury-daily-check), and look at SSH logins and authorized_keys if you have any doubt." ;;
    *) RC=3; echo "VERDICT: UNKNOWN ($v) - read the report." ;;
  esac
}

if [ "$SELFTEST" = 1 ]; then
  W=$(mktemp -d "${TMPDIR:-/tmp}/check-host-selftest.XXXXXX") || exit 3
  trap 'rm -rf "$W"' EXIT
  T=$W/out.txt; fail=0
  ok() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
  chk() { # name expected_rc file_content
    printf '%s\n' "$3" > "$T"; sweep_verdict "$T"; explain "$SV_VERDICT" >/dev/null
    [ "$RC" = "$2" ]; ok $? "$1 ($SV_VERDICT -> $RC, want $2)"
  }
  # mk CHECK2 DEEP SOCKETS MAPS IMPLANT_MAPS: detector output with those RESULT words ("-" = no RESULT line)
  mk() {
    r() { [ "$1" = - ] || echo "RESULT: $1"; }
    echo '### ebury_check2.py'; r "$1"; echo '### ebury_deep.py'; r "$2"
    echo '### sockets.py'; [ -n "$3" ] && echo "$3"
    echo '### ebury_maps.py'; r "$4"; echo '### implant_maps.py'; r "$5"
  }
  chk clean        0 "$(mk clean clean '' clean 'clean (100 processes read)')"
  chk ioc-socket   2 "$(mk clean clean '@tmp-AXavD9MZ6M' clean 'clean (100 processes read)')"
  chk ioc-socket-185 2 "$(mk clean clean '@tmp-l0UBpc2Emb' clean 'clean (100 processes read)')"
  chk hidden-file  2 "$(mk SUSPICIOUS clean '' clean 'clean (100 processes read)')"
  chk mapped       2 "$(printf '%s\nMAPPED pid=77 /lib64/libkeyutils.so.1.5.2\n' "$(mk clean clean '' clean -)")"
  chk size-67480   2 "$(mk clean 'SUSPICIOUS (1 findings)' '' clean 'clean (100 processes read)' | awk '{print} /^### ebury_deep.py$/ {
    print "!! 67480-byte keyutils file /usr/lib64/libkeyutils.so.1.10.2 (size of a known implant build: Ebury 1.8.5)"}')"
  chk no-result    3 "$(mk clean - '' clean 'clean (100 processes read)')"
  chk sudo-refused 3 "$(printf '### %s\nsudo: a password is required\n' ebury_check2.py ebury_deep.py sockets.py ebury_maps.py implant_maps.py)"
  chk partial-maps 1 "$(mk clean clean '' clean-partial 'clean (100 processes read)')"
  chk not-checked  1 "$(mk clean SKIPPED '' clean 'clean (100 processes read)')"
  # arguments: every error is exit 3, decided before anything connects (ssh is a stub that must not run)
  mkdir -p "$W/nossh"; printf '#!/bin/sh\necho SSH-WAS-CALLED >&2; exit 255\n' > "$W/nossh/ssh"; chmod 755 "$W/nossh/ssh"
  args() { # name expected_rc args...
    local n=$1 want=$2 o rc; shift 2
    o=$(PATH="$W/nossh:$PATH" bash "$0" "$@" 2>&1 </dev/null); rc=$?
    [ "$rc" = "$want" ] && ! printf '%s\n' "$o" | grep -q SSH-WAS-CALLED; ok $? "args $n (rc $rc, want $want)"
  }
  args unknown-option 3 --bogus
  args o-without-file 3 -o
  args o-empty-file   3 -o ''
  args bad-port       3 root@host.example.com 22x
  args too-many       3 root@host.example.com 22 extra
  args dash-target    3 -oProxyCommand=x
  args help           0 --help
  usage | grep -q '^Exit codes: 0 clean' && ! usage | grep -q 'set -u'; ok $? "usage prints the header only"
  # the server command: run it here through the login shells ssh may meet, with stub python/sudo/id
  case "$SERVER_SH" in *"'"*) ok 1 "the server command has no single quote" ;; *) ok 0 "the server command has no single quote" ;; esac
  mkdir -p "$W/py3" "$W/py2" "$W/none" "$W/sys"
  for b in sh cat; do ln -s "$(command -v $b)" "$W/sys/$b"; done
  printf '#!/bin/sh\n[ "$*" = "-I -c 1" ] && exit 0\necho "PY:$0 $*"; cat\n' > "$W/py3/python3"
  printf '#!/bin/sh\n[ "$*" = "-I -c 1" ] && exit 2\necho "PY:$0 $*"; cat\n' > "$W/py2/python"
  printf '#!/bin/sh\necho "${FAKE_UID:-0}"\n' > "$W/sys/id"
  printf '#!/bin/sh\necho "SUDO:$*"\n' > "$W/sys/sudo"
  chmod 755 "$W/py3/python3" "$W/py2/python" "$W/sys/id" "$W/sys/sudo"
  run_sc() { # login-shell uid pathdir: what the server prints for stdin 'DETECTOR'
    local sh=$1; shift
    case "$sh" in
      bash) echo DETECTOR | FAKE_UID=$1 PATH="$W/$2:$W/sys" "$BASH" -c "$(server_cmd)" 2>&1 ;;
      *) echo DETECTOR | FAKE_UID=$1 PATH="$W/$2:$W/sys" "$sh" -f -c "$(server_cmd)" 2>&1 ;;
    esac
  }
  [ "$(run_sc bash 0 py3)" = "PY:$W/py3/python3 -I -
DETECTOR" ]; ok $? "root: python3 by its absolute path, -I, the detector on stdin"
  [ "$(run_sc bash 1000 py3)" = "SUDO:-n $W/py3/python3 -I -" ]; ok $? "not root: sudo -n with the absolute interpreter path"
  [ "$(run_sc bash 0 py2)" = "PY:$W/py2/python -E -s -
DETECTOR" ]; ok $? "only python 2.7: python -E -s"
  o=$(run_sc bash 0 none); rc=$?
  [ "$rc" = 3 ] && [ "$o" = "check-host: no python3, platform-python or python on this server" ]; ok $? "no python: a message and rc 3, no RESULT"
  for sh in /bin/csh /bin/tcsh; do
    [ -x "$sh" ] || continue
    [ "$(run_sc $sh 1000 py3)" = "SUDO:-n $W/py3/python3 -I -" ]; ok $? "login shell ${sh##*/}: the same command"
  done
  # remote mode end to end with a stub ssh: the master and control calls succeed, a command call runs its last
  # argument the way sshd does (the login shell's -c); stub python3 answers clean, or an IOC socket for sockets.py
  mkdir -p "$W/fake"
  printf '%s\n' '#!/bin/bash' 'printf "%s\n" "$*" >> "$STUB_LOG"' 'for a in "$@"; do case "$a" in -fN|-O) exit 0 ;; esac; done' \
    'exec /bin/bash -c "${@: -1}"' > "$W/fake/ssh"
  printf '%s\n' '#!/bin/sh' '[ "$*" = "-I -c 1" ] && exit 0' 'src=$(cat)' \
    'case "$src" in *"Prints Ebury IOC abstract unix sockets"*) [ -n "${STUB_SOCK:-}" ] && echo "$STUB_SOCK"; exit 0 ;; esac' \
    'echo "RESULT: clean (stub)"' > "$W/fake/python3"
  cp "$W/sys/id" "$W/fake/id"; chmod 755 "$W/fake/ssh" "$W/fake/python3"
  e2e() { # name expected_rc port-or-empty sock
    local n=$1 want=$2 o rc
    : > "$W/ssh.log"
    o=$(STUB_LOG="$W/ssh.log" STUB_SOCK=$4 FAKE_UID=0 PATH="$W/fake:$PATH" bash "$0" -o "$W/rep-$n.txt" root@host.example.test $3 2>&1 </dev/null); rc=$?
    [ "$rc" = "$want" ] && [ "$(grep -c '^### ' "$W/rep-$n.txt")" = 5 ]; ok $? "remote $n: rc $rc (want $want), 5 detector sections in the report"
  }
  e2e clean 0 '' ''
  grep -q 'PreferredAuthentications=publickey' "$W/ssh.log" && grep -q 'ForwardAgent=no' "$W/ssh.log" && ! grep -q -- '-p ' "$W/ssh.log"
  ok $? "remote: key-only, no agent forwarding, no -p without a port (ssh config decides)"
  [ "$(grep -c "sh -c 'cd / ||" "$W/ssh.log")" = 5 ]; ok $? "remote: each detector runs through sh -c '...'"
  e2e infected 2 2222 '@tmp-l0UBpc2Emb'
  grep -q -- '-p 2222' "$W/ssh.log"; ok $? "remote: -p 2222 when a port is given"
  [ $fail = 0 ] && echo "selftest: all ok"; exit $fail
fi

for f in ebury_check2.py ebury_deep.py sockets.py ebury_maps.py implant_maps.py; do
  [ -s "$DET/$f" ] || { echo "missing $DET/$f - run this from a full copy of the repository" >&2; exit 3; }
done
TOBIN=$(command -v timeout || command -v gtimeout || true)   # macOS has no timeout
NOW=$(date -u +%Y%m%dT%H%M%SZ)

if [ -z "$TARGET" ]; then
  # ---- local mode ----
  [ "$(id -u)" = 0 ] || { echo "Run as root (sudo bash $0): the detectors read every process and library." >&2; exit 3; }
  NAME=$(cat /proc/sys/kernel/hostname 2>/dev/null || echo localhost)
  OUT=${OUT:-/root/ebury-check-$NOW.txt}
else
  NAME=${TARGET#*@}
  OUT=${OUT:-./ebury-check-$(printf '%s' "$NAME" | tr -c 'A-Za-z0-9._-' '_')-$NOW.txt}
fi
case "$OUT" in /*) ;; *) OUT=$PWD/${OUT#./} ;; esac
( umask 077; : > "$OUT" ) && chmod 600 "$OUT" || { echo "cannot write $OUT" >&2; exit 3; }

if [ -z "$TARGET" ]; then
  for t in ebury_check2.py ebury_deep.py sockets.py ebury_maps.py implant_maps.py; do
    T=600; [ "$t" = ebury_deep.py ] && T=900
    echo "running $t ..." >&2
    echo "### $t" >> "$OUT"; ( cd / && ${TOBIN:+$TOBIN $T} sh -c "$SERVER_SH" < "$DET/$t" ) >> "$OUT" 2>&1
  done
else
  # ---- remote mode: one ssh connection, detectors over stdin, nothing written on the server ----
  SSHO=(-o PreferredAuthentications=publickey -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o ConnectTimeout=20)
  [ -z "$PORT" ] || SSHO=("${SSHO[@]}" -p "$PORT")
  # the control socket: a private (0700) directory with a short path (a unix socket path has ~104 bytes at most)
  SD=${TMPDIR:-/tmp}; SD=${SD%/}; [ ${#SD} -le 60 ] || SD=/tmp
  CMD=$(mktemp -d "$SD/ebc.XXXXXX") || exit 3
  CM=$CMD/cm
  echo "connecting to $TARGET${PORT:+ port $PORT} (key authentication only) ..." >&2
  ssh "${SSHO[@]}" -o ControlMaster=yes -o ControlPath="$CM" -o ControlPersist=120 -fN "$TARGET" \
    </dev/null 2>>"$OUT" || { rmdir "$CMD" 2>/dev/null; echo "cannot connect to $TARGET (see $OUT)" >&2; exit 3; }
  trap 'ssh -o ControlPath="$CM" -O exit "$TARGET" 2>/dev/null </dev/null; rm -f "$CM"; rmdir "$CMD" 2>/dev/null' EXIT
  for t in ebury_check2.py ebury_deep.py sockets.py ebury_maps.py implant_maps.py; do
    T=600; [ "$t" = ebury_deep.py ] && T=900
    echo "running $t ..." >&2
    echo "### $t" >> "$OUT"
    ${TOBIN:+$TOBIN $T} ssh "${SSHO[@]}" -o ControlPath="$CM" -o ControlMaster=no "$TARGET" "$(server_cmd)" < "$DET/$t" >> "$OUT" 2>&1
  done
fi

sweep_verdict "$OUT"
echo
echo "host: $NAME"
printf 'detectors: check2=%s deep=%s sockets=[%s] maps=%s implant_maps=%s\n' \
  "${SV_C2:-none}" "${SV_DEEP:-none}" "$SV_SO" "${SV_MP:-none}" "${SV_IM:-none}"
grep -E '^(!! |FLAG |MAPPED pid=|HIDDEN|SUSPICIOUS)' "$OUT" | head -20
echo
explain "$SV_VERDICT"
# the usual causes of an incomplete run, as the server reported them
[ "$RC" = 3 ] && grep -hE '^(sudo: |check-host: |.*(command not found|Permission denied|Connection (closed|reset|timed out)))' "$OUT" \
  | sort -u | head -5 | sed 's/^/  from the report: /'
# common harmless review items, so that a human does not chase them
if [ "$RC" = 1 ]; then
  grep -q 'FLAG .*/tmp/\.bun-' "$OUT" && echo "  known harmless: /tmp/.bun-* = native modules unpacked by the Bun runtime (e.g. opencode, other Bun apps)."
  grep -q 'LD_PRELOAD=.*/snap/.*bindtextdomain\.so' "$OUT" && echo "  known harmless: LD_PRELOAD of a snap's bindtextdomain.so = Ubuntu snap desktop integration."
  grep -qE "FLAG .*login;[0-9a-f]{8}|FLAG .*;[0-9a-f]{8} " "$OUT" && echo "  usually harmless: a path ending in ';<8 hex>' = a program replaced by an rpm update while it still runs (restart it)."
fi
echo
echo "full report: $OUT"
exit $RC
