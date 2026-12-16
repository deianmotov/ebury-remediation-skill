#!/bin/bash
# Offline test of sweep.sh's verdict and daily-check columns (sweep_verdict, sweep_daily) on canned detector output.
# Contacts nothing; runs on macOS bash 3.2 and Linux bash.   bash scripts/tests/test_sweep_verdict.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SWEEP_LIB=1 . "$HERE/../sweep.sh"
W=$(mktemp -d "${TMPDIR:-/tmp}/sweeptest.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT
PASS=0; FAIL=0

C2_OK='RESULT: clean (arch=x86_64 py=3.10.12 uptime 10d)'
DEEP_OK='HOST h | Ubuntu | kvm | kernel 5.15 | tainted=0
LIBKEYUTILS /usr/lib/x86_64-linux-gnu/libkeyutils.so.1.9 size=22600 mode=100644 sha256=ad20
RESULT: clean (0 findings)'
MAPS_OK='RESULT: clean (0 unowned executable mappings)'
IM_OK='RESULT: clean (212 processes read)'

# mk NAME C2 DEEP SOCKETS MAPS IMPLANT [DAILY]: write a canned sweep file (section texts; "-" = section with no output)
mk() {
  local f=$W/$1.txt s
  : > "$f"
  echo "### ebury_check2.py" >> "$f"; [ "$2" = - ] || printf '%s\n' "$2" >> "$f"
  echo "### ebury_deep.py" >> "$f";   [ "$3" = - ] || printf '%s\n' "$3" >> "$f"
  echo "### sockets.py" >> "$f";      [ "$4" = - ] || printf '%s\n' "$4" >> "$f"
  echo "### ebury_maps.py" >> "$f";   [ "$5" = - ] || printf '%s\n' "$5" >> "$f"
  echo "### implant_maps.py" >> "$f"; [ "$6" = - ] || printf '%s\n' "$6" >> "$f"
  echo "### daily" >> "$f";           [ "${7:--}" = - ] || printf '%s\n' "$7" >> "$f"
  echo "$f"
}
# expect NAME FILE WANT_PREFIX [MUST_CONTAIN...]: SV_VERDICT starts with WANT_PREFIX and contains every MUST_CONTAIN
expect() {
  local name=$1 f=$2 want=$3 bad=""; shift 3
  sweep_verdict "$f"
  case "$SV_VERDICT" in "$want"*) ;; *) bad="starts with '${SV_VERDICT%%(*}' not '$want'";; esac
  for m in "$@"; do case "$SV_VERDICT" in *"$m"*) ;; *) bad="$bad; lacks '$m'";; esac; done
  if [ -z "$bad" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $name: $bad  [verdict: $SV_VERDICT]"; fi
}
nexpect() {   # nexpect NAME FILE TEXT: SV_VERDICT must not contain TEXT
  sweep_verdict "$2"
  case "$SV_VERDICT" in *"$3"*) FAIL=$((FAIL+1)); echo "FAIL $1: verdict contains '$3' [$SV_VERDICT]";; *) PASS=$((PASS+1));; esac
}

# --- clean and the classic infected signals
expect clean "$(mk clean "$C2_OK" "$DEEP_OK" - "$MAPS_OK" "$IM_OK")" clean
expect check2-suspicious "$(mk c2 'HIDDEN FILE /usr/lib64/libkeyutils.so.1.3.2 size=64600
RESULT: SUSPICIOUS (arch=x86_64 py=2.7.5 up)' "$DEEP_OK" - "$MAPS_OK" "$IM_OK")" 'INFECTED(' check2
expect ioc-socket "$(mk so "$C2_OK" "$DEEP_OK" '@tmp-AXavD9MZ6M @event-0YsOG9WSOE' "$MAPS_OK" "$IM_OK")" 'INFECTED(' sockets
expect udev-socket "$(mk udev "$C2_OK" "$DEEP_OK" '@UDEV-abc123XY' "$MAPS_OK" "$IM_OK")" 'INFECTED(' sockets
expect implant-mapped "$(mk im "$C2_OK" "$DEEP_OK" - "$MAPS_OK" 'MAPPED pid=812 comm=sshd cgroup=/system.slice/ssh.service libs=/usr/lib64/libkeyutils.so.1.3.2 (deleted)
RESULT: MAPPED 1 (300 processes read)')" 'INFECTED(' implant_maps

# --- finding 12: ebury_deep on-disk evidence is INFECTED even when nothing is hidden or mapped
for l in '!! setuid/setgid bit on /usr/lib64/libkeyutils.so.1.3.2' \
         '!! Ebury-style extra library file /usr/lib64/libkeyutils.so.1.3.2' \
         '!! 64600-byte keyutils file /lib64/libkeyutils.so.1.5 (size of the implant elsewhere)' \
         '!! 64600-byte keyutils file /lib64/libkeyutils.so.1.7 (size of a known implant build: Ebury 1.8.4a)' \
         '!! 67480-byte keyutils file /usr/lib64/libkeyutils.so.1.10.2 (size of a known implant build: Ebury 1.8.5)' \
         '!! HIDDEN FILE /usr/lib64/libkeyutils.so.1.3.2 size=64600 ctime=2020-01-01 10:00:00 UTC' \
         '!! HIDDEN PID 4242 comm=sshd exe=/usr/sbin/sshd' \
         '!! socket hidden from libc: 0000000000000000: 00000002 00000000 00010000 0001 01 12345 @tmp-AXavD9MZ6M' \
         '!! process maps Ebury-style /usr/lib64/libkeyutils.so.1.3.2 (deleted)' \
         '!! known trojan libkeyutils /usr/local/lib/libkeyutils.so.1.5 sha256=995096036f10b3be (trojan libkeyutils.so.1.5)' \
         '!! keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8'; do
  expect "deep-infected: ${l:3:30}" "$(mk deep "$C2_OK" "$l
RESULT: SUSPICIOUS (1 findings)" - "$MAPS_OK" "$IM_OK")" 'INFECTED(' deep
done
# 03.12: check2 has no RESULT (timeout/crash) and only ebury_deep sees the known trojan -> INFECTED(deep), not review
f=$(mk deeptroj 'Traceback (most recent call last):' '!! known trojan libkeyutils /usr/local/lib/libkeyutils.so.1.5 sha256=995096036f10b3be (trojan)
RESULT: SUSPICIOUS (1 findings)' - "$MAPS_OK" "$IM_OK")
expect deep-trojan-check2-no-result "$f" 'INFECTED(deep)' 'INCOMPLETE(check2)'
nexpect deep-trojan-not-review "$f" 'review(deep)'
expect deep-hwcap-check2-no-result "$(mk deephw - '!! keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8
RESULT: SUSPICIOUS (1 findings)' - "$MAPS_OK" "$IM_OK")" 'INFECTED(deep)' 'INCOMPLETE(check2)'
# 03.12: the deep walk stopped at its budget -> partial(deep), never clean; with a finding both show
f=$(mk deepwalk "$C2_OK" 'WALK dirs=40000 hidden=0
INFO WALK truncated at /home/u512/public_html after 40000 dirs (budget 40000): the raw-vs-libc walk did not cover the rest of that root
RESULT: clean-partial (0 findings; walk truncated)' - "$MAPS_OK" "$IM_OK")
expect deep-walk-truncated "$f" 'partial(deep)'
nexpect deep-walk-truncated-not-clean "$f" clean
nexpect deep-walk-truncated-not-review "$f" review
expect deep-walk-truncated-with-finding "$(mk deepwalk2 "$C2_OK" 'INFO WALK truncated at /home/u9 after 40000 dirs (budget 40000)
!! HIDDEN FILE /dev/shm/.x size=1 ctime=2026-11-01 10:00:00 UTC
RESULT: SUSPICIOUS (1 findings; walk truncated)' - "$MAPS_OK" "$IM_OK")" 'INFECTED(deep)' 'partial(deep)'
# a timeout after the library scan: evidence printed, no RESULT -> still INFECTED (and INCOMPLETE)
expect deep-evidence-no-result "$(mk deepto "$C2_OK" '!! Ebury-style extra library file /usr/lib64/libkeyutils.so.1.3.2' - "$MAPS_OK" "$IM_OK")" 'INFECTED(' deep 'INCOMPLETE(deep)'
# carriers and stale caches are review items, never INFECTED and never clean
for l in '!! LD_PRELOAD/LD_AUDIT in env: 1 init LD_PRELOAD=libkeyutils.so.1' \
         '!! ld.so.cache references /usr/lib64/libkeyutils.so.1.3.2' \
         '!! dpkg md5 MISMATCH pkg=openssh-server file=/usr/sbin/sshd ctime=2020-01-01' \
         '!! module in /sys/module but not /proc/modules: foo' \
         "!! /etc/ld.so.preload exists (raw): b'/usr/lib/libjemalloc.so'"; do
  f=$(mk deeprev "$C2_OK" "$l
RESULT: SUSPICIOUS (1 findings)" - "$MAPS_OK" "$IM_OK")
  expect "deep-review: ${l:3:30}" "$f" 'review(' deep
  nexpect "deep-review-not-infected: ${l:3:30}" "$f" INFECTED
done
# both kinds at once: INFECTED and the review item are both shown (caught a grep -vq portability bug on macOS)
expect deep-mixed "$(mk deepmix "$C2_OK" '!! LD_PRELOAD/LD_AUDIT in env: 1 init LD_PRELOAD=libkeyutils.so.1
!! Ebury-style extra library file /usr/lib64/libkeyutils.so.1.3.2
RESULT: SUSPICIOUS (2 findings)' - "$MAPS_OK" "$IM_OK")" 'INFECTED(deep)' 'review(deep)'
expect deep-mixed-rev-order "$(mk deepmix2 "$C2_OK" '!! Ebury-style extra library file /usr/lib64/libkeyutils.so.1.3.2
!! ld.so.cache references /usr/lib64/libkeyutils.so.1.3.2
RESULT: SUSPICIOUS (2 findings)' - "$MAPS_OK" "$IM_OK")" 'INFECTED(deep)' 'review(deep)'
expect deep-skipped "$(mk deepskip "$C2_OK" 'RESULT: SKIPPED arch aarch64' - "$MAPS_OK" "$IM_OK")" 'not-checked(deep)'
expect deep-no-result "$(mk deepnone "$C2_OK" - - "$MAPS_OK" "$IM_OK")" 'INCOMPLETE(deep)'
expect deep-suspicious-no-bang "$(mk deepodd "$C2_OK" 'RESULT: SUSPICIOUS (1 findings)' - "$MAPS_OK" "$IM_OK")" 'review(deep)'

# --- finding 18: ebury_maps FLAG classes
expect maps-marker "$(mk mm "$C2_OK" "$DEEP_OK" - 'FLAG DELETED packaged file still mapped carries an Ebury marker (@tmp-): /usr/sbin/sshd (first pid 900 sshd)
RESULT: SUSPICIOUS (1 unowned executable mappings)' "$IM_OK")" 'INFECTED(' maps:marker
expect maps-marker-outside "$(mk mm2 "$C2_OK" "$DEEP_OK" - 'FLAG DELETED executable mapping outside the system dirs carries an Ebury marker (libkeystats): /opt/x/lib.so (first pid 9 x)
RESULT: SUSPICIOUS (1 unowned executable mappings)' "$IM_OK")" 'INFECTED(' maps:marker
f=$(mk mk "$C2_OK" "$DEEP_OK" - 'FLAG DELETED /usr/lib64/libkeyutils.so.1.5 at a packaged path differs from the installed file: an update not followed by restarts, or a trojan that a reinstall replaced keeps running - restart the holders and check again (first pid 812 sshd)
RESULT: SUSPICIOUS (1 unowned executable mappings)' "$IM_OK")
expect maps-keyutils-suspect "$f" 'SUSPECT(maps:keyutils)'
nexpect maps-keyutils-not-clean "$f" clean
expect maps-keystats-suspect "$(mk mks "$C2_OK" "$DEEP_OK" - 'FLAG PRESENT executable mapping not owned by any package: /usr/lib64/libkeystats.so (first pid 1 systemd)
RESULT: SUSPICIOUS (1 unowned executable mappings)' "$IM_OK")" 'SUSPECT(maps:keyutils)'
expect maps-llz5-plus-implant "$(mk mkl "$C2_OK" "$DEEP_OK" - 'FLAG PRESENT executable mapping not owned by any package: /usr/lib64/libllz564.so (first pid 1 systemd)
RESULT: SUSPICIOUS (1 unowned executable mappings)' 'MAPPED pid=1 comm=systemd cgroup=/ libs=/usr/lib64/libllz564.so
RESULT: MAPPED 1 (99 processes read)')" 'INFECTED(implant_maps)' 'SUSPECT(maps:keyutils)'
f=$(mk mo "$C2_OK" "$DEEP_OK" - 'FLAG PRESENT executable mapping not owned by any package: /usr/local/lsws/bin/lshttpd (first pid 77 lshttpd)
RESULT: SUSPICIOUS (1 unowned executable mappings)' "$IM_OK")
expect maps-other-review "$f" 'review(maps)'
nexpect maps-other-not-clean "$f" clean
nexpect maps-other-not-suspect "$f" SUSPECT
expect maps-mixed "$(mk mx "$C2_OK" "$DEEP_OK" - 'FLAG DELETED /usr/lib64/libkeyutils.so.1.5 at a packaged path differs from the installed file (first pid 812 sshd)
FLAG PRESENT executable mapping not owned by any package: /opt/vendor/bin/x (first pid 5 x)
RESULT: SUSPICIOUS (2 unowned executable mappings)' "$IM_OK")" 'SUSPECT(maps:keyutils)' 'review(maps)'
expect maps-notes-only "$(mk mn "$C2_OK" "$DEEP_OK" - 'NOTE deleted /usr/lib64/libssl.so.1.1 is identical to the installed file (pid 1 x)
RESULT: clean (0 unowned executable mappings)' "$IM_OK")" clean
f=$(mk mp "$C2_OK" "$DEEP_OK" - 'NOTE no package database (rpm -qal): only the memfd, anonymous-ELF and temp-dir checks ran
RESULT: clean-partial (no package database)' "$IM_OK")
expect maps-clean-partial "$f" 'partial(maps)'
nexpect maps-clean-partial-not-clean "$f" clean
expect maps-skipped "$(mk ms "$C2_OK" "$DEEP_OK" - 'RESULT: SKIPPED arch' "$IM_OK")" 'not-checked(maps)'

# --- failures are never clean
expect no-python "$(mk np 'bash: python: command not found' 'bash: python: command not found' 'bash: python: command not found' 'bash: python: command not found' 'bash: python: command not found')" 'INCOMPLETE(' check2 deep sockets maps implant_maps
expect sockets-error "$(mk se "$C2_OK" "$DEEP_OK" 'cannot open /proc/net/unix' "$MAPS_OK" "$IM_OK")" 'INCOMPLETE(sockets)'
expect check2-skipped "$(mk c2s 'RESULT: SKIPPED unsupported arch ppc64le' "$DEEP_OK" - "$MAPS_OK" "$IM_OK")" 'not-checked(check2)'
expect order "$(mk ord 'RESULT: SUSPICIOUS (x)' 'RESULT: SKIPPED arch aarch64' - 'FLAG PRESENT executable mapping in a directory that never holds code: /etc/x (first pid 1 x)
RESULT: SUSPICIOUS (1)' -)" 'INFECTED(check2)' 'INCOMPLETE(implant_maps)' 'not-checked(deep)' 'review(maps)'

# --- finding 22: daily-check columns
LOCAL_SHAS='aaa ebury_check2.py
bbb ebury_deep.py
ccc ebury_maps.py
ddd sockets.py
eee implant_maps.py
fff ebury-daily-check'
LOCAL_TOOL_SHA=ttt
SWEEP_OLD=2026-11-30
SHAS_OK='detdir yes
sha aaa /usr/local/lib/ebury-check/ebury_check2.py
sha bbb /usr/local/lib/ebury-check/ebury_deep.py
sha ccc /usr/local/lib/ebury-check/ebury_maps.py
sha ddd /usr/local/lib/ebury-check/sockets.py
sha eee /usr/local/lib/ebury-check/implant_maps.py
sha fff /usr/local/sbin/ebury-daily-check'
dexpect() {   # dexpect NAME FILE DAILY LAST DET TOOL
  sweep_daily "$2"
  if [ "$SD_DAILY|$SD_LAST|$SD_DET|$SD_TOOL" = "$3|$4|$5|$6" ]; then PASS=$((PASS+1))
  else FAIL=$((FAIL+1)); echo "FAIL $1: got '$SD_DAILY|$SD_LAST|$SD_DET|$SD_TOOL' want '$3|$4|$5|$6'"; fi
}
dexpect daily-ok "$(mk d1 - - - - - "timer enabled active
last 2026-12-01 ebury_check2:clean ebury_deep:clean ebury_maps:clean implant_maps:clean sockets:none
alert yes
$SHAS_OK
sha ttt /root/ebury-cure/ebury_live_cure_v2.py")" enabled '2026-12-01 clean' ok ok
dexpect daily-off-stale "$(mk d2 - - - - - "timer disabled inactive
last 2026-11-20 ebury_check2:clean ebury_deep:clean ebury_maps:SUSPICIOUS implant_maps:clean sockets:none
detdir yes
sha aaa /usr/local/lib/ebury-check/ebury_check2.py
sha bbb /usr/local/lib/ebury-check/ebury_deep.py
sha OLD /usr/local/lib/ebury-check/ebury_maps.py
sha ddd /usr/local/lib/ebury-check/sockets.py
sha none /usr/local/lib/ebury-check/implant_maps.py
sha OLD /usr/local/sbin/ebury-daily-check
sha xxx /root/ebury-cure/ebury_live_cure_v2.py")" 'OFF(disabled/inactive)' '2026-11-20 DIRTY(OLD)' 'STALE(maps,implant_maps,wrapper)' STALE
dexpect daily-none "$(mk d3 - - - - - "timer absent unknown
last none
detdir no
sha none /usr/local/lib/ebury-check/ebury_check2.py
sha none /root/ebury-cure/ebury_live_cure_v2.py")" none none none none
dexpect daily-skip-socket "$(mk d4 - - - - - "timer enabled active
last 2026-12-02 ebury_check2:clean ebury_deep:SKIPPED ebury_maps:clean implant_maps:clean sockets:@tmp-AXavD9MZ6M
$SHAS_OK")" enabled '2026-12-02 DIRTY' ok none
dexpect daily-skip "$(mk d5 - - - - - "timer enabled active
last 2026-12-02 ebury_check2:clean ebury_deep:SKIPPED ebury_maps:clean implant_maps:clean sockets:none
$SHAS_OK")" enabled '2026-12-02 partial' ok none
dexpect daily-clean-partial "$(mk d7 - - - - - "timer enabled active
last 2026-12-02 ebury_check2:clean ebury_deep:clean ebury_maps:clean-partial implant_maps:clean sockets:none
$SHAS_OK")" enabled '2026-12-02 partial' ok none
dexpect daily-partial-and-dirty "$(mk d8 - - - - - "timer enabled active
last 2026-12-02 ebury_check2:SUSPICIOUS ebury_deep:clean ebury_maps:clean-partial implant_maps:clean sockets:none
$SHAS_OK")" enabled '2026-12-02 DIRTY' ok none
dexpect daily-missing-section "$(mk d6 - - - - -)" none none none none

# 2.0.9: the alert column (SD_ALCOL), only for an enabled timer. 'alert hardcoded' = no alert.conf, but the installed
# wrapper has a URL in its code (an old install: it alerts there); before 2.0.9 that host showed alert=NONE.
aexpect() {   # aexpect NAME FILE WANT
  sweep_daily "$2"
  if [ "$SD_ALCOL" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: got '$SD_ALCOL' want '$3'"; fi
}
aexpect alert-yes "$(mk a1 - - - - - "timer enabled active
alert yes
$SHAS_OK")" ''
aexpect alert-hardcoded "$(mk a2 - - - - - "timer enabled active
alert hardcoded
$SHAS_OK")" ' alert=HARD-CODED'
aexpect alert-none "$(mk a3 - - - - - "timer enabled active
alert no
$SHAS_OK")" ' alert=NONE'
aexpect alert-missing-line "$(mk a4 - - - - - "timer enabled active
$SHAS_OK")" ' alert=NONE'
aexpect alert-timer-off "$(mk a5 - - - - - "timer disabled inactive
alert hardcoded
$SHAS_OK")" ''
aexpect alert-not-installed "$(mk a6 - - - - - "timer absent unknown
alert no
detdir no")" ''
# the daily section's alert probe itself, run here on fake files: it must tell the three cases apart
probe() {   # probe CONF WRAPPER: the 'alert ...' line of sweep.sh's DAILY_SH for these two files
  local d=$W/probe c
  rm -rf "$d"; mkdir -p "$d"; printf '%s' "$1" > "$d/alert.conf"; printf '%s' "$2" > "$d/wrapper"
  c=$(printf '%s\n' "$DAILY_PROBE" | sed "s|/etc/ebury-check/alert.conf|$d/alert.conf|g; s|/usr/local/sbin/ebury-daily-check|$d/wrapper|g")
  sh -c "$c"
}
DAILY_PROBE=$(printf '%s\n' "${DAILY_SH:-}" | grep '^if \[ -r /etc/ebury-check/alert.conf \]')
[ -n "$DAILY_PROBE" ] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "FAIL alert-probe: the alert line of DAILY_SH was not found in sweep.sh"; }
pexpect() { local got; got=$(probe "$2" "$3"); if [ "$got" = "$4" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL $1: got '$got' want '$4'"; fi; }
pexpect probe-conf 'ALERT_URL=https://push.example/t
' '#!/bin/sh
' 'alert yes'
pexpect probe-hardcoded '' '#!/bin/sh
# ALERT_URL=https://push.example/in-a-comment
curl -fsS -d x https://push.example/topic-in-code
' 'alert hardcoded'
pexpect probe-current-wrapper '' "$(cat "$HERE/../detectors/ebury-daily-check")" 'alert no'
pexpect probe-comment-only '# ALERT_URL=https://push.example/t
' '#!/bin/sh
' 'alert no'

echo "test_sweep_verdict: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
