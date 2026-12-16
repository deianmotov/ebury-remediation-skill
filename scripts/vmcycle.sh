#!/bin/bash
# vmcycle.sh DOMAIN [DOMAIN...]  -- give each libvirt VM a new qemu process without a guest reboot:
#   virsh managedsave --bypass-cache --running  ->  virsh start --bypass-cache
# One VM at a time. Stops at the first VM that is not perfect (exit != 0) so a human looks before the next one.
# Run it from PID 1 so a dropped SSH session can never leave a VM saved and not started:
#   systemd-run --unit=eb-vmcycle --service-type=oneshot /bin/bash /root/ebury-cure/vmcycle.sh kvmA kvmB ...
# Progress: /root/ebury-cure/vmcycle/run.log (one RESULT line per VM). Touch /root/ebury-cure/vmcycle/STOP to stop
# cleanly before the next VM.
# PREWARM_ONLY=1: only the prefault step for each VM (no save, no pause).
# Exit codes per VM: 0 OK, 1 precondition failed (VM untouched), 3 save failed (VM left running),
#   2 restore failed -> cold boot done (RAM state lost), 4 VM not running at the end (needs a human NOW),
#   5 new qemu still not clean, 6 warnings only (VM running and clean, something to look at).
set -u
D=/root/ebury-cure/vmcycle; mkdir -p "$D"; LOG="$D/run.log"
MARGIN_MB=${MARGIN_MB:-8192}           # keep this much free on the save filesystem after the image is written
SAVE=/var/lib/libvirt/qemu/save
exec 9>"$D/.lock"; flock -n 9 || { echo "another vmcycle is running" >&2; exit 9; }
now() { date +%s.%N; }
el() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.1f", b-a}'; }
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
qpid() { cat "/var/run/libvirt/qemu/$1.pid" 2>/dev/null; }
state() { virsh -q domstate "$1" 2>/dev/null | head -1; }
# implant check for one qemu pid: prints nothing when clean
dirty() {
  local p=$1
  [ -r "/proc/$p/maps" ] || { echo "no-maps"; return; }
  awk '$6 ~ /keystats|llz564|quarantine|libkeyutils\.so\.1\.[0-9]+\.2$|ebury/ {print "maps:" $6} $0 ~ /\(deleted\)/ && $6 ~ /\.so/ {print "deleted:" $6}' "/proc/$p/maps" | sort -u
  tr '\0' '\n' < "/proc/$p/environ" 2>/dev/null | grep -a '^LD_PRELOAD' | sed 's/^/env:/'
  # every libkeyutils mapping must be the inode that is on disk now
  awk '$6 ~ /libkeyutils/ {print $5, $6}' "/proc/$p/maps" | sort -u | while read -r ino path; do
    [ "$(stat -Lc %i "$path" 2>/dev/null)" = "$ino" ] || echo "stale-inode:$path:$ino"
  done
}
guesttx() {  # packets the GUEST sent (libvirt reports tap counters from the guest's side: tx = guest -> host).
  # Do NOT use rx+tx: bridge broadcast reaches every tap (~5 KB/s), so a silent guest still shows traffic.
  # A new qemu gets a new tap, so after a restore the count starts at 0; qemu itself sends 5 announce frames.
  local X=$1 t=0 n
  for i in $(virsh domiflist "$X" 2>/dev/null | awk 'NR>2 && $1!="" {print $1}'); do
    n=$(virsh domifstat "$X" "$i" 2>/dev/null | awk '$2=="tx_packets"{print $3}'); t=$((t+${n:-0}))
  done; echo $t
}
prefault() {  # pull swapped-out guest pages back into RAM while the VM still runs (the save pauses the guest, and
  # random swap-in on these nodes runs at ~2 MB/s, i.e. ~50 s of pause per 100 MB swapped). Reads the guest RAM mapping
  # through /proc/PID/mem into /dev/null: nothing is kept; untouched pages map the zero page and use no memory.
  local p=$1 sw t0
  sw=$(awk '/^VmSwap/{print int($2/1024)}' "/proc/$p/status")
  [ "${sw:-0}" -ge "${PREFAULT_MB:-32}" ] || return 0
  t0=$(now)
  awk '$2 ~ /^rw/ && ($6=="" || $6=="[heap]") {print $1}' "/proc/$p/maps" |
  while IFS=- read -r a b; do
    st=$((16#$a)); sz=$(( 16#$b - 16#$a )); [ "$sz" -ge 1048576 ] || continue   # bash hex math: mawk has no strtonum
    ionice -c2 -n7 timeout "${PREFAULT_TIMEOUT:-1800}" dd if="/proc/$p/mem" of=/dev/null bs=4M iflag=skip_bytes,count_bytes skip="$st" count="$sz" 2>/dev/null
  done
  log "  prefault: swap ${sw}M -> $(awk '/^VmSwap/{print int($2/1024)}' "/proc/$p/status")M in $(el "$t0" "$(now)") s (VM running)"
}
one() {
  local X=$1 warn=""
  [ -e "$D/STOP" ] && { log "STOP file present, not touching $X"; return 8; }
  # ---- preconditions (VM untouched if any fails)
  [ "$(state "$X")" = running ] || { log "RESULT $X PRECOND state=$(state "$X")"; return 1; }
  virsh dominfo "$X" | grep -q '^Persistent: *yes' || { log "RESULT $X PRECOND not persistent"; return 1; }
  [ -e "$SAVE/$X.save" ] && { log "RESULT $X PRECOND a managed-save image already exists"; return 1; }
  local memkb freemb old oldstart vnc ifs b0 b1
  memkb=$(virsh dominfo "$X" | awk '/^Used memory/{print $3}')
  freemb=$(df -Pm "$SAVE" | awk 'NR==2{print $4}')
  [ $((freemb - memkb/1024)) -ge "$MARGIN_MB" ] || { log "RESULT $X PRECOND free ${freemb}M - ram $((memkb/1024))M < margin ${MARGIN_MB}M"; return 1; }
  old=$(qpid "$X"); oldstart=$(ps -o lstart= -p "$old" 2>/dev/null)
  vnc=$(virsh vncdisplay "$X" 2>/dev/null); ifs=$(virsh domiflist "$X" | awk 'NR>2 && $1!="" {print $1}' | tr '\n' ' ')
  prefault "$old"
  b0=$(guesttx "$X"); sleep 10; b1=$(guesttx "$X"); local pretx=$((b1-b0))
  log "BEGIN $X ram=$((memkb/1024))M old_pid=$old started='$oldstart' old_dirty=[$(dirty "$old" | grep -v '^deleted:' | tr '\n' ' ')+$(dirty "$old" | grep -c '^deleted:') deleted] vnc=$vnc ifs=[$ifs] guest_tx10s=${pretx}pkts free=${freemb}M swap_now=$(awk '/^VmSwap/{print int($2/1024)}' "/proc/$old/status")M"
  # ---- save
  local t0 t1 t2 rc
  t0=$(now)
  virsh managedsave --bypass-cache --running "$X" >>"$LOG" 2>&1; rc=$?
  t1=$(now)
  if [ $rc -ne 0 ]; then
    local s; s=$(state "$X")
    [ "$s" = paused ] && virsh resume "$X" >>"$LOG" 2>&1
    if [ "$s" = "shut off" ] && [ ! -e "$SAVE/$X.save" ]; then virsh start "$X" >>"$LOG" 2>&1; fi
    log "RESULT $X SAVE-FAILED rc=$rc state_after=$(state "$X")"; return 3
  fi
  log "  saved in $(el "$t0" "$t1") s, image $(du -m "$SAVE/$X.save" 2>/dev/null | cut -f1)M"
  # ---- restore (2 tries), then cold boot as the last resort
  local tries=0 cold=0
  until virsh start --bypass-cache "$X" >>"$LOG" 2>&1; do
    tries=$((tries+1)); log "  restore attempt $tries failed"
    if [ $tries -ge 2 ]; then
      mkdir -p "$D/failed"; cp -a "/var/log/libvirt/qemu/$X.log" "$D/failed/$X.qemu.log" 2>/dev/null
      virsh managedsave-remove "$X" >>"$LOG" 2>&1; virsh start "$X" >>"$LOG" 2>&1; cold=1; break
    fi
    sleep 10
  done
  t2=$(now)
  sleep 3
  local s new reason
  s=$(state "$X"); new=$(qpid "$X"); reason=$(virsh -q domstate --reason "$X" 2>/dev/null)
  if [ "$s" != running ]; then log "RESULT $X NOT-RUNNING state=$s cold=$cold  <<< NEEDS A HUMAN"; return 4; fi
  local nd; nd=$(dirty "$new" | tr '\n' ' ')
  [ -e "$SAVE/$X.save" ] && warn="$warn save-image-left"
  [ "$(virsh vncdisplay "$X" 2>/dev/null)" = "$vnc" ] || warn="$warn vnc-changed"
  [ "$(virsh domiflist "$X" | awk 'NR>2 && $1!="" {print $1}' | tr '\n' ' ')" = "$ifs" ] || warn="$warn ifs-changed"
  local gt=0 w
  for w in 1 2 3 4 5 6 7 8 9; do gt=$(guesttx "$X"); [ "$gt" -gt 5 ] && break; sleep 5; done
  if [ "$gt" -le 5 ]; then
    if [ "$pretx" -eq 0 ]; then warn="$warn guest-silent-45s(was-silent-before)"; else warn="$warn GUEST-SILENT-45s(sent-before)"; fi
  fi
  [ "$new" = "$old" ] && nd="$nd same-pid"
  if [ $cold = 1 ]; then log "RESULT $X COLD-BOOT pause=$(el "$t0" "$t2")s new_pid=$new dirty=[$nd] warn=[$warn]"; return 2; fi
  if [ -n "$nd" ]; then log "RESULT $X STILL-DIRTY new_pid=$new dirty=[$nd]"; return 5; fi
  if [ -n "$warn" ]; then log "RESULT $X OK-WARN pause=$(el "$t0" "$t2")s save=$(el "$t0" "$t1")s restore=$(el "$t1" "$t2")s new_pid=$new reason='$reason' guest_tx=${gt}pkts warn=[$warn]"; return 6; fi
  log "RESULT $X OK pause=$(el "$t0" "$t2")s save=$(el "$t0" "$t1")s restore=$(el "$t1" "$t2")s new_pid=$new reason='$reason' guest_tx=${gt}pkts"
  return 0
}
if [ "${PREWARM_ONLY:-0}" = 1 ]; then   # non-disruptive: only pull swapped guest pages back in, VMs keep running
  for X in "$@"; do [ -e "$D/STOP" ] && break; p=$(qpid "$X"); [ -n "$p" ] && { log "PREWARM $X"; prefault "$p"; }; done
  log "PREWARM done"; exit 0
fi
for X in "$@"; do
  one "$X"; rc=$?
  if [ $rc -eq 6 ] && [ "${CONTINUE_ON_WARN:-0}" = 1 ]; then continue; fi
  if [ $rc -ne 0 ]; then log "BATCH stopped at $X rc=$rc"; exit $rc; fi
done
log "BATCH done: $*"
