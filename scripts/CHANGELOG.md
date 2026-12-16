# ebury_live_cure_v2.py: changes of 29.11.2026 (VERSION 2.0.1)

Earlier today's patches were A (`--allow-init-helper`), B (skip young pre-auth sshd pairs) and C (ignore setproctitle
NUL padding). Two reviews followed. Everything below is in `ebury_live_cure_v2.py`. The regression tests are in the
offline harness `scripts/tests/test_live_cure_v2.py`, which reports ALL PASSED.

## Changed

### ssh-unit residents (`ssh_residents()` and new helpers)
- **B is replaced by an exact-shape test.** It used to skip any young process with a pre-auth title and no
  descendant whose comm is a shell. Now a process is skipped only when it has one of these shapes:
  - `preauth_pair()`, an unauthenticated connection:
    - the monitor is an sshd binary (both comm and `/proc/PID/exe`) titled `[accepted]`, `[rexeced]` or
      `<user> [priv]`;
    - its parent is an sshd of the same unit, or PID 1 (orphaned by a restart);
    - it has at most 2 live direct children, both sshd binaries: one `[net]`/sshd-auth child that does not run as
      uid 0, and optionally the monitor's PAM keyboard-interactive fork, which carries the same title;
    - no `HISTFILE` in any of them.
  - `preauth_leaf()`, an sshd binary that has not forked yet: a pre-auth title, the raw argv right after the
    re-exec (`/usr/sbin/sshd -D -R`), or the same title as its parent (the listener fork).
- **Reported again (B hid them):** young tunnel and forward-only sessions (`alice [priv]` + `alice@notty`, a single
  `sshd: root` leaf), non-shell commands with `HISTFILE=/dev/null`, and processes with forged titles or a non-sshd exe.
- **LoginGraceTime cap.** The pre-auth window is now `min(LoginGraceTime, 600 s) + 10 s` (`PREAUTH_CAP_S`,
  `PREAUTH_SLACK_S`).
  - A root attacker can write `LoginGraceTime 0` (taken as 3600 s) or `2w` into sshd_config, and that no longer
    widens the blind spot.
  - When the configured value is longer than the cap, an info line says so.
  - The 10 s slack removes the false positive for a pair aged 120.5 s.
- **Scan race.** A resident that exited or was replaced (PID reused) after the process scan is skipped. The skip
  compares starttime with `still_same()`, which also treats a zombie as gone. Children that exited are ignored in the
  pair test. The cmdline is read once (`cmd0`).
- **C uses `sshd_family()`.** The NUL-run exemption now needs comm AND exe to be sshd/sshd-session/sshd-auth in a
  system directory, or in the directory of `--sshd-path`. A fake "sshd" keeps the marker.
- **The listener rule is new** (an older bug, not from A/B/C). It used to treat any ppid-1 process with comm `sshd`
  as the listener, which hid every session that outlived the R4 `systemctl restart` (KillMode=process).
  - `listener_shaped()` requires all of these:
    - comm `sshd`, ppid 1 and an exe named `sshd`;
    - a listener title (`sshd: /usr/sbin/sshd -D [listener] ...` or `/usr/sbin/sshd -D`), and not a `-R` child;
    - no client TCP socket in `/proc/PID/net/tcp{,6}` (`tcp_peer_socket()`). Because of the accept race, a client
      socket is re-checked once after 0.2 s.
  - Any other ppid-1 sshd becomes a resident with a weak marker. For such a process, only descendants in the same
    unit are examined, so a listener that is misjudged by accident cannot pull the session scopes into a hard
    finding.
  - More than one listener-shaped sshd (each older than 10 s) in a unit reports all of them, without descendants. This
    targets a possible disguised daemon.
- `PREAUTH_RE` accepts `[rexeced]`. The duplicate `SSHD_COMMS` is removed and `SSH_COMMS` is used instead.

### Other mount namespaces (`ns_views()`)
- Only a regular file is reported as an "implant copy". On an Ubuntu 24.04 cPanel host, fwupd (which has its own mount
  namespace) showed the quarantined implant as `/` once it was renamed out of the `/usr` bind mount. The tool reported
  the namespace root directory as a copy, a hard finding that no baseline could cover. That mapping is still a MAPPED
  soft line.

### Kill plan, A (`kill_candidates()`, `print_kill_plan()`, `parse_args()`)
- **Which processes the exemption covers:**
  - it now also applies to `helper-child`, the helper's implant-mapping worker;
  - it never applies when ppid is 2;
  - it is never AUTO.
- **Without `--allow-init-helper`:**
  - the row reads `protected (init; after review: --allow-init-helper --kill-only PID:START)`;
  - the dry run prints the full `--kill-helpers --allow-init-helper --kill-only ...` set;
  - once the flag is given, the suggested set includes the unprotected init.scope rows.
- **Argument check:** `--allow-init-helper` without `--kill-only` is now an argument error.
- **Unchanged:** PID 1, self and ancestors stay protected, and a PID 1 that maps the implant is still a global
  refusal.
- **Reason text:** an empty marker list now reads "no shell, no marker" instead of "long-lived, no shell".

## Tests added (harness)
- **`test_ssh_residents`:**
  - these are not residents: the bot pairs seen on an Ubuntu 24.04 cPanel host, the kbdint triple, sshd-session +
    sshd-auth, the rexec, `[rexeced]` and listener-fork leaves, a pair at 125 s, an orphaned pre-auth pair and
    `sshd -t`. No "LD_PRELOAD scrubbed" text appears for them;
  - NUL padding: an old pair is reported without a NUL-run marker, while an sshd whose argv was not rewritten and a
    fake-exe "sshd" keep the marker;
  - a young root shell, a forged `[priv]` title with a HISTFILE child and a renamed shell are BACKDOOR-CANDIDATEs (a
    hard finding in `--verify`);
  - old and young tunnels or forwards, forged titles and fake pre-auth pairs are residents;
  - the LoginGraceTime cases: `0` and `2w` are capped, `5m` is honoured;
  - UsePAM no; the scan race;
  - the listener cases: an orphan after a restart, a listener-titled process with a client connection, a second
    listener, and a client socket seen once on the real listener.
- **`test_init_helper`:**
  - the dry-run hint;
  - without the flag, refused before any change;
  - the flag without `--kill-only` is a SystemExit;
  - the flag with one token kills only 599, not 600, not the AUTO helper 751 and not PID 1;
  - both tokens kill 599 and 600;
  - PID 1 is never signalled, even when it is infected and its token is listed.
- **`test_ns_root_path`:** the fwupd `/` case.
- Run against the version before these changes, at least 14 of the new checks fail. The run then stops, because
  that version has no `tcp_peer_socket()`.

## Rejected or not done, and why
- **LoginGraceTime above 600 s as a review item** (review 2): reported as info only. The cap already removes the
  blind spot, and a soft review item would make `--verify` SUSPICIOUS on hosts that set it legitimately.
- **Parent check that requires the listener** (review 2): relaxed to "the listener, or PID 1". Otherwise every bot
  pair orphaned by the R4 restart would be a false positive in the verify run that follows the restart.
- **`ORPHAN_SESSION_RE` title test only** (review 2): replaced by the positive listener test (title + exe + no client
  TCP) plus the second-listener check. A title is forgeable either way.
- **Also requiring the resolved dev:ino to equal the maps line in `ns_views()`:** not done. On overlayfs, stat returns
  the overlay st_dev, which would hide real container copies.
- **Putting the children of a backdoor-candidate into the suggested set:** not done. Killing only the monitor now
  leaves an orphan, and the next run reports that orphan.
- **Skipped pre-auth processes get no kill token:** this is inherent. A token for something that is not a candidate
  is still refused without any change.
- **The `[preauth]` alternative in `PREAUTH_RE`** (it is a log suffix, not a title): kept, because it does no harm.
- **The speculation that helper 599 (seen on an Ubuntu 24.04 cPanel host) came from `sshd-socket-generator` in
  init.scope:** no code change.
  To check it on an Ubuntu 22.10+ host: `ls /usr/lib/systemd/system-generators | grep ssh`, then run `ldd` on it.

## Not verified here
- **Python 2.7:** not installed on this Mac, so this was checked by reading only. The new code uses only
  %-formatting, raw regexes, bytes literals, `rpartition` and `getattr`. Run `python2.7 -m py_compile` on an EL7 box
  before the next EL7 run.
- **OpenSSH facts taken from memory of the source:**
  - the `[rexeced]` title;
  - root sessions have no post-auth `[priv]` monitor;
  - the PAM kbdint fork has the monitor's title;
  - the uid of sshd-auth;
  - the listener title formats.

  If one of them is wrong, the result is a soft false positive, never a hidden session. Confirm with
  `ps -o pid,ppid,uid,args` during a dry run on an AlmaLinux 10 host, on an Ubuntu 24.04 host (OpenSSH 9.6), and on a
  host that uses keyboard-interactive auth.
- **New behaviour:** a young non-sshd process in ssh(d).service that has no children (for example an ExecReload
  `kill -HUP`, which lives a few ms, or a pam_exec helper) is now a short-lived soft resident.

## 2.0.2 (29.11.2026, after the patch review)
- `running_pkg_managers()` no longer counts Ubuntu's `unattended-upgrade-shutdown --wait-for-signal` as a running package
  manager. It is permanently running (unattended-upgrades.service), installs nothing, and made the dry runs on two
  Ubuntu 22.04 hosts refuse. A real `unattended-upgrade` run still refuses.

## 2.0.3 (30.11.2026)
- IOC sockets: also `@UDEV-<6..12 alnum>` (the libkeystats helper on a CentOS 7 SolusVM node, `@UDEV-4kAmkRW3`), so a
  respawn of that helper is caught by `--watch` / `--verify`.

## 2.0.4 (2026-11-30)
- KNOWN_GOOD: Debian 12 libkeyutils1 1.6.3-2 (`3b2f8f3f…7b71`, 22448 B). Seen inside a customer's LXC container on an
  LXC node; it matched the container's own dpkg md5sums and has no implant strings. Without it `--verify` reported the
  container namespace as SUSPICIOUS (soft). Corroboration only (upstream=False).

## 2.0.5 (2026-11-30)
- SYSTEMD_DIRS now also covers `/run/systemd/transient`, `/etc/systemd/system.control` and `/run/systemd/system.control`.
  On systemd >= 236 (Alma 8 and newer), `systemd-run` units live in /run/systemd/transient as complete unit files, not as
  `.service.d/50-Environment.conf` drop-ins as on systemd 219. The independent verification found 3 such units on an
  Alma 8 SolusVM node with `Environment="LD_PRELOAD=libkeyutils.so.1"` (weeks old) that 2.0.4 did not report. They
  were quarantined and cleared.

# ebury_live_cure_v2.py: changes of 30.11.2026 (VERSION 2.0.6)

These changes come from curing CentOS 7 hosts (a cPanel DNS host and SolusVM nodes) that carried the older libkeystats
family, which has no hidden `.2` file. 2.0.5 needed three manual workarounds on
those hosts:
- the `@UDEV-4kAmkRW3` helper was classed as a `dud`, so it got SIGTERM and no memory capture;
- `/usr/lib64/libkeystats.so` stayed on disk and was moved into the quarantine by hand;
- the trojan `libkeyutils.so.1.5` was handled only because the operator passed `--replace-genuine`.

- Tool sha256: `5048a1dcb192fcb4e8b16e5d9f17a84d2e59040a926767e3c068cacde013c0e2` (4515 lines), based on 2.0.5 `af82ff06…`.
  - This includes the review fixes below. The first candidate was `a8672880…`.
- The candidate file, the full diff against 2.0.5 and the review-fix diff (candidate1 -> final) were incident working
  files, not included in this repository.

## Changed

### KNOWN_BAD: trojans that carry a genuine libkeyutils name (`KNOWN_BAD`, `known_bad_text()`, `verify_genuine()`, `load_trusted()`, `plan_files()`)
- **New table `KNOWN_BAD` (sha256 -> description)**, with one entry: the `995096…` trojan `libkeyutils.so.1.5`.
  - 15688 B, with a forged rpmdb record.
  - It dlopens `/usr/lib64/libkeystats.so`.
  - The same file was found on several CentOS 7 hosts (SolusVM nodes and a cPanel DNS host).
- **A file with a KNOWN_BAD hash never verifies:**
  - `load_trusted()` drops the hash, even when the trusted file or `--expect-sha256` lists it.
  - `verify_genuine()` adds a problem. The `--expect` override removes only "differs from package" problems, so this
    one stays.
  - The problem text reads `KNOWN-BAD trojan loader (…): use --replace-genuine NAME=<official file from the signed
    package>:<sha>`. If KNOWN_GOOD holds exactly one upstream sha for that name, the text also names it (for `.1.5`
    that is `dfe70bd6…`, the vault RPM).
- **The plan now catches it in a dry run.** A KNOWN_BAD genuine-named file is reason enough for a directory to enter
  the cure branch, so a dry run now verifies it, refuses and prints the suggestion.
  - In 2.0.5 the plain dry run did not verify it at all (the link resolved to it, `verdict=None`), so the file was
    reported as clean.
  - Another KNOWN_BAD file in the same directory that is neither replaced nor the chosen genuine is a refusal of its own.
- **Mappings are flagged by inode and by hash:**
  - `scan_dir()` records the inode of each KNOWN_BAD file in `C.known_bad_ids`;
  - `classify_maps()` flags a mapping of that inode;
  - it also flags any `libkeyutils.so*` mapping (or a distrusted one) whose `map_files` sha256 is KNOWN_BAD, for example
    the replaced trojan shown as `(deleted)`. That hash is cached per inode.
  - The reason in both cases is `KNOWN-BAD trojan loader (…), still mapped`.
- **`ns_libcheck()`:** a namespace copy with a KNOWN_BAD hash is now a hard finding ("implant copy inside this
  namespace"). Before, it was a soft "not a known genuine hash" line.

### Companion libraries libkeystats / libllz564 (`COMPANION_RE`, `scan_dir()`, `plan_files()`, `apply_plan()`, `files_clean()`, `verdict()`)
- **`COMPANION_RE`** matches `libkeystats.so[.N]` and `libllz564[.so[.N]]`.
  - `is_companion()` / `companion_base()` also recognise our own quarantine names: `ino<N>__<dir>__<name>`, and the
    in-directory fallback `EBURY-QUARANTINED-<name>.<ts>`.
- **`scan_dir()` lists them**, even though their names do not contain `keyutils`, with class `companion` and a reason.
- **`plan_files()` gives each companion the implant's quarantine:**
  - mechanics: op `quarantine` (`quarantine_link` for a symlink), the evidence copy under `files/`, rename with
    NOREPLACE into the quarantine, then chmod 000;
  - order: the op is appended after the directory's other actions, and `apply_plan()` runs the quarantine ops after
    the replace/relink and the smoke test. So the trojan libkeyutils is replaced before the library it dlopens
    disappears;
  - the op is planned only in two cases:
    - the directory is otherwise being cured and has no refusal;
    - the companion is its only finding: no refusal, no implant, and the genuine the link resolves to (if any) is
      verified by a strong anchor, as `--apply` requires.
  - Otherwise a note says the companion is left in place until the rest of the directory is cured. In that case a dry
    run also verifies the linked genuine, so the dry run and `--apply` plan the same.
- **The rest of the quarantine mechanics also cover companions that are being moved:** the chattr +i/+a refusal and the
  hard-link count check.
  - The `act` record carries `companion=True`.
  - The UNDO note reads "the implant-family companion … NEVER move it back".
- **A companion left on disk:**
  - `files_clean()`: Post-fix file check NOT CLEAN, so `--kill-helpers` is refused;
  - `verdict()`: the hard finding `implant-family companion library on disk: DIR/NAME`, `--verify` included.
- **`save_map_files()`** also keeps companion mappings of heavy processes (helpers, hidden processes, residents). The
  field notes ask for libkeystats to be captured from `/proc/PID/map_files` before the cure.

### classify_maps: companions in plain mode
- **Any mapping whose basename is a companion is flagged** (live, ` (deleted)`, or under a quarantine name), with
  `implant-family library libkeystats/libllz564`. A cheap substring test runs before the regex.
- **The fix for the 30.11 workaround:** an IOC-socket owner (`@UDEV-…`) that maps libkeystats is now a `helper`: AUTO,
  SIGSTOP, memory capture, then SIGKILL. In 2.0.5 it was a `dud`, which got SIGTERM and no capture. The same applies to
  the 1.8.3 `@event` helpers that map `libllz564` on the CentOS 7 nodes, without `--deep`.

### Other indicators
- `KNOWN_IMPLANT_SIZES` adds 63312 (the deleted older generation on an Alma 8 SolusVM node) and 67464 (libllz564).
- **`KEY_FP_PREFIXES`** (2.0.8 moved both entries below out of the tool, into the site key IOC file):
  - adds a site key prefix as `stolen` (its copies carried host-specific comments, so the comment match alone missed
    it) and another one as `review`;
  - `authorized_key_iocs()` now handles kind `review` for fingerprint prefixes: always a review item (soft), never a hard
    hit. Before, any non-attacker prefix without `from=` was a hard hit.
- **`running_pkg_managers()`** also reads `/proc/PID/cmdline` raw, for every process. `upcp`, `updatenow` or
  `cPanel Update` anywhere in it counts as the running package manager `cpanel-update`. This catches:
  - upcp's rewritten `$0` (`cPanel Update (upcp) - Master`, comm `cPanel Update (`);
  - the cron form `sh -c (fix-cpanel-perl; upcp --cron)`;
  - `updatenow`.

  The `unattended-upgrade-shutdown` exception stays. The tool's own pid is never matched.
- **Per-user runtime unit dirs (`USER_UNIT_FMTS`):** for every numeric entry in `/run/user` (raw listdir),
  `ssh_persistence_iocs()` walks three dirs:
  - `/run/user/<uid>/systemd/transient`: systemd >= 236;
  - `/run/user/<uid>/systemd/user`: systemd 219 (EL7) writes `systemd-run --user` units here as a `# Transient stub`
    plus `<unit>.d/50-*.conf` drop-ins;
  - `/run/user/<uid>/systemd/user.control`.

  Only uid 0's dirs (owned by root) follow the `SYSTEMD_DIRS` rules, where a bad LD_PRELOAD/LD_AUDIT is hard. For any
  other uid, see the review fixes below.
- **Missing SONAME link** (the 2024 build renames its own preload path): a host library directory that holds a genuine
  candidate `libkeyutils.so.1.N` but no `libkeyutils.so.1` entry at all gets the refusal `SONAME link libkeyutils.so.1
  missing in DIR`.
  - That refusal makes the dry run REFUSED, refuses `--apply`, is a hard finding in `--verify` and makes the post-fix
    check NOT CLEAN.
  - The CageFS skeleton and `--extra-root` directories fire only when an earlier scan in the same run saw the link there
    (`C.link_seen`). Example: the link disappears between the apply and the post-fix check.
  - Directories without a genuine file never fire.
- Docstring: a short 2.0.6 note.

## Review fixes (four reviewer findings on candidate1, all verified and fixed)
1. **safety, major: root opened paths named by unprivileged users.** Change 8 read every unit file in a user-owned
   `/run/user/<uid>`. `preload_is_bad()` then opened each LD_PRELOAD path with a blocking, symlink-following open.
   - The effect, reproduced offline:
     - a FIFO hangs the tool in every mode;
     - `LD_PRELOAD=/dev/watchdog` opens the device as root, which arms the watchdog, and the host resets;
     - a user's own `LD_PRELOAD=libkeyutils.so.1` became a hard finding that no baseline could cover.
   - The same class already existed in 2.0.5: user `authorized_keys` files were read with the same open.
   - **Fix: new raw helper `r_read_reg(path, limit, follow=False)`.** It opens with `O_RDONLY|O_NONBLOCK|O_NOFOLLOW`,
     then raw `fstat` (new `NR['fstat']=5`, `O_NONBLOCK=0o4000`), and reads only if the fd is `S_IFREG`. So it never
     blocks on a FIFO, never opens through a last-component symlink, and never reads a device.
   - **User unit files** (any uid) are read with it.
   - **For a uid other than 0, or a uid-0 dir not owned by root:**
     - the LD_PRELOAD/LD_AUDIT value is **never resolved or opened**;
     - the finding is a **review** item: `user unit … (uid N, user-owned: value not resolved) sets …`. It is soft and a
       baseline can cover it;
     - a user's own `ssh(d).service.d` / `ssh(d).service` no longer becomes an "ssh unit drop-in" review or info line.

     Such a unit affects only that user's own processes, never sshd.
   - **`authorized_key_iocs()`:** files outside `/root/` and `/etc/` are read with `r_read_reg`. A symlinked or
     non-regular user `authorized_keys` is not read; it becomes a review item `… is not a regular file (symlink to X |
     mode M): not read, check it by hand`.
2. **compat, major: change 8 did nothing on EL7.** systemd 219 does not use `transient/`. Fix: `USER_UNIT_FMTS`
   (above). The existing walker already descends into top-level `*.service.d` dirs, so stubs plus `50-Environment.conf`
   drop-ins are caught.
3. **safety, minor, and 4. regression, minor (one defect): quarantined companions gave a false hard ns finding.**
   `ns_views()` skipped only `implant_ids`, and `known_quarantine_ids()` ignored names without `keyutils`.
   - So a qemu or nginx in its own mount namespace that maps libkeystats was listed as `NOT in any scanned root (add
     --extra-root)`, with the hard `implant reachable inside other mount namespaces`. This happened:
     - in the dry run, while the file sat in the scanned `/usr/lib64`;
     - after the apply and in every `--verify`, once the rename made the kernel show the quarantine path. That lasted
       until every VM was cycled.
   - The same false line appeared for the scanned KNOWN_BAD `.1.5` in the dry run (the 2.0.5 dry run on a CentOS 7
     SolusVM node, lines 116-117 of its log; an incident working file, not included).
   - **Fix: new `C.companion_ids`:**
     - `scan_dir()` adds each companion file;
     - `known_quarantine_ids()` adds each regular file in our quarantine dirs whose name contains `keystats` or
       `llz564` (also a hand-moved one), instead of skipping it.
   - `scan_all()` calls `ns_views(procs, ids | C.companion_ids | set(C.known_bad_ids))`. `classify_maps()` is unchanged,
     so the reason text stays `implant-family library libkeystats/libllz564`, and such qemu processes remain MAPPED
     soft lines until cycled. A different copy of a companion inside a container root is still a hard ns finding.

## Tests added (harness `scripts/tests/test_live_cure_v2.py`)
- **Harness:** `W2` mocks `r_read_reg` with the same rules (not a regular file or a symlink with `follow=False`: None,
  never opened) and logs each call in `w.reg_reads`.
- **`fam_world()`:** a CentOS 7 host of the family.
  - `libkeyutils.so.1.5` (a synthetic trojan stand-in or the official file) with a forged rpmdb record that always
    matches what is installed.
  - Companions in `/usr/lib64`, and an `rsyslogd` helper that owns `@UDEV-4kAmkRW3`.
  - The test registers the synthetic trojan's sha in `m.KNOWN_BAD`. No real sample is read for it.
- **`test_206_sizes`:**
  - 63312 and 67464 classify a hook-less genuine-named file as implant;
  - a 63312 B `libkeyutils.so.1.7` is planned for quarantine.
- **`test_206_known_bad`:**
  - the 995096 entry is present;
  - the dry run REFUSES with NOT VERIFIED and prints the `--replace-genuine …:<sha>` text with the dfe70bd6 hint;
  - sshd's mapping is flagged KNOWN-BAD;
  - `--expect-sha256` for the trojan plus the trusted file listing it still refuse, and `--apply` changes nothing;
  - `--verify` gives rc 2;
  - a deleted copy of another inode is flagged by hash;
  - a container copy is hard.
- **`test_206_companion`:**
  - `COMPANION_RE` positives and negatives;
  - with the KNOWN_BAD refusal, the companion is listed and left in place;
  - `--verify` reports it as a hard finding;
  - with `--replace-genuine`, the install is planned before the companion move;
  - on `--apply --kill-helpers`:
    - the official file is installed and the trojan is kept as `replaced-genuine`;
    - libkeystats is in the quarantine at mode 000, with an evidence copy first;
    - the act order is replace_genuine, then the companion;
    - the post-fix check is CLEAN and the UNDO note names the companion;
  - libllz564 as the only finding is quarantined alone with `--expect`, and left in place without a strong anchor;
  - `files_clean` returns False for a leftover companion;
  - next to an unverified genuine, the companion is not moved and the result is NOT CLEAN.
- **`test_206_maps_companion`:**
  - plain-mode `classify_maps` flags 4 companion forms (live, deleted, and both quarantine names) and not `libz`;
  - the `@UDEV` owner that maps only libkeystats is `helper`/AUTO/stop/SIGKILL;
  - the kill run sends SIGSTOP then SIGKILL, captures memory, and saves the libkeystats map_files copy.
- **`test_206_keys`:**
  - both new prefixes are present (2.0.8: this check is gone with the site prefixes; see 2.0.8);
  - a `review` prefix gives a review item, never a hit;
  - a `stolen` prefix without `from=` is still a hit (using test prefixes computed from random keys).
- **`test_206_pkg_cmdline`:**
  - upcp Master, the `sh -c` cron form and updatenow each REFUSE as `cpanel-update`, and `--apply` changes nothing;
  - `unattended-upgrade-shutdown` and the tool's own cmdline containing `upcp` do not count.
- **`test_206_user_transient`** (adjusted for review fix 1):
  - uid 0 is a hard PERSISTENCE finding, uid 1000 is a `user unit … (uid 1000, user-owned: value not resolved)` review
    item, and `/run/user/abc` is ignored;
  - `--verify`: uid 0 is in `hard`, uid 1000 only in `soft`.
- **`test_206_review_user_el7`** (review fix 2):
  - for uid 0, the systemd 219 stub plus `run-4711.service.d/50-Environment.conf` under `systemd/user`, and a
    `user.control` drop-in, are both hard;
  - the same layout for uid 1000 is review only.
- **`test_206_review_untrusted_reads`** (review fix 1). In a user dir: units naming a FIFO, `/dev/watchdog` and
  `../../dev/watchdog`, a FIFO unit file, a unit symlinked to `/dev/watchdog`, and an `sshd.service.d`. In /home: one
  `authorized_keys` symlinked to `/dev/watchdog`, one that is a FIFO, and one regular file with a test stolen key.
  - Guards fail the test (and return None, so the old code cannot hang it) if the blocking `r_read` touches any of these
    user-owned paths, or if anything requests the FIFO or a `…/watchdog` path.
  - Checks:
    - nothing is touched;
    - all three units are review items, not hard;
    - unit files go through `r_read_reg`, and the symlinked one is not read;
    - there is no ssh drop-in item;
    - the symlink and FIFO `authorized_keys` are review items;
    - the regular one is still read, and its stolen key is still a hit.
- **`test_206_review_ns_companion`** (review fixes 3/4):
  - Setup: `fam_world` plus qemu 2361 in its own mount namespace mapping the trojan and libkeystats, and qemu 2362 with
    root `/ct` mapping a different libkeystats copy.
  - Dry run: `ns_unknown` is exactly `[(2362, /usr/lib64/libkeystats.so)]`.
  - `--apply --replace-genuine`, with `apply_plan` wrapped so that 2361's maps then show what the kernel shows: the
    trojan as `(deleted)`, the companion at its quarantine path.
    - Post-fix CLEAN, and no ns line.
    - `--verify --qdir`: no ns finding, 2361 is still a MAPPED soft line with the companion reason.
    - `--verify` without `--qdir`, the quarantine found through the default `/root/ebury-live-cure-*` glob as
      gen-finish runs it: no ns finding.
- **`test_206_missing_link`:**
  - a host dir without the link: REFUSED, `--verify` rc 2, `--apply` changes nothing;
  - it does not fire for a dir without a genuine file, or for a skeleton that never had the link;
  - it fires for a skeleton link that disappears after the apply (post-fix NOT CLEAN).
- The new test functions run under a guard: a crash counts as one FAIL and the rest still run.

## Results
The run logs, the diffs and the reproduction script named in this section were incident working files, not included
in this repository.
- **Baseline before any change** (2.0.5 + the harness as found): 85 PASS, 0 FAIL, ALL PASSED (`baseline.log`).
- **Candidate1** (before the review): 148 PASS, 0 FAIL (`run-pre-review.log`).
- **2.0.6 final:** 165 PASS, 0 FAIL, ALL PASSED (`run-final.log`, `run-py39.log`, `run-py313.log`). 7 of the 165 checks
  read real Ebury samples (see 2.0.7).
  - That is 85 old checks, 65 in the candidate1 test functions (`test_206_user_transient` grew from 3 to 5 checks),
    and 15 in the three new review test functions.
  - Run on python 3.14.7, 3.13.15 and the macOS /usr/bin/python3 3.9.6.
- **The final test file against candidate1:** 150 PASS, 15 FAIL (`rev/run-new-tests-against-candidate1.log`).
  - The 15 failures are the review defects. The checks that pass there (uid 0 stays hard, a regular user key file is
    still read) guard against regressions.
  - The guard shows candidate1 opening `/run/user/1000/p` (FIFO), `/dev/watchdog`, `/usr/lib64/../../dev/watchdog`
    and both user `authorized_keys` with the blocking `r_read`.
  - The dry-run `ns_unknown` lists the scanned `.1.5` and libkeystats of pid 2361.
- **The final test file against 2.0.5:** 96 PASS, 36 FAIL (`run-against-205.log`). A crashing test function counts as
  one FAIL. No hang.
- `python3 -W error -m py_compile` passes on 3.9.6, 3.13.15 and 3.14.7.
- Offline reproduction of the four findings before and after the fix: `rev/repro.py`, output in `rev/repro-final.txt`.
  - The apply RESULT line in that script still shows an ns line. It comes from the harness, not the tool: the
    script does not rewrite the maps after the replace, so the stale `/usr/lib64/libkeyutils.so.1.5` resolves to the
    new official inode. The kernel shows `(deleted)` there after a link plus rename-over.
  - `test_206_review_ns_companion` models that and passes.

## Rejected or not done, and why
- **Companion inodes in `implant_ids`:** still not done, on purpose. `classify_maps()` would then say `implant inode`
  instead of the companion reason. Instead they go into the separate `C.companion_ids`, which only `ns_views()` skips
  (review fixes 3/4). The candidate1 note "no gain" was wrong.
- **Pids in the `cpanel-update` label:** not added, to keep the label exact. If the refusal looks wrong, run
  `pgrep -fa 'upcp|updatenow|cPanel Update'`. The match is "anywhere in cmdline" as requested, so an unrelated process
  whose cmdline contains `upcp` (an editor or grep on the script, for example) refuses the run. That is the safe
  direction.
- **Ancestors of the tool:** they are not excluded from the cmdline match. Only the tool's own pid is.
- **The real 995096 sample:** not read. The tests use a synthetic stand-in registered in `KNOWN_BAD` at runtime.
- **User unit dirs:**
  - added: `/run/user/<uid>/systemd/{transient,user,user.control}` (review fix 2);
  - not added: the global user unit dirs `/etc/systemd/user`, `/run/systemd/user` and `/usr/lib/systemd/user`, and
    `~/.config/systemd/user`. The reviewer listed them as optional, and they are out of this change's scope.
- **Same class as review fix 1, not changed:** `ns_libcheck()` reads `libkeyutils*` files inside other mount
  namespaces (customer containers) with `r_read(follow=False)` after an lstat. A container root could race a FIFO or
  device in between. The fix would be one call (`r_read_reg`), but it is outside these findings. A user FUSE mount with
  `allow_other` could still stall `r_read_reg` on a regular file.
- **Symlinked user `authorized_keys`:** not followed, so not read. Following one safely needs an `O_PATH` open, an
  fstat, then a reopen through `/proc/self/fd`. That is more raw code than this fix. The review item names the target.
- **Making a MAPPED listener a hard finding, and the `D_PRELOAD=` remnant of the 2024 build:** both are audit items, not
  part of this change.

## Not verified here
- **Python 2.7:** not installed on this Mac (no `python2`, no pyenv), so this was checked by reading the diff. The new
  code uses only:
  - %-formatting and `b''` literals;
  - list comprehensions with tuple targets (the py2 variable leak does not change meaning in any of them);
  - `dict.pop(k, None)` and `str.isdigit()`;
  - no f-strings, no walrus, no new imports.

  Run `python -E -s -S -m py_compile ebury_live_cure_v2.py` on an EL7 box before the next EL7 run. Python 3.6 was not
  run either. Nothing in the diff is newer than 3.0.
- **`r_read_reg` itself (raw `openat` with O_NONBLOCK|O_NOFOLLOW, raw `fstat` nr 5, `struct stat` st_mode at offset 24)
  runs only on Linux x86_64.** The macOS harness mocks it at function level, as it mocks `r_read`.

  Before use, check on one EL7 host with a small script that imports the tool:
  - a regular file is read;
  - a FIFO returns None at once;
  - a symlink returns None.
- **Behaviour against real samples:**
  - the KNOWN_BAD hash path was exercised only with the synthetic stand-in;
  - `upcp`'s real comm (`cPanel Update (` after Perl's `$0` assignment) is assumed from Linux's 15-byte comm limit;
  - the cmdline match does not depend on it.
- **A real dry run on a CentOS 7 node of the family:** not done. Expected on CentOS 7 SolusVM nodes like the ones above,
  without `--replace-genuine`:
  - REFUSED with the KNOWN-BAD text;
  - libkeystats listed and left in place;
  - the `@UDEV` owner listed as an AUTO helper.

## 2.0.7 (01.12.2026)
- No behaviour change for the implant logic. Site-specific names were removed from printed strings and comments
  (key descriptions, KNOWN_GOOD provenance, KNOWN_BAD description). Site key fingerprint prefixes stayed in
  `KEY_FP_PREFIXES` until 2.0.8.
- `KEY_COMMENT_IOCS` is empty: the leaked key is matched by its fingerprint prefix, and root keys between hosts without
  `from=` are already a generic review item.
- Tests no longer depend on those strings; fixture VM names are synthetic.
- **Harness:** 158 PASS, 0 FAIL, ALL PASSED. The 7 checks fewer than 2.0.6's 165 are the optional ones on real Ebury
  samples in `test_elf()` (three libkeyutils implants x 2 checks, plus one `bpfilter_umh` check). The samples are not in
  this repository; set `EBURY_SAMPLES=/path/a.elf:/path/b.elf` to run them (the bytes are only read, never executed).

## 2.0.8 (02.12.2026): site key IOCs, `--key-iocs FILE`, `--since YYYY-MM-DD`

### Changed
- **Built-in key IOCs are attacker-planted keys only.** They do not depend on the incident:
  - `OPERATOR_KEY_FPS` (the Ebury operator ssh-rsa and ssh-ed25519 keys) and `KEY_BODY_IOCS` (the nerat/widdow key
    body) are unchanged;
  - `KEY_FP_PREFIXES` keeps only the nerat/widdow attacker key.

  The other prefixes were one fleet's own stolen, leaked or unknown keys; they identified that fleet and are noise for
  any other, so they left the tool. A fleet's own stolen, leaked or unknown keys are now site IOCs.
- **Site key IOC file.** Read from `--key-iocs FILE`, else from `key-iocs` next to the tool when that file exists. The
  drivers write it to `/root/ebury-cure/key-iocs` (`push_site_files` in `ebury-common.sh`, from `STOLEN_KEY_FPS` and
  `FIRST_INFECTION` in the operator config). Correction 03.12.2026: only when the config holds them - an empty config
  wrote nothing and the run went on with the built-in attacker keys; since 03.12 that is a STOP unless `NO_SITE_IOCS=1`.
  - Lines `PREFIX KIND LABEL...`:
    - PREFIX is `SHA256:` plus 4-43 base64 characters (a fingerprint prefix), or `AAAA` plus 8 or more (a key-body
      prefix, matched anywhere in the base64 key blob like the built-in body IOC). A key-body prefix that lies inside
      a key-type header, or adds fewer than 6 characters to the end of one, would match many keys and is malformed
      (`body_prefix_specific()`, the same rule as `body_prefix_ok` in `ebury-common.sh`);
    - KIND is `attacker` (always hard), `stolen` (hard unless the line has `from=`) or `review` (always soft);
    - LABEL is free text and may be empty (`unlabelled <kind> key`). Findings show it with ` (site key-iocs)` appended.
  - `since YYYY-MM-DD` is the date of the first infection on this fleet. Several `since` lines: the earliest is used,
    with a warning.
  - Blank lines and `#` comments are skipped. A malformed line (unknown kind, bad or short prefix, invalid or future
    date) is a `warning:` line and is ignored.
  - Site entries only add to the built-in IOCs. They never replace or weaken one.
  - **Refusal.** The run is REFUSED (exit 2) before the scan, with nothing changed, in these cases:
    - an explicit `--key-iocs FILE` is missing or unreadable;
    - the file (explicit or next to the tool) is not a regular file (a symlink, for example);
    - it is not owned by root, or group or world can write it;
    - it is larger than 1 MiB.

    The reasons: site IOCs the operator provided are never dropped silently, and a file that a non-root user could
    write is never trusted. The file is read with `r_read_reg` (O_NONBLOCK|O_NOFOLLOW + fstat).
  - **Piped over stdin** (no `__file__`, or `<stdin>`): `tool_dir()` returns None. No default file is looked for, an
    info line says so, and `--key-iocs FILE` still works.
- **`--since YYYY-MM-DD` replaces the hard-coded `FIRST_WAVE_EPOCH`** (one incident's date).
  - It overrides the file's `since` line.
  - It must be a valid date that is not in the future. Otherwise it is an argument error (exit 2).
  - With a date, a root `authorized_keys` file modified since then is a review item:
    `... modified <time> (after the first infection <date>)`.
  - With no date at all, the check is skipped, and an `info:` line says so in the output and in the report.
  - `date_epoch()` is plain arithmetic, with no calendar, datetime or _strptime import.
- **Output and report:**
  - `warning:` and `info:` lines under `authorized_keys` (site file summary, first-infection date and its source);
  - `state.authorized_keys.info` / `.warnings`;
  - a top-level `key_iocs` record (file, prefixes, since and its source).
- **Notes for existing hosts:**
  - A host that relied on the removed built-in prefixes needs the key IOC file. The drivers write it; for a manual
    run, pass `--key-iocs`.
  - The review text changed from `(after the first wave of <date>)` to `(after the first infection <date>)`. A
    2.0.7 baseline that accepted the old text no longer covers the new one: write the baseline again after the next
    `--verify`. Without a date, the item is not produced at all.
- Nothing else changed: the implant, kill, apply and verify logic is the same as 2.0.7.

### Tests (`scripts/tests/test_live_cure_v2.py`)
- **`test_206_keys`, rewritten:** it no longer checks that two site prefixes are built in (2 checks removed). The
  review and stolen prefixes, computed from random keys, are injected through `--key-iocs`. A new check: a `stolen`
  prefix on a `from=` line is a review item.
- **`test_206_review_untrusted_reads`:** its stolen test key comes through `--key-iocs`. The test no longer patches
  `KEY_FP_PREFIXES`.
- **`test_208_builtin`** (7 checks):
  - every built-in fingerprint and body IOC is kind `attacker`, and the attacker IOCs are still present;
  - there is no `FIRST_WAVE_EPOCH`;
  - `date_epoch()` handles leap days and refuses invalid dates;
  - `past_date_epoch()` refuses a future date;
  - `body_prefix_specific()` accepts the nerat body and a prefix 6+ characters past a header, and refuses one inside
    or just past a header.
- **`test_208_key_iocs_file`** (10 checks):
  - stolen, unlabelled review and attacker-on-`from=` prefixes, and a stolen key-body prefix on a `from=` line;
  - the 10 malformed lines are warnings and are ignored. Two of them are too-generic key bodies;
  - the summary `info:` line;
  - with no valid `since`, the skip info line;
  - `--verify`: the stolen hit is hard and the review items are soft;
  - without the file, none of these keys is flagged.
- **`test_208_default_file_since`** (7 checks):
  - the file next to the tool is read without `--key-iocs`;
  - its `since` line makes a root `authorized_keys` modified after that date a review item;
  - `--since` overrides the file, and `--since` works alone;
  - the item is soft in `--verify`;
  - several `since` lines: the earliest is used;
  - with no date: skipped, plus an info line.
- **`test_208_refusals`** (7 checks):
  - a missing `--key-iocs`, a symlink, a directory, a group-writable file and a file owned by uid 1000 are each
    REFUSED. For the uid 1000 file, `--apply --kill-helpers` creates no qdir and leaves the link unchanged;
  - an invalid or future `--since` and an empty `--key-iocs` are argument errors;
  - `--since` is stripped, and a relative `--key-iocs` is made absolute.
- **`test_208_stdin`** (5 checks):
  - the tool exec'd from source with no `__file__`, and with `__file__='<stdin>'`: `tool_dir()` is None;
  - the run completes and says why no key-iocs was read, and `--key-iocs` still works;
  - off Linux only, a real `python3 -I - --verify < tool` exits SKIPPED (rc 4). It is never run on Linux, so the test
    cannot scan the machine it runs on.
- The harness now exits 1 when any check fails. Before, it exited 0 and only printed `FAILED: n`.

### Results
- **2.0.8:** 193 PASS, 0 FAIL, ALL PASSED on python 3.14.7, 3.13.15 and the macOS /usr/bin/python3 3.9.6. That is the
  158 checks of 2.0.7, minus 2 removed site-prefix checks, plus 1 new `from=` check, plus 36 in the five `test_208_*`
  functions. As in 2.0.7, the 7 optional sample checks run only with `EBURY_SAMPLES`. With the three implant samples
  and `bpfilter_umh` set, the result is 200 PASS, 0 FAIL, ALL PASSED (2.0.6's 165, minus 2, plus 1, plus 36).
- **Mutations of the 2.0.8 tool, each caught by at least one failing check:**
  - a default date instead of the skip;
  - accepting a group-writable file;
  - no `NameError` guard in `tool_dir()`;
  - treating `review` as `stolen`;
  - honouring `from=` for `attacker`;
  - ignoring `--since`;
  - using the latest `since`;
  - not refusing;
  - not looking next to the tool;
  - dropping the site body IOCs;
  - a looser body prefix length;
  - no header check on body prefixes.
- **The 2.0.8 test file against the 2.0.7 tool:** 123 PASS, then the run stops at `test_206_keys`, because argparse
  rejects `--key-iocs` (SystemExit, which the guard does not catch).
- `python3 -W error -m py_compile` passes on 3.9.6 and 3.14.7.

### Not verified here
- **Python 2.7 and 3.6:** not installed on this Mac, so this was checked by reading. The new code uses only
  %-formatting, `re`, `os.path`, integer `//` arithmetic, `dict.update`, `except NameError` and conditional
  expressions; there are no new imports. Run `python -E -s -S -m py_compile ebury_live_cure_v2.py` on an EL7 box first.
- **On a real host:**
  - not yet run with `cd /root/ebury-cure && <python> ebury_live_cure_v2.py` (a relative `__file__`, made absolute);
  - not yet run with the absolute path in the gen-apply unit;
  - the ownership check has not met a real `key-iocs` written by `push_site_files`. Expected: root, 0600.

## 03.12.2026: review fixes (tool VERSION stays 2.0.8)

### Site IOCs are required (blocker)
- 2.0.8 moved the site's own key prefixes and first-infection date out of the tool and r9-check.sh into the operator
  config. With a config that lacks `STOLEN_KEY_FPS` and `FIRST_INFECTION`, `push_site_files` only printed `NOT written`
  and returned 0: the tool gave no hard hit for a stolen admin key in root's authorized_keys and skipped the
  first-infection review, and r9-check.sh only printed a NOTE.
- Now `site_iocs_text` (used by gen-dry.sh and node-dry.sh before the host is touched, and by `push_site_files`) STOPs,
  rc 1, when `STOLEN_KEY_FPS` or `FIRST_INFECTION` is empty; r9-check.sh STOPs when `STOLEN_KEY_FPS` is empty
  (`r9_gate`; an empty SINCE still lists every file). `NO_SITE_IOCS=1` (config or environment) makes the empty list an
  explicit choice. `assets/config.example.sh`, SKILL.md, README.md, implant.md and post-cure.md say so.
- Operators who relied on the removed built-in prefixes must put their own stolen/unknown keys and first-infection date
  into `STOLEN_KEY_FPS` / `FIRST_INFECTION`; the drivers refuse to run until they do.
- `r9-check.sh --selftest`: 55 checks. New: an empty config, a date without keys and keys without a date are refused
  (the STOP names what is missing), `NO_SITE_IOCS=1` accepts them, `push_site_files` refuses before it runs anything on
  the host, and `r9_gate` stops on an empty list unless `NO_SITE_IOCS=1`. Checked against the code without the gate.

### key-swap.sh
- **Restore through the kept session (blocker).** After a failure after the removal the change session stays open,
  but a `RESTORE=` run first refused because that very session was open, and closing it as told meant a new login with
  LOGIN_KEY, which is often the stolen key that was just removed. Now a RESTORE reuses a live session (no new login, not
  closed afterwards); without one it logs in and says that LOGIN_KEY may have to be the NEW key. The kept-session text
  gives the deadline (ControlPersist=30m, the time in UTC) and says not to close it first. The printed restore command
  carries what the run needs: `RESTORE=... APPLY=1 EBURY_CMDIR=... LOGIN_KEY=... [SSH_EXTRA=...] [EBURY_CONF=...]
  [CT=... CT_IP=... CT_UTS=... CT_USER CT_PORT CT_JUMP CT_NO_LOGIN] key-swap.sh <same arguments>` (`restore_cmd`).
- **Proof logins read no ssh config** (`-F /dev/null`): an IdentityFile in `~/.ssh/config` was offered as well as `-i`
  (IdentitiesOnly filters only the agent), so a proof could pass on the stolen key and the negative test report
  STILL-WORKS for another key. HostName and the known-hosts settings come from `ssh -G`; other options go in SSH_EXTRA.
- **rewrite() never truncates on open.** Host mode opened with O_TRUNC before the inode check: a file that replaced the
  one read (pmxcfs sync, software that rewrites authorized_keys) was emptied before the check refused it. Now open
  write-only, compare the inode with fstat, then `ftruncate` (as the container branch did).
- The last line says `OK (negative test NOT run)` or `OK (negative test inconclusive: ...)` unless the stolen key was
  proven refused. The header and post-cure.md list the real RESULT forms and when the session stays open.
- `--selftest` removes its temporary directory (three unencrypted test keys) on exit; the summary no longer prints it.
- Header: generic wording for software that rewrites authorized_keys.
- Selftest: 33 checks (22 before): the host-mode rewrite race (os.stat still sees the old file), and `main()` with a
  stubbed ssh: RESTORE reuses a live session without a new login and keeps it, an open session without RESTORE is a
  STOP, a failed removal keeps the session and prints the full restore command, proofs carry `-F /dev/null`, OK without
  the negative test says so, the container settings reach the restore command. Each was checked against the old code.

### post-cure.sh
- `alert_state` reports `bad-mode` for an alert.conf with any group/other permission (only 600 and 400 pass). A
  `not-root-owned` or `bad-mode` alert.conf is a STOP for ENABLE_TIMER=1 even with ALLOW_LOG_ONLY=1: the wrapper sources
  it as root.
- After `ebury-daily-check --test` the timer is enabled only when the run's `result:` line is all clean / clean-partial
  / SKIPPED with `sockets:none`; a dirty or missing result keeps it off with a `!! STOP` line (the message that went out
  was then the real alert).

### sweep.sh, deploy-detectors.sh, entry-window.sh
- sweep.sh: ebury_deep's `!! known trojan libkeyutils` and `!! keyutils file inside a hwcap/tls directory` are INFECTED
  evidence (they were review(deep), so a host whose ebury_check2 gave no RESULT showed `INCOMPLETE review`); a truncated
  deep walk (`INFO WALK truncated`, `RESULT: clean-partial`) is `partial(deep)`. test_sweep_verdict.sh: 63 checks (54).
- deploy-detectors.sh: the probe reports whether the installed wrapper has a URL in its code; a kept wrapper shows as
  `wrapper=kept(HARD-CODED URL)` / `would-keep(HARD-CODED URL)` (an old wrapper may post hostnames to a public topic).
- entry-window.sh matches fingerprints against the validated list (`site_key_iocs`): a malformed or too short entry is
  a STOP, not a silent broad match. `--selftest` (6 checks).

### Tool and analysis helpers
- ebury_live_cure_v2.py: the built-in nerat/widdow label no longer carries incident details (now `nerat/widdow
  attacker key`, as in r9-check.sh). VERSION unchanged.
- elfparse.py: an object without DT_HASH/DT_GNU_HASH (no symbol count) or without DT_SYMTAB no longer raises in
  `relocs()` / `init_array()` (a symbol index shows as `sym#N`; RELATIVE relocations are computed once). New
  `scripts/tests/test_elfparse.py` (10 checks, synthetic ELF files).
- Docs: traps.md and DecompileAll.java agree on the JDK (the field run: Ghidra 12.2 needed JDK 25; check with
  `java -version` / `analyzeHeadless` on the evidence host); traps.md and vm-and-containers.md give the EL7 fallback for
  `systemctl show -p NRestarts` (systemd < 235 has no such property).

### Live validation (read-only)
- sweep.sh with the new detectors on CentOS 7 (python 2.7.5, incl. SolusVM nodes), Ubuntu 18.04-22.04 (incl. a C
  locale), EL9/CloudLinux 9 (incl. an LXC node and cPanel + LiteSpeed) and AlmaLinux 10: every detector gave a RESULT,
  no false INFECTED; ebury_deep printed `TRUSTED` where the trusted file lists the library. A packed LiteSpeed
  Enterprise `lshttpd` is the documented allow-maps case.
- python 2.7.5: the tool, the analysis helpers and the key-swap engine compile; `--help` shows `--key-iocs`.
- r9-check.sh on the EL9 LXC node: one container's init ran in `lxc.payload.NAME-1` (LXC's suffix when the old cgroup
  was left behind at the cure's stop/start; the old one was empty), so the identity check refused it ("cgroup does not
  name"). New `cg_names` accepts `NAME`, `lxc.payload.NAME` and `lxc.payload.NAME-<digits>` with plain string compares;
  selftest 64 checks (9 new). Re-run: the container is identified and read.

### Pre-commit review (03.12.2026, the 21 fix-agent changes and the operator's r9-check.sh change)
Ten findings, all confirmed and fixed; each new check fails against the code before the fix (scratch copy) and passes
now. VERSION stays 2.0.8.
- **ebury_deep under python 3.6 with a C/POSIX locale** (also a LANG the host has no locale for): the `ABSTRACT @tmp-`
  and `LDCACHE` lines were bare `print()`s of a list, so a non-ASCII abstract socket name, which any local user can bind,
  raised UnicodeEncodeError: no RESULT, sections 6-7 lost, a daily `no result` alert. Both go through `out()` now.
  Details: detectors/CHANGELOG.md.
- **ebury-daily-check**: a configured channel that refused the alert exited 0 (logger's status), so the unit showed as
  succeeded; now `alert send FAILED: <summary>` and exit 1, like a host without a channel.
- **key-swap.sh, negative test**: ssh prints `Permission denied` also when the server ACCEPTED the stolen key and the
  client then could not sign (encrypted key, or one that only ssh config unlocks: the proofs run `-F /dev/null`). That
  passed as `refused`. The negative login now runs `ssh -v`: `Server accepts key` = `!! ... still ACCEPTS the STOLEN
  key` (rc 6); a key that was never offered or that the client could not use = inconclusive; a refusal of a key that
  cannot sign without config (no passphrase-less file, not in the agent of SSH_AUTH_SOCK: `key_usable`) = inconclusive.
- **key-swap.sh, proofs and SSH_EXTRA**: the `ssh -G` values (always StrictHostKeyChecking, UserKnownHostsFile) came
  before SSH_EXTRA and the first `-o` wins, so `SSH_EXTRA='-o StrictHostKeyChecking=accept-new'` worked for the change
  session but not for the proofs. Order now: fixed options, SSH_EXTRA, then the `ssh -G` values.
- **key-swap.sh, CT_NO_LOGIN=1**: the last line claimed `new key proven before and after the removal` although no proof
  ran. It now reads `RESULT <name> DONE (CT_NO_LOGIN=1, no login proof): ... the NEW key was NOT proven`.
- **r9-check.sh, host AuthorizedKeysFile**: relative and `%h/` entries were dropped without a word (the `*%h*` branch
  could not fire). New `akf_scan`: every non-default entry is `<<< review: non-default AuthorizedKeysFile` (as in
  ct_scan), relative and `%h/` ones are read under /root, /home*/* and /var/lib/*, absolute ones as written (`%u`/`%U`),
  `%h` inside a path is left to the operator, a file is never read twice.
- **r9-check.sh, cg_names**: LXC 3.0 and older on cgroup v1 add the same `-N` suffix as `lxc.payload.NAME-N`
  (`/lxc/NAME-1`); that container was refused as `cgroup-does-not-name`. `NAME-<digits>` is accepted (IP/UTS stays the
  second factor). vm-and-containers.md says so.
- **deploy-detectors.sh**: a host whose probe never ran (`sudo -n` asking for a password, a dropped session) was
  `not-installed` and skipped; only an explicit `detdir no` is that now, anything else is `PROBE-FAILED <first line>`
  and counted as failed. Checked with a stub ssh (no harness for this driver).
- **Key-body guard (tool `body_prefix_specific`, ebury-common.sh `body_prefix_ok`)**: the 11-entry header list lacked
  RSA-1024/8192/16384, PuTTYgen's e=37 and old e=35 keys and DSA-2048/3072, so such a bare header passed as specific and
  would have flagged every such key as stolen. The list (33 entries, the same in both copies) is now built from the SSH
  wire format, and `blob_header_chars` / `blob_header_len` decode a fragment that starts a blob and work out its shared
  header for any type, exponent and size (cert nonce length, ECDSA curve, sk types too). Cross-checked offline: 77 key
  kinds, 1315 fragments, the tool and the shell agree on every one, and no accepted fragment matches all keys of a kind.
- **Docs**: SKILL.md, README.md, implant.md and post-cure.md said r9-check.sh STOPs on an empty FIRST_INFECTION; it stops
  on an empty STOLEN_KEY_FPS only and lists cron/at/rc without a date filter, with a warning. post-cure.md also covers
  the new key-swap results, akf_scan and the failed-send exit; config.example.sh the header rule.
- Tests: test_raw_detectors.py 76 (73; C-locale runs now write to an ASCII stdout like python 3.6), test_daily_check.py
  45 (39), test_live_cure_v2.py 198 PASS lines (193), r9-check selftest 84 (64), key-swap selftest 40 (33; an encrypted
  test key, a stubbed ssh-add, `ssh -G` on the recorded proof argv), entry-window selftest 10 (6).

## 2.0.9 (2026-12-16)

### ebury_live_cure_v2.py (VERSION 2.0.9)
- **Ebury 1.8.5 is a known build.** Hosts cured days before were re-infected with a new build: 67480 B, the 1.8.4a
  layout (hidden setuid `libkeyutils.so.1.N.2`, 36 interposed libc exports), helper socket `@tmp-l0UBpc2Emb`, helper
  names `blockdev` and `insmod`. 2.0.8 still found the file (setuid, hooks, `.N.M` name) but listed its helper as
  `unknown-socket`, killable by token only. `IOC_SOCK_KNOWN` and `KNOWN_IMPLANT_SIZES` now hold them: an owner of that
  socket that maps the implant is an AUTO helper (one that maps nothing a dud). `MASQUERADE` gains `blockdev`,
  `insmod` and `kmod` (the binary insmod runs as); look-alike rows stay manual.
- **Whole-line comments are not settings.** `uncomment()` drops lines that start with `#` or `;` before the
  environment-file, shell-file and systemd-unit scans, and `preload_values()` allows only blanks and tabs around `=`
  (2.0.8 used `\s*`, which crossed the newline). MariaDB's stock `mariadb.service` ends a commented example with
  `"LD_PRELOAD=`; 2.0.8 took the next comment line (`#`) as the value: a hard `PERSISTENCE` finding (a library that
  does not exist), or a review item with an empty value. When unsure, a line still counts: a line that ends in a
  backslash is joined to the next one (systemd, pam_env and the shell do), a comment line right after it is kept
  (systemd 219 appends it to that setting), and in shell and environment files so is a comment line inside a quote
  that an earlier line left open (an unquoted `#` that starts a word ends the quote scan of its line, so the
  apostrophe of `# don't` opens nothing). Units and systemd's own files (`/etc/systemd/system.conf` ...) use unit
  syntax (quotes never span lines).

### post-cure.sh
- Without `ENABLE_TIMER=1` it asks the host whether an earlier install left the timer enabled (`timer_note`). A
  re-cured host usually has it, and with no usable alert.conf the wrapper just installed only logs, while the older one
  may have posted to a URL written in its code: the re-cure turned alerting off and printed `timer not enabled`. Now:
  `!! the timer was ALREADY enabled ... only LOGS` (give the host an alert.conf, then `ebury-daily-check --test`),
  `!! ... '<state>': the wrapper sources it as root` for an unsafe alert.conf, `!! ... NOT installed cleanly` when the
  install failed (the old detectors keep running). New `post-cure.sh --selftest` (contacts nothing).
- The evidence copy is verified: the tar pipeline runs with `pipefail`, and the sha256 of the copy on the evidence host
  must equal the sha256 of the same tar made again on the host (`ev_match`). Before, a failed or truncated transfer went
  unnoticed and the script went on to write trusted-sha256 and install the detectors. Now it STOPs (exit 3) before
  anything on the host is changed; `/root/<evidence dir>` stays. The transfer block was run against stub ssh commands
  (a good and a failed copy); not yet on a real host.

### sweep.sh
- `alert=HARD-CODED`: no alert.conf, but the installed wrapper has a URL outside its comments (the heuristic of
  deploy-detectors.sh's `wrapperurl`): it alerts, there. Before, such a host showed `alert=NONE`, which now means a
  wrapper that only logs. The column is `SD_ALCOL`, set by `sweep_daily`; `DAILY_SH` moved above the `SWEEP_LIB`
  return so that the offline test runs its alert probe on fake files.
- `SWEEP_DEEP_INF` matches `<N>-byte keyutils file` for any size: ebury_deep (detectors 2.0.9) prints every known
  implant size, older copies print 64600 only.

### r9-check.sh
- New section `accounts with UID 0 besides root` (`uid0_of`), and the same line for each container's `/etc/passwd`
  (ct_scan). A stock system account at UID 0 with home `/root` and a shell is root under a second name, with root's
  authorized_keys. The authorized_keys of such an account whose home the usual globs miss are listed too
  (`uid0_homes`).

### check-host.sh (new)
- One-command, read-only check for people without an AI agent: the five detectors run locally (as root) or over ONE
  ssh connection (piped over stdin, nothing written on the server); the verdict comes from sweep.sh's `sweep_verdict`,
  with advice and exit codes 0 clean, 1 needs a look, 2 possibly infected, 3 incomplete or error.
- Fixed in review before its first commit: the server command is `sh -c '<one line>'`, so a csh, tcsh or fish login
  shell runs it too; the interpreter is named by its absolute path (sudo's secure_path may not search the user's
  PATH); `sudo -n` is chosen on the server by `id -u` (an `~/.ssh/config` `User root` was given sudo, which may not
  exist); no python gives a message and rc 3, never an empty interpreter. ssh logs in with a key only
  (`PreferredAuthentications=publickey`: no password typed into a suspect host), without agent or X11 forwarding, and
  `-p` is passed only when a port is given (22 overrode a `Port` in `~/.ssh/config`). The control socket lives in a
  private 0700 directory with a short path (`$TMPDIR` when short enough, else /tmp). Local mode no longer `cd /`s the
  calling shell, so a relative `-o FILE` is not written to `/`; the report is mode 600 even when the file existed. `-o`
  without a file, a third argument or a bad port exit 3 (an `-o` without a file used to exit 1, "needs a look");
  `--help` no longer prints `set -u`. An incomplete run prints the server's own reason (`sudo: ...`, no python).

### live_survey.py, selftests
- live_survey.py: its known sizes are the tool's `KNOWN_IMPLANT_SIZES` (+63312, 67464, 67480). No harness.
- r9-check.sh, key-swap.sh and entry-window.sh `--selftest` set `EBURY_CONF=/dev/null` and a throwaway `EBURY_LOGDIR`
  (removed at the end) before sourcing ebury-common.sh: they no longer read the operator's config (which holds the
  site's stolen-key prefixes) or create `~/ebury-cure-runs`. Checked with a config that prints when it is sourced.

### Docs (SKILL.md, README.md, references/, assets/config.example.sh)
- SKILL.md: the 1.8.5 row; `check-host.sh` in Phase 0 and the file table; build the host list from every source; the
  cured host's root password right after the verify (off-host, `chpasswd` on stdin, `passwd -S`, never in logs or
  transcripts), then key-only root and a fleet-wide search for `Accepted password for root`; re-infected hosts and
  their alert channel; first installs on never-infected hosts; r9's UID-0 accounts; version 2.0.9.
- implant.md: the 1.8.5 build (size, socket, helper names, structure; no sample hash: builds differ per host);
  ebury_deep finds every known implant size; MariaDB's commented `LD_PRELOAD=`; snap's `bindtextdomain.so`; modules
  compiled on the host; several allow-maps lines per path; decblob.py has no 1.8.5 preset.
- post-cure.md: sample look-ups by hash only, never an upload; re-cured hosts' alerting, `alert=NONE` vs
  `alert=HARD-CODED` and post-cure.sh's new `!!` timer lines; first install of the daily check on a host that needs no
  cure; `from=` keys and the `correct key but not from a permitted host` line; API tokens survive a password change;
  billing and provisioning hosts as a credential store; easy-to-miss secrets; cPanel's `000-cpanel-options.conf` and
  WHM password logins; log wiping after password logins (the journal was the intact record); UID-0 accounts; any
  known implant size in the triage list.
- traps.md: dnf-makecache vs pkg_busy; CentOS 7 platform-python 2.7 rejects `-I`; aarch64 (no package check; x86_64
  syscall numbers: 89 is `acct` there).
- README.md, rewritten for a public audience: a safety warning; "Quick check without Claude" with check-host.sh, its
  verdicts and exit codes; install as a skill from the public URL; requirements; which scripts change a host (the old
  "read-only by default" line was wrong for gen-dry/node-dry, gen-apply, gen-finish, post-cure, vmcycle, the
  rs-templates); layout incl. check-host.sh and live_survey.py; every offline test; reporting; license status.
- assets/config.example.sh: every value ships empty (OPERATOR_IP, CLEAN_HOST, EVIDENCE_HOST, SSH_KEY, samples), so an
  unedited copy fails the existing STOP checks instead of pointing at documentation addresses; it lists every variable
  the scripts read from it and the per-run settings.

### Public release clean-up (no behaviour change)
- Incident details generalised in SKILL.md, references/, comments, the rs-templates and older CHANGELOG entries: host
  counts, dates, session ids, a host-specific monitoring state, the pointer to a private history and its fleet keys.
  The provenance texts of KNOWN_GOOD / KNOWN_BAD and one info line of the tool no longer carry host counts or panel
  names (no test depends on them).
- Tests and fixtures use synthetic dates instead of an incident's first-infection date (`2020-01-01` in
  test_live_cure_v2.py, test_sweep_verdict.sh and r9-check's selftest); the eval fixtures get a synthetic implant
  sha16, shifted dates and session ids, and a generic host name. Graders are unchanged.
- The attacker IOCs stay: the Ebury operator keys, the nerat/widdow key and paths, the helper socket names.

### Tests
- test_live_cure_v2.py, 216 PASS lines (198): `test_209_ebury_185` (size class, IOC tables, MASQUERADE; a dry run with
  the implant at 67480 B, `/proc/net/unix` on `@tmp-l0UBpc2Emb` and the helper as `systemd-udevd` / exe `udevadm` in a
  root session scope: helper, AUTO, SIGKILL; an `insmod` / exe `kmod` look-alike stays manual; the kill run stops and
  kills the helper without a token and leaves the look-alike alone), `test_209_unit_comments` (the MariaDB fixture
  reproduces 2.0.8's `#` value; `#` and `;` lines, no value across a line, backslash continuations, open shell quotes,
  an apostrophe in a trailing comment;
  a dry run: the commented unit, `/etc/environment` and profile.d lines are silent, a real LD_PRELOAD unit is still
  hard); `test_208_builtin` checks VERSION 2.0.9. Against 2.0.8 every new check fails (`test_209_unit_comments`
  crashes: no `uncomment`).
- test_sweep_verdict.sh 76 (63): two `<N>-byte keyutils file` lines are INFECTED (67480 was `review(deep)` before);
  the alert column for `yes`, `hardcoded`, `no`, a missing line, a disabled timer and no install; `DAILY_SH`'s alert
  probe run on fake files (alert.conf, a URL in the wrapper's code, a URL only in a comment, the bundled wrapper).
- r9-check selftest 93 (84): `uid0_of` (two extra UID-0 accounts, `00` counts, GID 0 alone, a non-numeric UID and a
  short line do not; a normal passwd; a symlinked passwd is not read; an account after the first MiB of a 30 000-line
  passwd: `rd FILE [MIB]` now takes a size, 64 MiB for passwd), `uid0_homes`, the r9main and ct_scan calls.
- post-cure selftest 14 (new; 5 of them for `ev_match`: equal, different, empty, short and non-hex values).
- check-host selftest 30 (7): verdicts incl. `@tmp-l0UBpc2Emb`, a 67480-byte line and a refused `sudo -n`; argument
  errors exit 3 with a stub ssh that must not run; the server command under bash, csh and tcsh with stub
  python/sudo/id (root, not root, python 2.7 only, no python); remote mode end to end with a stub ssh (clean -> 0, an
  IOC socket -> 2, five sections, key-only options, `-p` only with a port).
- key-swap 40 and entry-window 10: unchanged counts, now hermetic.

### Not done
- decblob.py has no 1.8.5 preset: it needs the blob offsets of a sample, which the repository does not carry.
- No sha256 of a 1.8.5 sample is in the repository: every build differs in a few bytes per host, a hash finds nothing
  elsewhere and identifies the victim.
- post-cure.sh's other paths and check-host.sh's ssh and local runs are not run here (no host); `bash -n` only.
