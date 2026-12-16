# The implant: families, IOCs, behaviour

## Contents
1. Families and IOCs
2. How hiding works (why ordinary commands lie)
3. LD_PRELOAD re-injection
4. The helper and respawn
5. What is NOT hooked (why the repair works)
6. Operator access and what is stolen
7. False positives (and `/etc/ebury-check/allow-maps.txt`)
8. Detection logic in the bundled detectors
9. Static analysis of a new sample

## 1. Families and IOCs

| Build | File | Size | Socket | Notes |
|---|---|---|---|---|
| Ebury 1.8.4a (2026) | hidden setuid `libkeyutils.so.1.X.2` next to the genuine `.1.X`; link `libkeyutils.so.1` -> `.2` | 64600 B | `@tmp-AXavD9MZ6M` | the same binary on every host; only 8 bytes differ (0x168-0x16f, build-id prefix), so every sha256 is different - **never hunt by hash** |
| Ebury 1.8.5 (2026) | same layout as 1.8.4a (hidden setuid `.2`, link re-pointed, 36 interposed libc exports) | 67480 B | `@tmp-l0UBpc2Emb` | 1.8.4a code with small changes: helper names `blockdev`/`insmod` (exe `kmod`) next to the older ones, a new environment variable `H=`, `RequiredRSASize 2048` in the backdoor session, no persistence of its own. Planted on hosts cured days before, through root password logins with passwords stolen before that cure. Builds differ in 8 bytes, like 1.8.4a. Helpers seen as `anacron` and as `systemd-udevd` (exe `udevadm`) in the root login's session scope. Tool >= 2.0.9 kills the helper as AUTO (2.0.8: `unknown-socket`, token only); decblob.py has no preset |
| Ebury 1.8.3 (an earlier wave) | same layout | 63368 B (63328, 63312 older) | `@event-0YsOG9WSOE`, `@event-<10 alnum>` | often already deleted on disk but still mapped by old daemons (anacron, auditd, udevd, screen sessions) |
| 2024 build | may sit in `tls/`/hwcap dirs (`/usr/lib64/tls/libkeyutils.so.1.8`) | 57808 B | not recovered | renames its own preload path, inert switch is `S=` not `I=`, helper spawns from any euid-0 process |
| Trojan loader family (2020-2022) | a **genuine-named** `libkeyutils.so.1.5` (15688 B, sha256 `995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987`, rpmdb record forged) that dlopens `/usr/lib64/libkeystats.so` | 40224 B (per-host build, different sha each) | `@UDEV-<6-12 alnum>` (`@UDEV-4kAmkRW3`) | CentOS 7. **No hidden .2 file**: hidden-file detectors say clean. Companion `libllz564` (67464 B, mapped deleted) on SolusVM nodes. Infections can be years old: date `FIRST_INFECTION` by the earliest ctime |

Other indicators:
- mtime of the implant/link is faked (copied from the package); **ctime is the real infection time**.
- ELF SONAME of every implant is `libkeyutils.so.1`; the file exports ~35 libc functions (open, fopen, stat family,
  readdir, readlink, realpath, execve family, posix_spawn, system/popen, connect).
- Hidden root helper whose `/proc/PID/exe` is a genuine binary (acpid, rsyslogd, systemd-udevd, crond, anacron, auditd,
  arpd, udevadm, sync, hostname, atd; 1.8.5 also `blockdev` and `insmod`, exe `kmod`), usually in the `ssh(d).service`
  cgroup or a logind session, environ = `LD_PRELOAD=<libcrypto> <implant> libz.so.1 libresolv.so.2` (the tail
  `libz.so.1 libresolv.so.2` stays visible).
- `/dev/shm/k`, NUL-wiped regions in `/proc/PID/environ`.
- systemd drop-ins `/run/systemd/system/<unit>.service.d/50-Environment.conf` or transient units in
  `/run/systemd/transient/` with `LD_PRELOAD=libkeyutils.so.1` - created when someone ran `systemd-run` from an infected shell.
- Attacker keys built into the tool and r9-check.sh (they do not depend on the incident): `SHA256:KlICz/B59619…` (Ebury
  operator rsa), `SHA256:OfLY0uF9…` (operator ed25519), `SHA256:YQmy1hKF` and body `AAAAIP13pPAm` (nerat/widdow attacker
  key). Your own stolen keys and unknown keys are **site IOCs** (below); they never go into the code.

### Site key IOCs (`STOLEN_KEY_FPS`, `FIRST_INFECTION`)
Set them in the operator config (`assets/config.example.sh`). gen-dry.sh and node-dry.sh write them, right after copying
the tool, to `/root/ebury-cure/key-iocs` (root, 0600, written atomically, sha256 compared with the local text). An
empty `STOLEN_KEY_FPS` or `FIRST_INFECTION` is a STOP in gen-dry.sh and node-dry.sh, and an empty `STOLEN_KEY_FPS` in
r9-check.sh (before the host is touched; without `FIRST_INFECTION` r9 lists cron/at/rc without a date filter and warns)
unless `NO_SITE_IOCS=1` is set: running with the built-in attacker keys only must be an explicit choice. With
`NO_SITE_IOCS=1` and both empty nothing is written, and the driver says so. The tool reads that file on every run (dry
run, apply, `--verify`): `--key-iocs FILE` names another one, otherwise `key-iocs` next to the tool is used when it
exists (not when the tool is piped over stdin). When the config is empty but an older key-iocs is still on the host, the
driver warns: the tool keeps reading it until you remove it. r9-check.sh and entry-window.sh match the same validated
config list.
- One entry per line: `PREFIX KIND LABEL`. PREFIX is `SHA256:` plus 4-43 fingerprint characters (`ssh-keygen -lf`), or
  a key-body fragment that starts with `AAAA`, has 12+ characters and is specific to one key (not inside a key-type
  header such as `AAAAC3NzaC1lZDI1NTE5AAAAI`, and at least 6 characters past one; the header includes the RSA exponent
  and modulus length, and is worked out for any type, exponent and size when the fragment starts the key). KIND:
  `attacker` (hard finding everywhere), `stolen` (your own key that was on an infected host or in an infected ssh-agent:
  hard, or a review item when the authorized_keys line restricts it with `from=`), `review` (an unknown key: always a
  review item). LABEL is free text and may be empty; the tool appends ` (site key-iocs)` to it.
- `since YYYY-MM-DD` = the first infection on this fleet (`FIRST_INFECTION`; the tool's `--since` overrides it). With a
  date, a root authorized_keys file modified since then is a review item; without one that check is skipped and an
  info line says so. Pick the EARLIEST implant or companion ctime you know (the trojan loader family dates from 2021/2022).
- The drivers refuse a malformed entry (STOP before the host is touched). The tool prints a `warning:` for a malformed
  line and ignores it, and refuses the whole run (`RESULT: REFUSED ...`, exit 2, nothing scanned) when the file is not a
  regular root-owned file, is writable by group or others, is larger than 1 MiB, or an explicit `--key-iocs` file is
  missing. The dry run and verify print `info: site key IOCs from ...` and `info: first infection ...` lines.

## 2. How hiding works

The implant hooks the libc open family, stat family, readdir, readlink/realpath and connect, gated by an internal
"hiding active" flag:
- `/proc/net/unix` read through libc: the helper socket line is removed. `connect()` to the helper address returns a
  fake ECONNREFUSED.
- `/proc/PID/maps|smaps` read through libc: implant lines are dropped or renamed to the genuine library.
- `stat`/`open` of the implant inode: ENOENT, or redirected to the genuine file when reached through the link.
  So `sha256sum` of the implant prints the genuine hash, and `rpm -V`/`dpkg --verify` see the genuine file.
- `readdir` hides the entry with the implant's name+inode and the helper's `/proc/<pid>`.
- `readlink`/`realpath` strip `.2` for the recorded link.
- `ldconfig -p`/`-v`, `strace` output and `debugfs` are filtered too.

Not hooked: `opendir`, `scandir`, `getdents64`, `fstat`, `openat` with a dirfd or O_CREAT, `fstatat` with
AT_SYMLINK_NOFOLLOW, and glibc's `syscall()`. That is why raw syscalls through ctypes see the truth.

## 3. LD_PRELOAD re-injection

Every exec hook (execve/execv*/posix_spawn*/system/popen) adds `LD_PRELOAD=libkeyutils.so.1` (the SONAME link name,
never the `.2` path) to the child's environment, then the child's constructor zeroes the string in place. `env -i` does
not help (env's own execvp is hooked); `systemd-run` gets `--setenv=LD_PRELOAD=libkeyutils.so.1` injected. Consequence:
**every program run from an infected session is infected** until the link points at the genuine library. After the
relink, the same re-injected name resolves to the genuine library and is harmless.

## 4. The helper and respawn

The helper is spawned only from the constructor of a root process whose exec name starts with `ssh` and that has
libcrypto loaded, and only when `bind()` on the abstract name succeeds (no helper alive). There is no timer, no
inotify and no file re-creation code. So:
- kill the helper only **after** the relink (otherwise the next sshd-session respawns it);
- after the relink, a respawn from an old infected root ssh process would run the genuine library, i.e. a plain daemon;
- the tool's `--watch` + a fresh login inside the watch proves no respawn path is left.

## 5. What is NOT hooked

rename/renameat2, unlink, symlink, link, chmod/chown, truncate, write, kill, ptrace, `syscall()`. The implant contains
no code that re-creates its file or link. Therefore the repair (`renameat2` into a quarantine, `symlinkat` + `renameat`
over `libkeyutils.so.1`, kill/pidfd) cannot be blocked. The only real race is ldconfig, which re-points the SONAME link
at the highest version - the `.2` - while it still sits in a library directory. Move it out of every ld.so directory.

## 6. Operator access and what is stolen

- Embedded operator keys plus sshd overrides (UsePAM no, LogLevel QUIET, ForceCommand) give a silent root login that
  writes no auth log entry ("backdoor sessions" in `ssh(d).service`, not a logind scope).
- Stolen: SSH passwords (sshd), keys loaded in ssh-agent, private keys read by OpenSSH binaries, host keys, mail
  passwords (dovecot auth, exim link libkeyutils via krb5/gssapi), anything typed into an infected root shell.
- The library is loaded into everything linking libkeyutils (via krb5/gssapi/curl/libssl on EL7): sshd, sshd-session,
  dovecot, exim, httpd, php-fpm, cpsrvd, qemu, libvirtd, postfix, NetworkManager, dhclient, auditd and more.

## 7. False positives

- rpm upgrade leftovers `path;<hex>` (e.g. `/usr/sbin/rsyslogd;6ae90870 (deleted)`, `libc-2.17.so;68daf3e0`): processes
  started before an update keep the old inode, and a 3.10 kernel (EL7) shows it under rpm's temporary name; `<hex>` is the
  rpm transaction id (= the package's INSTALLTID, `printf %x $(rpm -q --qf %{INSTALLTID} -f PATH)`). Since 01.12.2026
  ebury_maps reports them as NOTEs when its gates pass (see the header of `ebury_maps.py`); credential-handling programs
  (sshd, ssh*, login, su, sudo, passwd...) stay FLAGged until the deleted file's sha256 (read through
  `/proc/PID/map_files/<start-end>`, unpadded hex) matches the official old package and is listed in
  `/etc/ebury-check/allow-maps.txt` as `<sha256> <path;hex>` - or until the holder is restarted.
- An update can be missing from yum.log / `yum history` when it was run with dnf on EL7 (dnf keeps its own log and
  history); check `/var/log/dnf.log` and the journal around the INSTALLTIME before suspecting tampering.
- Date-versioned libraries (`libgcc_s-14-20251022.so.1`), merged-/usr paths, PECL modules, bun/opencode temp `.so` files.
- Modules compiled on the host (`pecl install` / phpize into `/usr/local/lib/php/<api>/`, a driver built from source)
  are unowned code: ebury_maps FLAGs them. Check the source archive against its upstream checksum and that the
  installed file is the build output, then list it in allow-maps.txt; every rebuild changes the hash and alerts again.
- Packed vendor programs run from anonymous memory with an ELF header (LiteSpeed Enterprise `lshttpd`, UPX-packed tools):
  ebury_maps FLAGs them (packed miners look the same). After verifying the binary, list the sha256 of the program's
  executable in `/etc/ebury-check/allow-maps.txt` (below); a vendor update changes the path and the hash and re-FLAGs it.
- systemd-sandboxed services (own mount namespace, host root) are scanned since 01.12.2026; they expose upgrade leftovers
  in versioned directories (`/usr/lib64/NetworkManager/1.54.3-3.el9_8/`) and release strings that change shape
  (`libsystemd-shared-257-23.el10_2.2.alma.1.so` -> `...257-33.el10.alma.2.so`); the sibling rule covers both.
- The kernel's `bpfilter_umh` helper (parent kthreadd, pid 2) maps `/bpfilter_umh` or `/ (deleted)` on a 00:xx device and
  runs it as its exe: genuine. ppid 2 alone proves nothing: a core_pattern or uevent_helper helper gets kthreadd as parent too.
- `NOTE credential-handling program replaced by an update but still running` (sshd master, a console `login`): not Ebury, but
  the update is not in effect until that process restarts; a forgotten root console login stays for years.
- Erlang/RabbitMQ (`/memfd:vmem`), .NET (`doublemapper`), V8/Chromium, libffi map executable memfds: NOTE when the program
  is packaged (or in a container), FLAG when an unpackaged program uses a JIT name.
- Chroots in the host mount namespace: maps paths carry the jail prefix. A bind-mounted jail directory (cPanel virtfs,
  named-chroot) is judged as the host file; a copy (jailkit, Debian postfix NSS libraries in /var/spool/postfix) is fine
  when identical to the packaged file, a NOTE when stale, a FLAG with an Ebury marker; code in the jail's /tmp or /etc is
  a FLAG. pip/npm upgrades leave old native modules under /usr/local/lib/python3.X or node_modules: NOTE (restart).
- snap applications run with `LD_PRELOAD=/snap/<name>/<rev>/.../bindtextdomain.so` (a helper library inside the
  read-only snap): ebury_deep `!! LD_PRELOAD/LD_AUDIT in env`. Harmless when the path is inside an installed snap's own
  directory; anything outside `/snap/` is not.
- The loose pattern `\.so\.1\.[0-9]+\.2` matches CentOS 7's genuine `libudev.so.1.6.2`; use `libkeyutils\.so\.1\.[0-9]+\.2$`.
- krb5 legitimately references libkeyutils; an "upgrade remnant" is only harmless if its SONAME is not libkeyutils.
- MariaDB's stock `mariadb.service` ends a commented example with `"LD_PRELOAD=`: tool 2.0.8 took the next comment line
  as its value, a hard `PERSISTENCE` finding where the unit comes from MariaDB's own repository and a review item
  elsewhere. 2.0.9 ignores whole-line comments (`#`, `;`) in unit and environment files.

**`/etc/ebury-check/allow-maps.txt`** (read by ebury_maps): `<sha256> <path>` per line, exactly two fields (paths with
spaces cannot be listed), `#` comments. Root-owned, mode 600. Write an entry only on a host verified clean (on an
infected one `sha256sum` reads through libc and lies) and only after checking the file against its vendor or official
package. No script writes this file. Several lines may name the same path (ebury_maps 2.0.9; older copies keep only
the last line of a path): when a vendor ships a new build under the same versioned name (LiteSpeed rebuilds
`lshttpd.<version>` as build 2, 3, ...), check it against the vendor's archive and add its line next to the old one,
or the host alerts every day after the update.
- Packed program: the path is the program's exe as the kernel resolves it, i.e. the versioned binary, not a symlink to
  it (LiteSpeed: `/usr/local/lsws/bin/lshttpd.<version>`, not `lshttpd`). An exe that shows ` (deleted)` never matches.
  `p=$(readlink /proc/PID/exe); echo "$(sha256sum < "$p" | cut -d' ' -f1) $p" >> /etc/ebury-check/allow-maps.txt`
- Deleted rpm leftover `path;<hex>` (credential-handling programs): hash the deleted file through map_files, compare it
  with the same file from the official OLD package (fetched and signature-checked on a clean host, official-hashes.md),
  and only then add it:
  `r=$(awk '$6 == "/usr/sbin/sshd;6ac3b9c6" {print $1; exit}' /proc/PID/maps); sha256sum < /proc/PID/map_files/$r`
  -> `echo "<that sha256> /usr/sbin/sshd;6ac3b9c6" >> /etc/ebury-check/allow-maps.txt`. map_files names use unpadded
  hex while maps pads to 8 digits; they differ only for addresses below 0x10000000. Restarting the holder (with the
  owner's OK) is simpler and removes the leftover for good.

## 8. Detection logic in the bundled detectors

| Detector | Finds | Misses |
|---|---|---|
| `ebury_check2.py` | hidden keyutils files/links/PIDs (raw vs libc listing) in every lib dir and its hwcap/tls subdirectories (3 levels); any keyutils file in a hwcap/tls dir; the known trojan `libkeyutils.so.1.5` hash | the hidden-file comparison sees nothing when its own process is not hooked: under the timer (started by PID 1), or a re-pointed link with the `.2` left on disk (ebury_deep and the tool's `--verify` do not depend on the hook); the trojan loader family apart from the known hash (nothing hidden) |
| `sockets.py` | `@tmp-`, `@event-`, `@UDEV-` sockets in raw /proc/net/unix | helper already dead |
| `ebury_maps.py` | executable mappings not owned by any package, incl. deleted (EL7 `path;<hex>` rpm leftovers are NOTEs when the gates in its header pass, never for credential-handling programs); deleted keyutils/keystats files at a packaged path that differ from the installed one; Ebury markers in any deleted packaged file; executable memfd (ELF content always, JIT names only in packaged programs); anonymous code that starts with an ELF header (packed/reflective programs); deleted code outside the system dirs that no longer exists; code in dirs that never hold code; files named `... (deleted)`; mounts over /proc/PID | containers (another root) get only the memfd / anonymous-ELF / temp-dir checks; present unowned code in vendor trees (/usr/local/cpanel, /opt) is not judged; a loader that wipes the ELF header; a root attacker can pick container mode with chroot+unshare; without a package database (`rpm -qal` fails or lists < 1000 files) only the memfd/anonymous-ELF/temp-dir checks run and it prints `RESULT: clean-partial (no package database)` |
| `implant_maps.py` | every process in every namespace mapping `libkeyutils.so.1.X.2`, libkeystats, llz564, quarantined or EBURY-named files | an implant under a genuine name with no companion (use the tool's `--verify --deep`) |
| `ebury_deep.py` | every libkeyutils file directly (setuid/setgid, `.2`, a known implant size: 64600, 67480, ... B, hwcap/tls dirs; the known trojan hash always; with `/etc/ebury-check/trusted-sha256` every libkeyutils file must be listed there or match its rpm/dpkg digest: `!! libkeyutils file not trusted`), package checksums via raw reads, unowned libs, preload/env, hidden sockets keyed by (inode, path), modules, raw-vs-libc walk incl. /usr/lib64 | slow; core package checksums are dpkg-only; without the trusted file a forged rpmdb record that matches a trojan other than the known hash passes (a digest mismatch is only an INFO line) |
| `ebury_live_cure_v2.py --verify [--deep]` | everything above plus persistence, keys, PAM, transient units, distrusted genuine-named libraries | needs `--expect-sha256` or `/etc/ebury-check/trusted-sha256` on hosts with a forged rpmdb |

## 9. Static analysis of a new sample

Run these only on the isolated evidence host (no outbound traffic), never on a fleet host. They read the sample's bytes;
nothing is executed, loaded or imported, and no existing output is overwritten (`scripts/analysis/`):
- `elfparse.py SAMPLE [all|json] [OUT_DIR]`: program headers, NEEDED/SONAME, version info, init/fini arrays, dynamic
  symbols (the exports show which libc functions the implant interposes) and relocations.
- `decblob.py SAMPLE OUT_DIR [--preset 1.8.4a|1.8.3 | --offset --length --seed] [--mult --add]`: decrypts the config blob
  (the names the constructor resolves at run time) with the implant's LCG, one dword at a time:
  `x = (x * 0x41c64e6d + 0x3039) mod 2^32; dword ^= x`. Known builds (file offset, length, seed): 1.8.4a (64600 B)
  `0xdfa0 0x151c 0xcf4ffdb1`; 1.8.3 (63368 B) `0xdb40 0x14ac 0xf8d89d2a`. Without a preset it tries both and prints
  `RESULT: matches the <build> layout` or `UNKNOWN build`. 1.8.5 (67480 B) has no preset yet: take offset, length and
  seed from its constructor in the decompiled code. Writes `OUT_DIR/<sample>.blob-0x<offset>.bin`.
- Ghidra headless with `DecompileAll.java` (output directory as the script argument):
  `analyzeHeadless <proj> tmp -import SAMPLE -scriptPath <skill>/scripts/analysis -postScript DecompileAll.java OUT_DIR
  -deleteProject` writes `<name>.c` and `<name>.symbols.txt`.

A sample of another size, differences spread over the file (not the 8 build-id bytes or one small config range), or a
blob that does not decrypt to readable names with the known parameters is an UNKNOWN build: analyse it before calling
a host cleaned.
