# Detectors: changes of 01.12.2026, 02.12.2026 and 03.12.2026

These are the read-only daily detectors (`ebury_check2.py`, `ebury_deep.py`, `ebury_maps.py`, `implant_maps.py`,
`sockets.py`) and their wrapper `ebury-daily-check`, which the timer runs. The tests in `tests/` contact nothing and
need no Linux, but they do need Python >= 3.8. Run every test with:

```
for f in scripts/detectors/tests/*.py; do python3 -I "$f" || echo "FAILED: $f"; done
```

**Before a deploy:** the detectors also run under python2.7 (`python -E -s`, CentOS 7) and python 3.6. No test here can
run python2.7. Run all five read-only under python2.7 on one EL7 host or in a centos:7 container. Then compare the
RESULT lines with a python3 run. Copies already installed in `/usr/local/lib/ebury-check` keep the old behaviour until
they are replaced. Do not start `ebury-check.service` right after a deploy, because it can send an alert.

## 01.12.2026

### ebury_check2.py
- Raw-only names get a 0.5 s re-check, the same as hidden PIDs. A busy MariaDB creates and drops `#sql-temptable-*` in
  `/tmp` between the raw listing and the libc listing, which gave a false HIDDEN FILE on a cPanel host.

### ebury_deep.py
- `/proc/net/unix` is compared socket by socket, not line by line, with a 0.5 s re-check. RefCount and St change on
  live connections, and short-lived connections (cPHulk) open and close between the two reads.
- Raw-only names that the walk finds get a re-check after the walk (busy `/tmp`, `/run`, `/home`).

### ebury_maps.py
Three adversarial review rounds took place on the same day.
- **EL7 rpm upgrade remnants.** A 3.10 kernel shows the old inode under rpm's temporary name, e.g. `/usr/bin/bash;6ac3b9c6 (deleted)`.
  Such a remnant is a NOTE only when every gate in `rpm_remnant()` passes:
  - the path is packaged;
  - the suffix is not newer than the package's INSTALLTID;
  - the oldest holder started before that transaction;
  - a holder runs the file as its program;
  - there is no Ebury marker.

  Credential-handling programs are never excused this way (sshd, ssh*, login, su, sudo, passwd...). They need
  `<sha256> <path;hex>` in `/etc/ebury-check/allow-maps.txt`.
- `map_files` names are not zero-padded, so EL7 executables at 0x400000 can now be read. Remnants up to 64 MiB are parsed.
- **Processes in another mount namespace.**
  - Processes that share the host's root are scanned in full: systemd PrivateTmp/ProtectSystem services,
    `unshare -m`, chroot.
  - Processes under another root (containers, CageFS) get only the checks that need no package database: executable
    memfd, anonymous executable memory that starts with an ELF header, and code under temp dirs.
- **Code outside the system dirs is now FLAGged in these cases:**
  - deleted code that no longer exists at its path;
  - code in directories that never hold code (`/etc`, `/var/spool`, `/run`, `/dev`, files directly in `/`);
  - files named `... (deleted)`;
  - mounts over `/proc/PID`.
- **Other new cases:**
  - Jails: a bind-mounted jail is judged as the host file. Jailkit and postfix copies are compared with the
    packaged file.
  - pip/npm module remnants are NOTEs.
  - Packed programs are allowlisted by the sha256 of their exe (LiteSpeed).
  - An error while scanning one pid is a FLAG, not a crash.
- Without a package database, the checks that need none still run (before, the detector printed `SKIPPED`).

### tests/
- `test_ebury_maps_rpm.py`: 58 checks of the rpm remnant rule, run on functions lifted out of the detector with `ast`.
- `test_ebury_maps_world.py`: 81 whole-script cases that run against a simulated `/proc` and rpm.

## 02.12.2026

### hwcap/tls directories, trusted-sha256, the known trojan (gap review #6)
- **ebury_check2.py**
  - The lib dirs' hwcap subdirectories are scanned: `tls`, `haswell`, `x86_64`, `sse2`, `avx512_1`, `i686`,
    `atomics`, `glibc-hwcaps/<any sane name>`.
  - They are found in the raw listing, so a hidden one is entered too. Symlinks are never followed. The scan stops
    at 3 levels, because glibc's deepest legacy path is `tls/haswell/x86_64`. Only those names are entered, so the
    runtime stays flat.
  - The hwcap subdirectories get the hidden-file scan and the `libkeyutils.so.1` raw-vs-libc link check.
  - `FLAG keyutils file inside a hwcap/tls directory`: any keyutils file there is a FLAG (the same rule as the cure
    tool). The 2024 build sat in `/usr/lib64/tls`.
  - `FLAG known trojan libkeyutils`: a regular `libkeyutils*` file in a lib dir whose sha256 is in `KNOWN_BAD`
    (`995096...`, the trojan `.1.5` behind a forged rpmdb record). This is the same table as the cure tool.
- **ebury_deep.py**
  - Section 1 covers the same hwcap subdirectories. A keyutils file there gives
    `!! keyutils file inside a hwcap/tls directory`.
  - New section 1b checks every regular `libkeyutils*` file:
    - A sha256 in `KNOWN_BAD` is always `!! known trojan libkeyutils`, even when a forged rpmdb record matches it
      or the trusted file lists it.
    - With `/etc/ebury-check/trusted-sha256` present (written by the cure tool), the file must be listed there under
      its own name, or match its package digest: dpkg md5sums, or rpm `FILEDIGESTS` with the algorithm taken from
      the digest length. Otherwise it gives `!! libkeyutils file not trusted: ...`. A package update keeps the
      digest valid.
    - Without the trusted file, a digest mismatch is only an `INFO` line. An info line also says that only the
      trojan table was used.
  - Walk roots: `/usr/lib64` with depth 2 is added (EL `tls/`, `glibc-hwcaps/`, `security/`), and so is every hwcap
    dir that section 1 found. A directory reached from two roots is listed once, and a candidate is reported once.

### Hidden sockets with kernel.kptr_restrict=2 (#28)
- ebury_deep keys `/proc/net/unix` lines on `(Inode, Path)` and keeps the 0.5 s re-check.
- The 01.12 key was the Num column. The kernel prints Num with `%pK`, which is all zeros under `kptr_restrict=2` or for
  a reader without CAP_SYSLOG. Every socket then had the same key, so a hidden socket was never reported.

### python2.7 and non-UTF-8 names (#32, found while writing the tests)
- **ebury_check2.** The 01.12 re-check dropped hidden names that are not valid UTF-8. Raw names were decoded with
  `replace`, so `raw_stat()` of the re-encoded name failed. Names now keep their bytes: surrogateescape on python 3,
  bytes on python 2. The libc listing is normalised the same way, and output is ASCII-escaped.
- **ebury_check2.** The hidden-PID re-check uses a raw stat instead of `os.path.exists()`. A hook that also hides the
  PID from `stat()` no longer drops it.
- **ebury_deep.** `raw_list()` decoded with surrogateescape, which raised LookupError under python 2.7 on the first
  non-UTF-8 name and ended the run without a RESULT. Raw names and link targets now stay bytes on python 2. Printed
  lines are ASCII-escaped: a lone surrogate also crashed python 3 under a strict UTF-8 or C locale.
- **ebury_maps.** `rlist()` and `rlink()` now have the same LookupError -> latin-1 fallback as `rread()` (helper `dec()`).

### Results and logging (#40, #38, #9)
- **ebury_maps**
  - Without a package database and without FLAGs, it prints `RESULT: clean-partial (no package database)` instead of
    `RESULT: clean`. The other RESULT tokens are unchanged.
  - NOTE lines about credential-handling programs and the missing database are printed first, so the 20-note cap
    cannot drop them.
- **ebury-daily-check**
  - The header lists the five detectors and `@event-/@tmp-/@UDEV-`.
  - The alert detail includes `MAPPED ` lines (implant_maps).
  - `RESULT: clean-partial` does not alert. It appears in the logged summary.
  - `NOTE credential-handling ...` and `NOTE no package database ...` lines are logged with `logger -t ebury-check` on
    every run, alert or not.
  - Interpreter: `python3 -I`, else `/usr/libexec/platform-python -I` (EL8 without python3), else `python -E -s`. The
    variable is never empty: an empty one made every detector fail with rc=126.
  - The header shows how to run one detector by hand.
- Header lines: ebury_maps ("rpm and dpkg systems; py2.7/py3"), ebury_deep ("any x86_64 host (py2.7/py3)"; dpkg
  checksums plus per-file libkeyutils digests).

### tests/ (#11, #24, #32)
| File | Checks | What it covers |
|---|---|---|
| `test_raw_detectors.py` (new) | 61 | ebury_check2, ebury_deep, implant_maps and sockets run whole against a simulated kernel: raw syscalls through `libc.syscall`, and a libc view with entries hidden from listings or `stat()`, entries that appear or vanish between passes, and different raw/libc `/proc/net/unix` reads |
| `test_daily_check.py` (new) | 35 | the real wrapper under `/bin/sh`, and also under `/bin/dash` when it is present, with stub detectors and stub logger/curl/timeout/python |
| `test_py27_compat.py` (new) | 23 | python2.7 approximation (details below) |
| `test_ebury_maps_world.py` | 94 (81 before) | rpm `;hex` remnants end to end, and clean-partial |
| `test_ebury_maps_rpm.py` | 58 | unchanged, header updated |

- **test_raw_detectors.py covers:**
  - races, hwcap levels, link mismatches and the known trojan;
  - the trusted-file and digest matrix (rpm and dpkg, including the forged-rpmdb trojan);
  - sockets with an all-zero Num column;
  - the implant_maps and sockets name patterns (`.so.1.N.2 (deleted)`, `@UDEV-` with 6 to 12 characters,
    EBURY-QUARANTINED, and `libudev.so.1.6.2` not matched);
  - non-UTF-8 names.
- **test_daily_check.py covers:**
  - no alert.conf means log only and exit 1;
  - rc != 0 with a clean RESULT alerts;
  - no RESULT alerts;
  - MAPPED, `!!` and FLAG lines reach the alert;
  - clean-partial and the credential-handling NOTE are logged without an alert;
  - an IOC socket alerts, SKIPPED does not, and `--test` works;
  - the interpreter chain in all four states, plus `sh -n`.
- **test_py27_compat.py covers:**
  - a syntax-tree lint for python3-only constructs, with self-tests. It also checks that every `surrogateescape`
    decode is guarded and that the source is pure ASCII;
  - ebury_maps' rlist and rlink against a fake kernel whose bytes behave like python 2.7's;
  - the check2/deep `dec()` under PY2.
- Every new test was checked against the 01.12 detectors and against hand-made regressions (the Num key, no re-check,
  no `MAPPED ` grep, no platform-python, no note logging), and each of those fails at least one test.
- Results on 02.12.2026: every file reports `0 failure(s)`.

## 03.12.2026 (review of the 02.12 set)

### C/POSIX locale under python 3.6 (ebury_check2, ebury_deep)
- The raw side decodes names as UTF-8 with surrogateescape. The libc side called `os.listdir(str)`, which decodes with
  the filesystem encoding: ASCII under python 3.6 with a C/POSIX locale (EL7 python3 3.6.8, Ubuntu 18.04 3.6.9, a
  systemd unit without LANG). A valid UTF-8 name (`caf\u00e9`, Cyrillic file names under /home) then read differently on
  the two sides, passed the 0.5 s re-check and became a false `HIDDEN FILE` (daily alert). A directory with a non-ASCII
  name could not be listed through libc at all, so a file hidden inside it was missed.
- Now both sides are bytes decoded the same way, whatever the locale: ebury_check2 `lib_list()` and its libc
  `readlink`, ebury_deep `walk()` and the re-check (`lib_names()`). The libc calls themselves (readdir, readlink) are
  unchanged.
- ebury_deep read the libc view of `/proc/net/unix` in text mode: a non-UTF-8 socket path (or any non-ASCII byte under
  a C locale on 3.6) raised UnicodeDecodeError, so the run ended without a RESULT ("no result" alert); python 2.7
  compared unicode with bytes (false hidden socket). It is now read through libc `read()` in binary mode and decoded
  like the raw view (`lib_unix()`).

### ebury_deep walk budget
- The walk stops at `WALK_MAX` (40000) directories. The roots ran in list order with /usr/local (all of cPanel) and
  /home (about 70 directories per account at depth 4) before /tmp, /var/tmp, /dev/shm, /run, /boot and the hwcap
  directories: on a shared host with some 500 accounts the budget ran out inside /home, those roots were never compared,
  and the output still said `RESULT: clean`.
- New order: the hwcap directories, /tmp, /var/tmp, /dev/shm, /run, /boot, /etc, /usr/lib64, the multiarch dir and its
  security/, /usr/sbin, /usr/bin, /usr/lib/systemd, /var/lib/dpkg/info, /root, /var/spool, /opt; then /usr/local and
  /home.
- When the budget runs out: `INFO WALK truncated at <dir> after N dirs (budget 40000): ...; roots not reached: ...`,
  and `RESULT: clean-partial (0 findings; walk truncated)` instead of `clean` (with findings still `SUSPICIOUS`).
  The wrapper does not alert on clean-partial but logs the INFO line; sweep.sh shows `partial(deep)`.

### ebury-daily-check
- `--test` no longer hides a real finding: when the detectors found something in that run, the message keeps the
  urgent priority and is titled `<host>: POSSIBLE EBURY (during --test)`. post-cure.sh keeps the timer off then.
- Logs ebury_deep's `INFO WALK truncated` line on every run (like the NOTE lines).
- A failed send logs `alert send FAILED` (it named one push service before; post-cure.sh greps `send FAILED`). The example URL
  in the header is a neutral `https://push.example/...`.

### tests/
| File | Checks | New |
|---|---|---|
| `test_raw_detectors.py` | 73 (61 before) | the libc view of the harness follows `World.fsenc` / `World.textenc` (ASCII = python 3.6 under a C locale): visible UTF-8 names in /tmp, /root and /home are not hidden files, a hidden UTF-8 name and a file hidden inside a non-ASCII directory are still reported, a non-ASCII link target, non-ASCII and non-UTF-8 socket paths (no crash, a hidden socket next to one still found); the walk budget (`run(..., consts={'WALK_MAX': n})`): /dev/shm walked before /home, the cut reported, clean-partial, the hwcap dirs walked even with a budget of 1 |
| `test_daily_check.py` | 39 (35 before) | `--test` with a finding stays urgent and untitled TEST; a truncated walk is logged without an alert; `global fails` in `cases()` (an inline FAIL used to raise UnboundLocalError) |

- Each new case was run against the code before the fix (the str listing, the text-mode socket read, the old root
  order, the old readlink, the old `--test` branch, the old log pattern) and fails there.
- Results on 03.12.2026: every file reports `0 failure(s)`.

### Pre-commit review (03.12.2026)
- **ebury_deep.py**: the `ABSTRACT @tmp- sockets` line (section 5) and the `LDCACHE keyutils strings` line (section 2)
  were bare `print()`s of a list. Python 3 prints a list's printable non-ASCII characters as they are (and U+FFFD from
  the `replace` decode), and python 3.6 under a C/POSIX locale (or a LANG the host has no locale for) writes stdout as
  ASCII: one abstract socket such as `@tmp-café`, which any local user can bind, raised UnicodeEncodeError, sections 6
  (modules) and 7 (the walk) never ran and there was no RESULT (the wrapper then alerted `no result` every day). Both
  lines go through `out()` (ASCII, backslash escapes) like every other line. Python 2 and 3.7+ were not affected.
- **ebury-daily-check**: when the channel refused the alert (`curl -f` failed) the script exited with logger's status 0
  and the unit showed as succeeded. Now it logs `alert send FAILED: <summary>` (post-cure.sh still greps `send FAILED`)
  and exits 1, as without a channel; `ebury-daily-check --test && systemctl enable ...` no longer enables the timer
  after a failed test send.
- tests/: `test_raw_detectors.py` 76 checks (73): `run()` gives the C-locale worlds an ASCII stdout
  (`TextIOWrapper(encoding='ascii', errors='surrogateescape')`, as python 3.6 has) instead of a StringIO that accepted
  any text; new: a UTF-8 and a non-UTF-8 `@tmp-` socket name and a non-ASCII ld.so.cache entry under a C locale (escaped
  line, modules and walk still run, RESULT clean). `test_daily_check.py` 45 checks (39): a failing send exits 1 with the
  summary in the log, also for `--test`; a sent alert exits 0. All new cases fail against the code before the fix.

## 2.0.9 (2026-12-16)

### ebury_deep.py
- A keyutils file of any known implant size is a finding, not only 64600 B: `IMPLANT_SIZES` (the cure tool's
  `KNOWN_IMPLANT_SIZES`: 64600 = 1.8.4a, 67480 = Ebury 1.8.5, 63368, 63328, 57808, 63312, 67464). The line keeps its
  form: `!! <N>-byte keyutils file <path> (size of a known implant build: <build>)`; sweep.sh 2.0.9 matches any `<N>`.
  A 1.8.5 file was already flagged as setuid and as an Ebury-style `.2` file; the size also catches a renamed copy
  without the setuid bit.

### ebury_maps.py
- allow-maps.txt: every `<sha256> <path>` line counts (path -> set of sha256, compared case-insensitively). Before, a
  dict keyed by path kept only the LAST line of a path, so a vendor's old and new build under the same versioned name
  (LiteSpeed `lshttpd.<version>` build 1 and build 2) could not be listed side by side, and the update alerted until
  the line was replaced.
- `IOC_BYTES` gains `l0UBpc2Emb` (the 1.8.5 socket name), like `AXavD9MZ6M`.
- Header and one comment reworded for the public release (no incident details); no behaviour change.

### ebury-daily-check
- Header comment only (public release: it no longer names the incident); no behaviour change. Its sha256 changes, so
  sweep.sh shows `STALE(...,wrapper)` until deploy-detectors.sh replaces it, which it does only where alert.conf has an
  ALERT_URL (a kept wrapper with a URL in its code stays `kept(HARD-CODED URL)`).

### Unchanged
- sockets.py, ebury_check2.py and implant_maps.py: their patterns already match `@tmp-l0UBpc2Emb` and a `.N.M.2` file
  of any size.

### Deploy
- ebury_deep.py, ebury_maps.py and ebury-daily-check changed: sweep.sh shows `det=STALE(deep,maps,wrapper)` until
  `scripts/deploy-detectors.sh` (dry run first, then `APPLY=1`) replaces them. Run the detectors read-only under
  python2.7 first (see the top of this file).

### tests/
| File | Checks | New |
|---|---|---|
| `test_raw_detectors.py` | 81 (76 before) | a hidden setuid 67480-byte `.2` file (size, setuid and `.2` lines), a 67480-byte `libkeyutils.so.1.7` (the size alone), 64600 keeps its line form, 67481 is not a known size; sockets.py reports `@tmp-l0UBpc2Emb` |
| `test_ebury_maps_world.py` | 99 (94 before) | two builds of one path in allow-maps.txt: each excuses its build in either order, a third build matches neither, an upper-case sha256 matches; a deleted `sshd;hex` whose sha256 is on the first of two lines for the path |

- Every new case except the sockets.py one fails against the 2.0.8 detectors (the sockets.py one guards the pattern).
- Results on 2026-12-16: every file reports `0 failure(s)`.
