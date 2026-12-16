# READ-ONLY (rpm and dpkg systems; py2.7/py3). Raw-syscall scan of every process's memory maps for executable mappings of
# files that no package owns, including deleted ones (deleted implants, e.g. an older 2024 build, are found this way).
# Prints FLAG and NOTE lines and 'RESULT: SUSPICIOUS|clean|clean-partial'. clean-partial (02.12.2026) = no FLAG, but the
# package database could not be read (rpm -qal failed or listed < 1000 files), so only the checks that need none ran.
# 01.12.2026: EL7 rpm upgrade remnants ("/usr/bin/bash;6ac3b9c6 (deleted)": a 3.10 kernel shows the old inode under rpm's
# temporary name) are NOTEs, not FLAGs, when every gate in rpm_remnant() passes. Programs: packaged path, the suffix is not
# newer than the package's INSTALLTID, the oldest holder started before that transaction, a holder runs it as its program,
# no Ebury marker, and never for credential-handling programs (sshd, ssh*, login, su, sudo, passwd...): a trojaned copy that
# a later update replaced looks exactly like a remnant. Verify such a file against the official old package and list the
# sha256 of the deleted file in /etc/ebury-check/allow-maps.txt as "<sha256> <path;suffix>". Libraries: the earlier
# sibling rule (or same SONAME as the packaged file) plus the start-time and marker checks.
# 01.12.2026 (blind spots): processes in another mount namespace are scanned in full when their root is the host's
# (systemd PrivateTmp/ProtectSystem services, unshare -m, chroot); processes under another root (containers, CageFS) get
# the checks that need no package database: executable memfd, anonymous executable memory that starts with an ELF
# header (a program loaded without a file), and code under /tmp-like dirs. Outside the system dirs (vendor trees such as
# /usr/local/cpanel and /opt are full of unowned code) only DELETED code that no longer exists at its path, and code in
# directories that never hold code (/etc, /var/spool, /var/log, /boot, /run, /dev, files directly in /), are FLAGged.
import ctypes, os, platform, struct, sys
NR = {'x86_64': dict(openat=257, read=0, close=3, getdents64=217, readlinkat=267, pread64=17),
      'aarch64': dict(openat=56, read=63, close=57, getdents64=61, readlinkat=78, pread64=67)}.get(platform.machine())
if not NR: print('RESULT: SKIPPED arch'); sys.exit(0)
libc = ctypes.CDLL(None, use_errno=True); sc = libc.syscall; sc.restype = ctypes.c_long
def enc(p):
    # a path for a raw syscall. Python 3: undo rread's surrogateescape. Python 2: unicode.encode() would use ascii and
    # raise on a non-ASCII path (review r3); rread decoded it as UTF-8 (or latin-1 when that failed)
    if isinstance(p, bytes): return p
    try:
        return p.encode('utf-8', 'surrogateescape')
    except (LookupError, UnicodeError):
        try:
            return p.encode('utf-8')
        except UnicodeError:
            return p.encode('latin-1', 'replace')
def dec(data):
    try:
        return data.decode('utf-8', 'surrogateescape')
    except LookupError:            # python 2.7 has no surrogateescape (CentOS 7); it is looked up only for non-UTF-8 bytes
        return data.decode('latin-1')
def rread(p, lim=1 << 24):
    fd = sc(NR['openat'], -100, enc(p), os.O_RDONLY, 0)
    if fd < 0: return None
    out = []; tot = 0; buf = ctypes.create_string_buffer(65536)
    while tot < lim:
        n = sc(NR['read'], fd, buf, 65536)
        if n <= 0: break
        out.append(buf.raw[:n]); tot += n
    sc(NR['close'], fd); return dec(b''.join(out))
def rlist(p):
    fd = sc(NR['openat'], -100, enc(p), os.O_RDONLY | os.O_DIRECTORY, 0)
    if fd < 0: return []
    names = []; buf = ctypes.create_string_buffer(65536)
    while True:
        n = sc(NR['getdents64'], fd, buf, 65536)
        if n <= 0: break
        off = 0
        while off < n:
            rl = struct.unpack_from('H', buf.raw, off + 16)[0]
            nm = dec(buf.raw[off + 19:off + rl].split(b'\0', 1)[0])   # 02.12.2026: py2.7 fallback, as in rread
            if nm not in ('.', '..'): names.append(nm)
            off += rl
    sc(NR['close'], fd); return names
def rlink(p):
    b = ctypes.create_string_buffer(4096); n = sc(NR['readlinkat'], -100, enc(p), b, 4096)
    return dec(b.raw[:n]) if n > 0 else None   # 02.12.2026: a non-UTF-8 link target crashed python 2.7 (LookupError)
owned = set(); NODB = False
if rlist('/var/lib/dpkg/info'):
    for f in rlist('/var/lib/dpkg/info'):
        if f.endswith('.list'):
            for line in (rread('/var/lib/dpkg/info/' + f) or '').splitlines():
                owned.add(line)
else:
    import subprocess
    try:
        pr = subprocess.Popen(['rpm', '-qal'], stdout=subprocess.PIPE, stderr=open(os.devnull, 'w'), universal_newlines=True)
        out = pr.communicate()[0]   # Popen, not subprocess.run: works on Python 2.7 (CentOS 7) too
    except Exception:
        out = ''
    owned = set(out.splitlines())
    if len(owned) < 1000: NODB = True   # 01.12.2026: still run the checks that need no package database
def rread_b(p, lim=1 << 23):
    fd = sc(NR['openat'], -100, enc(p), os.O_RDONLY, 0)
    if fd < 0: return None
    out = []; tot = 0; buf = ctypes.create_string_buffer(65536)
    while tot < lim:
        n = sc(NR['read'], fd, buf, 65536)
        if n <= 0: break
        out.append(buf.raw[:n]); tot += n
    sc(NR['close'], fd); return b''.join(out)
BIG = 1 << 26   # 64 MiB: qemu-kvm and other large remnants must stay parsable (01.12.2026)
def elf_dyn(b):
    # 64-bit little-endian ELF only: (DT_SONAME bytes or b'', number of DT_NEEDED), None if unparsable
    try:
        if b[:4] != b'\x7fELF' or b[4:5] != b'\x02': return None
        phoff = struct.unpack_from('<Q', b, 32)[0]; phent, phnum = struct.unpack_from('<HH', b, 54)
        loads, dyn = [], None
        for i in range(phnum):
            t, fl, off, va, pa, fsz, msz, al = struct.unpack_from('<IIQQQQQQ', b, phoff + i * phent)
            if t == 1: loads.append((va, off, fsz))
            if t == 2: dyn = (off, fsz)
        if not dyn: return b'', 0
        strtab = soname = None; needed = 0
        for j in range(0, dyn[1], 16):
            tag, val = struct.unpack_from('<qQ', b, dyn[0] + j)
            if tag == 0: break
            if tag == 1: needed += 1
            if tag == 5: strtab = val
            if tag == 14: soname = val
        if soname is None: return b'', needed
        so = None
        for va, off, fsz in loads:
            if va <= strtab < va + fsz: so = off + (strtab - va); break
        if so is None: return None
        o = so + soname; return b[o:b.index(b'\0', o)], needed
    except Exception:
        return None
def elf_soname(b):
    # DT_SONAME as bytes, b'' if the object has none, None if unparsable
    r = elf_dyn(b)
    return None if r is None else r[0]
def elf_info(b):
    # (is_program, soname, n_needed), None if unparsable. A program is ET_EXEC, or has PT_INTERP and no SONAME (PIE);
    # glibc's libc/libpthread have PT_INTERP AND a SONAME: libraries. The caller must not trust this alone for a remnant:
    # its headers are the attacker's choice (a static-pie trojan is ET_DYN without PT_INTERP), so rpm_remnant() also
    # asks whether the PACKAGED file is a program and whether a holder runs the inode (review 01.12.2026).
    r = elf_dyn(b)
    if r is None: return None
    try:
        et = struct.unpack_from('<H', b, 16)[0]
        phoff = struct.unpack_from('<Q', b, 32)[0]; phent, phnum = struct.unpack_from('<HH', b, 54)
        interp = any(struct.unpack_from('<I', b, phoff + i * phent)[0] == 3 for i in range(phnum))
    except Exception:
        return None
    return (et == 2 or (interp and not r[0])), r[0], r[1]
def exe_is(pid, dev, ino):
    # does /proc/PID/exe refer to this very inode (maps dev "fd:00" hex major:minor + inode)? Names can collide.
    try:
        st = os.stat('/proc/%s/exe' % pid)
        maj, mi = dev.split(':')
        return st.st_ino == int(ino) and os.major(st.st_dev) == int(maj, 16) and os.minor(st.st_dev) == int(mi, 16)
    except (OSError, ValueError, AttributeError):
        return False
def norm(p):  # merged-/usr aliases
    c = {p}
    for a in ('/lib/', '/lib64/', '/bin/', '/sbin/'):
        if p.startswith(a): c.add('/usr' + p)
        if p.startswith('/usr' + a): c.add(p[4:])
    return c
SYS = ('/lib/', '/lib64/', '/usr/lib/', '/usr/lib64/', '/usr/libexec/', '/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/', '/usr/local/lib/', '/usr/local/bin/', '/usr/local/sbin/')
TMP = ('/tmp/', '/var/tmp/', '/dev/shm/', '/run/shm/')
SKIP = ('/usr/local/lib/python2.', '/usr/local/lib/python3.', '/usr/local/lib/node_modules/')   # anchored (review r2)
MAINLIB = ('/lib', '/lib64', '/usr/lib', '/usr/lib64', '/usr/local/lib', '/usr/local/lib64', '/lib/x86_64-linux-gnu',
           '/usr/lib/x86_64-linux-gnu', '/lib/aarch64-linux-gnu', '/usr/lib/aarch64-linux-gnu')
import re
def vdir(d):
    # a directory with its version components ('1.54.3-3.el9_8', '257', '5.042') replaced: release strings change shape
    return '/'.join('<V>' if c[:1].isdigit() else c for c in d.split('/'))
ownedbase = {}
ownedpat = {}   # 29.11.2026: digit-normalised names, so date-versioned libs (libgcc_s-14-20251022.so.1) match their upgrade
for o in owned:
    if '.so' in o:
        ownedbase.setdefault(os.path.dirname(o), set()).add(re.sub(r'[0-9.]+$', '', os.path.basename(o)))
        ownedpat.setdefault(os.path.dirname(o), set()).add(re.sub(r'[0-9]+', '#', os.path.basename(o)))
        # 01.12.2026 (sandboxed services are scanned now): versioned directories (/usr/lib64/NetworkManager/1.54.3-3.el9_8/)
        # and release strings that change shape (libsystemd-shared-257-23.el10_2.2.alma.1.so -> 257-33.el10.alma.2.so)
        ownedpat.setdefault('N:' + vdir(os.path.dirname(o)), set()).add(re.sub(r'[0-9]+', '#', os.path.basename(o)))
        _pm = re.match(r'^(lib[A-Za-z_+-]{3,}?[A-Za-z_+])-[0-9]', os.path.basename(o))   # >= 6 chars, '-<digit>' (review r2)
        if _pm and '.so' in os.path.basename(o)[_pm.end():] and os.path.dirname(o) not in MAINLIB:
            ownedpat.setdefault('P:' + os.path.dirname(o), set()).add(_pm.group(1))
def mf(pid, rng):
    # /proc/PID/maps pads addresses to 8 hex digits (00400000-004dd000), map_files names do not (400000-4dd000):
    # EL7 executables load at 0x400000, so the padded name never opened (01.12.2026)
    try:
        return '/proc/%s/map_files/%s' % (pid, '-'.join('%x' % int(x, 16) for x in rng.split('-')))
    except ValueError:
        return '/proc/%s/map_files/%s' % (pid, rng)
def upgrade_remnant(path, pid, rng, dev=None, ino=None):
    # deleted, unowned, but a packaged sibling with the same name stem exists = old version left mapped after an upgrade.
    # Never for anything keyutils-related (Ebury names itself libkeyutils.so.1.X.2 next to the real one).
    # Libraries only (review 01.12.2026: once map_files names were fixed, a static implant run under a library-like
    # name read fine and was excused): programs, an inode some holder runs, and SONAME-less objects without DT_NEEDED
    # (static-pie) are never "library upgrade remnants".
    if 'keyutils' in path: return False
    base = re.sub(r';[0-9a-f]{8}$', '', os.path.basename(path))   # rpm's temporary install name "file;hexid" (EL7)
    stem = re.sub(r'[0-9.]+$', '', base)
    pat = re.sub(r'[0-9]+', '#', base)
    dirs = set(os.path.dirname(x) for x in norm(path))   # norm() needs a full path: /usr/lib64 <-> /lib64 (merged /usr)
    pm = re.match(r'^(lib[A-Za-z_+-]{3,}?[A-Za-z_+])-[0-9]', base)
    pref = pm.group(1) if pm and '.so' in base[pm.end():] else None
    if not any(stem in ownedbase.get(d, ()) or pat in ownedpat.get(d, ()) or pat in ownedpat.get('N:' + vdir(d), ())
               or (pref and pref in ownedpat.get('P:' + d, ())) for d in dirs): return False
    data = rread_b(mf(pid, rng), BIG)
    if not data: return False
    info = elf_info(data)
    if info is None: return False                     # unparsable: never excuse it
    prog, so, nd = info
    if prog: return False
    if dev is not None and exe_is(pid, dev, ino): return False
    if so: return not so.startswith(b'libkeyutils')   # a real libkeyutils (like the implant) is never an "upgrade remnant"
    return nd > 0 and b'libkeyutils' not in data      # SONAME-less plugin/module: must link something (static-pie does not)
import hashlib
# path -> set of sha256. 16.12.2026: every line counts (before, a dict keyed by path kept only the LAST line of a path, so
# a vendor's old and new build under the same versioned name - LiteSpeed lshttpd.<version> build 1 and 2 - could not
# both be listed, and an update alerted until the line was replaced)
allow = {}
for line in (rread('/etc/ebury-check/allow-maps.txt') or '').splitlines():
    parts = line.split()
    if len(parts) == 2 and not line.startswith('#'): allow.setdefault(parts[1], set()).add(parts[0].lower())
def allowed_deleted(path, holders):
    # deleted mapping: hash the content through /proc/PID/map_files (01.12.2026)
    if path not in allow: return False
    for p, c, r in holders[:5]:
        data = rread_b(mf(p, r), 1 << 27)
        if data: return hashlib.sha256(data).hexdigest() in allow[path]
    return False
def allowed(path):
    if path not in allow: return False
    data = rread_b(path, 1 << 27)   # raw bytes: on Python 2 the text path re-encoded latin-1 and never matched (review 01.12)
    return data is not None and hashlib.sha256(data).hexdigest() in allow[path]
# ---- 01.12.2026: rpm upgrade remnants of executables (EL7) ----
# rpm writes the new file as "path;<tid>" and renames it over "path"; a 3.10 kernel then shows the OLD inode, still
# mapped by processes started before the update, as "path;<tid> (deleted)". tid = the transaction's INSTALLTID (hex).
# The library rule above covers sonames only; bash, systemd-journald, python2.7, agetty ... were FLAGged (CentOS 7
# nodes: false "POSSIBLE EBURY" alerts every day).
import subprocess, time
RPM_TMP = re.compile(r'^(/.+);([0-9a-f]{8})$')
NEVER = re.compile(r'keyutils|keystats|llz5', re.I)                 # implant family names are never excused
IOC_BYTES = (b'libkeyutils', b'libkeystats', b'llz564', b'AXavD9MZ6M', b'0YsOG9WSOE', b'l0UBpc2Emb', b'@UDEV-', b'@tmp-',
             b'@event-')   # 16.12.2026: + the Ebury 1.8.5 socket name
TID_SLACK = 3 * 3600   # a long transaction replaces files up to hours after its start (tid)
SENSITIVE = re.compile(r'/(sshd|sshd-session|sshd-auth|ssh|scp|sftp|sftp-server|ssh-agent|ssh-add|ssh-keysign|login|su|sudo|'
                       r'sudoedit|passwd|pkexec|unix_chkpwd|chpasswd|newgrp|gpasswd|chage|polkit-agent-helper-1)$|/openssh/|/sudo/')
# (programs only; libraries keep the pre-01.12 rule plus the start-time and marker checks, see rpm_remnant)
try:
    CLK = os.sysconf('SC_CLK_TCK')
except (ValueError, OSError, AttributeError):
    CLK = 100
BTIME = None
for _l in (rread('/proc/stat') or '').splitlines():
    if _l.startswith('btime '): BTIME = int(_l.split()[1])
def pid_start(pid):
    s = rread('/proc/%s/stat' % pid)
    if not s or BTIME is None or ')' not in s: return None
    try:
        return BTIME + int(s[s.rindex(')') + 2:].split()[19]) / float(CLK)   # field 22 starttime (rest[0] = field 3)
    except (ValueError, IndexError):
        return None
_tids = {}
def rpm_install_tids(path):
    # INSTALLTIDs of the package(s) owning path; [] when rpm is missing, fails or nothing owns it
    if path not in _tids:
        t = []
        try:
            pr = subprocess.Popen(['rpm', '-q', '--qf', '%{INSTALLTID}\n', '-f', path], stdout=subprocess.PIPE,
                                  stderr=open(os.devnull, 'w'), universal_newlines=True)
            out = pr.communicate()[0]
            if pr.returncode == 0: t = [int(x) for x in out.split() if x.isdigit()]
        except Exception:
            t = []
        _tids[path] = t
    return _tids[path]
def ts(t): return time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(t))
def rpm_remnant(path, holders, dev=None, ino=None):
    # holders: [(pid, comm, maps range), ...] of one deleted inode (dev, ino from maps). Returns (True, note) or (False, why).
    m = RPM_TMP.match(path)
    if not m: return False, 'no rpm suffix'
    real, tid = m.group(1), int(m.group(2), 16)
    if NEVER.search(path): return False, 'implant-family name'
    if real.startswith(TMP) or not real.startswith(SYS): return False, 'not a system path'
    if tid > time.time() + 86400: return False, 'suffix is a transaction in the future'
    data = None
    for p, c, r in holders[:5]:
        data = rread_b(mf(p, r), BIG)
        if data: break
    if not data: return False, 'deleted file unreadable'
    info = elf_info(data)
    if info is None: return False, 'not a parsable ELF'
    prog, so, nd = info
    if NEVER.search(so.decode('latin-1')): return False, 'implant-family SONAME'
    al = [a for a in norm(real) if a in owned]
    pkg_prog = False; cur = None
    for a in al:
        ci = elf_info(rread_b(a, BIG) or b'')
        if ci is None: continue
        if cur is None: cur = ci[1]
        pkg_prog = pkg_prog or ci[0]
    runners = [p for p, c, r in holders if exe_is(p, dev, ino)]
    prog = prog or pkg_prog or bool(runners)   # never trust the remnant's own headers alone (static-pie sshd)
    hit = [x for x in IOC_BYTES if x in data and not (not prog and x == b'libkeyutils')]   # a library may NEED libkeyutils
    if hit: return False, 'Ebury marker in the deleted file: %s' % hit[0].decode('latin-1')
    starts = [s for s in (pid_start(p) for p, c, r in holders) if s is not None]
    if not starts: return False, 'start time unknown'
    if min(starts) > tid + TID_SLACK: return False, 'every holder started after the transaction'
    own = set()
    for a in al: own.update(rpm_install_tids(a))
    if own and tid > max(own): return False, 'suffix is newer than the current package install'
    if prog:
        if not al: return False, 'program path without the suffix is not packaged'
        if SENSITIVE.search(real): return False, 'credential-handling program: needs a verified sha256 in /etc/ebury-check/allow-maps.txt'
        if not own: return False, 'rpm gives no INSTALLTID for the owning package'
        old = [p for p in runners if (pid_start(p) or tid + TID_SLACK + 1) <= tid + TID_SLACK]
        if not old: return False, 'no holder that runs it as its program started before the transaction'
        kind = 'program'
    else:
        if not ((al and cur == so and (so or nd > 0)) or upgrade_remnant(path, holders[0][0], holders[0][2], dev, ino)):
            return False, 'library does not match its packaged file'
        kind = 'library'
    p0, c0, r0 = holders[0]
    return True, ('NOTE rpm upgrade remnant still mapped (%s): %s (transaction %s%s; oldest holder started %s; first pid %s %s)'
                  % (kind, path, ts(tid), '' if tid in own else ', superseded later', ts(min(starts)), p0, c0))
# ---- 01.12.2026: namespaces, memfd, anonymous ELF, code outside the system dirs (+ review round 2, same day) ----
NOCODE = ('/etc/', '/var/spool/', '/var/log/', '/var/mail/', '/var/cache/', '/boot/', '/root/.ssh/', '/dev/', '/run/',
          '/var/run/', '/proc/', '/sys/', '/lost+found/', '/var/lib/rpm/', '/var/lib/dpkg/', '/var/lib/yum/')
# JIT dual-mapping memfds: .NET, Chromium/V8, libffi closures, Erlang BeamAsm (asmjit VirtMem 'vmem'), Julia, QEMU split-wx.
# The name is the attacker's choice, so a JIT name only counts in a packaged (or allowlisted) program or in a container.
JIT_MEMFD = ('doublemapper', 'jit-cache', 'libffi', 'v8', 'wasm', 'vmem', 'julia-codegen', 'tcg-jit')
NAMED_SKIP = ('[vdso]', '[vsyscall]', '[uprobes]', '[vectors]', '[sigpage]')   # the vdso IS an ELF image
ELFMAGIC = b'\x7fELF'
ANON_RE = re.compile(r'^/(dev/zero|anon_hugepage|SYSV[0-9a-f]{8}|drm mm object|\[aio\])$')   # kernel-internal names, device 00:xx
memfail = [0]
def rpread(p, off, n):
    # raw pread of n bytes at off (used on /proc/PID/mem); None on any error
    fd = sc(NR['openat'], -100, enc(p), os.O_RDONLY, 0)
    if fd < 0: return None
    buf = ctypes.create_string_buffer(n)
    r = sc(NR['pread64'], fd, buf, n, ctypes.c_long(off))
    sc(NR['close'], fd)
    return buf.raw[:r] if r > 0 else None
def root_id(p):
    # (st_dev, st_ino) of a directory, e.g. /proc/PID/root; None if the process is gone
    try:
        st = os.stat(p); return st.st_dev, st.st_ino
    except (OSError, ValueError):
        return None
def jail_of(pid):
    # the process root in the scanner's view: '/' for the host and for pivot_root'd containers, the jail dir under chroot.
    # maps paths are printed relative to the READER's root, so a chrooted process's paths carry this prefix (review r2)
    r = rlink('/proc/%s/root' % pid)
    return r.rstrip('/') if r and r != '/' and r.startswith('/') and not r.endswith(' (deleted)') else '/'
def view(pid, p, own_ns):
    # where the scanner finds path p of that process: its own view in the same mount namespace, else through /proc/PID/root
    return p if own_ns else '/proc/%s/root%s' % (pid, p)
def exists_file(pid, p, own_ns):
    try:
        return os.path.isfile(view(pid, p, own_ns))
    except (OSError, ValueError):
        return False
def exists_any(pid, p, own_ns):
    try:
        return os.path.lexists(view(pid, p, own_ns))
    except (OSError, ValueError):
        return False
def ppid_of(pid):
    s = rread('/proc/%s/stat' % pid)
    try:
        return s[s.rindex(')') + 2:].split()[1]
    except (AttributeError, ValueError, IndexError):
        return None
def ioc_hit(data, allow_keyutils=False):
    if data is None: return None
    for x in IOC_BYTES:
        if x == b'libkeyutils' and allow_keyutils: continue
        if x in data: return x.decode('latin-1')
    return None
def is_anon(f):
    if len(f) < 6 or f[5] == '': return True
    n = f[5]
    if n.startswith('[anon:') or n.startswith('[anon_shmem:') or n in ('[heap]', '[stack]'): return True
    return n.endswith(' (deleted)') and f[3].startswith('00:') and bool(ANON_RE.match(n[:-10]))
def anon_elf(pid, f, prev):
    # an executable anonymous region (or the anonymous region right before it, where a loader puts the ELF header)
    # that starts with \x7fELF: a program loaded without a file. Returns the address or None.
    try:
        a = int(f[0].split('-')[0], 16)
        cands = [a]
        if prev is not None and is_anon(prev) and int(prev[0].split('-')[1], 16) == a:
            cands.append(int(prev[0].split('-')[0], 16))
    except ValueError:
        return None
    got = False
    for c in cands:
        b = rpread('/proc/%s/mem' % pid, c, 4)
        if b is not None: got = True
        if b == ELFMAGIC: return '%x' % c
    if not got: memfail[0] += 1
    return None
def memfd_verdict(pid, path, rng, full):
    # no ppid-2 exemption (review r2): a core_pattern / uevent_helper helper gets kthreadd as its parent too
    nm = path[len('/memfd:'):]
    data = rread_b(mf(pid, rng), 4096)
    if data is None: return False, 'content unreadable'
    if data[:4] == ELFMAGIC: return False, 'an ELF program loaded from memory (memfd_create + exec, a fileless malware technique)'
    if nm.startswith(JIT_MEMFD):
        if not full: return True, 'JIT code (container)'
        if NODB: return True, 'JIT code (package database unavailable)'
        exe = rlink('/proc/%s/exe' % pid) or ''
        x = exe[:-10] if exe.endswith(' (deleted)') else exe
        if SENSITIVE.search(x): return False, 'JIT-named memfd inside a credential-handling program (%s)' % exe
        if x.startswith('/') and (norm(x) & owned or (x == exe and allowed(x))):
            return True, 'JIT code in a packaged program' + (' (updated, restart it)' if x != exe else '')
        return False, 'JIT-named memfd in a program that is not from a package (%s)' % exe
    return False, 'executable memfd with an unknown name'
def is_umh(pid, comm, ppid, path, f):
    # the kernel's bpfilter user-mode helper in the exact shapes seen on the fleet; ppid 2 alone is not enough (review r2)
    return (ppid == '2' and comm in ('bpfilter_umh', 'none') and path in ('/bpfilter_umh', '/') and f[3].startswith('00:')
            and (rlink('/proc/%s/exe' % pid) or '') == f[5] and b'bpfilter' in (rread_b(mf(pid, f[0]), BIG) or b''))
def owned_deleted(pid, comm, path, f, own_ns, real):
    # a deleted file at a packaged path: the old version after an upgrade - or a trojaned libkeyutils/sshd that a reinstall
    # replaced while the process kept running (older Ebury family). path is root-relative, real is the scanner-view path.
    k = ('od', f[3], f[4])
    if k in seen: return
    seen.add(k)
    data = rread_b(mf(pid, f[0]), BIG)
    if data is None: return                                   # the process is gone
    if NEVER.search(path):
        if allowed_deleted(f[5][:-10], [(pid, comm, f[0])]): return
        cur = rread_b(view(pid, real, own_ns), BIG)
        if cur is not None and hashlib.sha256(cur).digest() == hashlib.sha256(data).digest():
            notes.append('NOTE deleted %s is identical to the installed file (pid %s %s)' % (path, pid, comm)); return
        flags.append('FLAG DELETED %s at a packaged path differs from the installed file: an update not followed by restarts, or '
                     'a trojan that a reinstall replaced keeps running - restart the holders and check again (first pid %s %s)'
                     % (path, pid, comm)); return
    hit = ioc_hit(data, allow_keyutils=True)
    if hit:
        flags.append('FLAG DELETED packaged file still mapped carries an Ebury marker (%s): %s (first pid %s %s)' % (hit, path, pid, comm))
    elif SENSITIVE.search(path):
        notes.append('NOTE credential-handling program replaced by an update but still running, restart it: %s (pid %s %s)' % (path, pid, comm))
def outside_sys(pid, comm, ppid, path, deleted, f, own_ns, real):
    # executable mapping outside the system dirs, in a full-scan namespace. path is root-relative (jail prefix stripped),
    # real is the path in the scanner's view (with the jail prefix, without ' (deleted)').
    if is_umh(pid, comm, ppid, path, f):
        if ('umh', path) not in seen:
            seen.add(('umh', path)); notes.append('NOTE kernel user-mode helper (bpfilter_umh): %s (pid %s)' % (path, pid))
        return
    if norm(path) & owned:
        if deleted: owned_deleted(pid, comm, path, f, own_ns, real)
        return
    nocode = path.startswith(NOCODE) or path.count('/') == 1
    if deleted:
        k = (path, True, f[3], f[4])
        if k in seen: return
        seen.add(k)
        if allowed_deleted(f[5][:-10], [(pid, comm, f[0])]):
            notes.append('NOTE allowlisted deleted mapping (sha256 matches /etc/ebury-check/allow-maps.txt): %s' % path); return
        if nocode:
            flags.append('FLAG DELETED executable mapping in a directory that never holds code: %s (first pid %s %s)' % (path, pid, comm))
            return
        old4 = (rread_b(mf(pid, f[0]), 4) or b'')[:4]
        if exists_file(pid, real, own_ns) and len(old4) == 4 and (rread_b(view(pid, real, own_ns), 4) or b'')[:4] == old4:
            hit = ioc_hit(rread_b(mf(pid, f[0]), BIG), allow_keyutils=True)
            if hit:
                flags.append('FLAG DELETED executable mapping outside the system dirs carries an Ebury marker (%s): %s (first pid %s %s)'
                             % (hit, path, pid, comm))
            else:
                notes.append('NOTE replaced in place (not from a package), old copy still mapped: %s (pid %s %s)' % (path, pid, comm))
            return
        flags.append('FLAG DELETED executable mapping outside the system dirs, nothing at that path now: %s (first pid %s %s)'
                     % (path, pid, comm))
        return
    if nocode:
        k = (path, False)
        if k in seen: return
        seen.add(k)
        if allowed(real):
            notes.append('NOTE allowlisted (sha256 matches /etc/ebury-check/allow-maps.txt): %s' % path); return
        flags.append('FLAG PRESENT executable mapping in a directory that never holds code: %s (first pid %s %s)' % (path, pid, comm))
def same_dir(a, b):
    # is the jail directory the host directory (a bind mount)? Directory identity works for deleted files and rpm ';tid'
    # names too (final check r3: a deleted inode is never at the host path)
    try:
        sa = os.stat(os.path.dirname(a)); sb = os.stat(os.path.dirname(b))
        return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)
    except (OSError, ValueError, UnicodeError):
        return False
def jail_copy(pid, comm, jpath, real, deleted, f):
    # a file in a chroot that is a copy, not the host file (jailkit, Debian postfix NSS copies). Judged by its jail-relative
    # place: temp dirs and dirs that never hold code are FLAGs; a copy of a packaged file is fine when identical to the host
    # file, a NOTE when it differs (refresh it), a FLAG with an Ebury marker. Returns False when outside_sys should judge it.
    k = ('jail', real, f[3], f[4])
    if k in seen: return True
    seen.add(k)
    if jpath.startswith(TMP) or jpath.startswith(NOCODE):
        flags.append('FLAG %s executable mapping in a chroot under %s: %s (first pid %s %s)'
                     % ('DELETED' if deleted else 'PRESENT', jpath.split('/')[1] if jpath.count('/') > 1 else '/', real, pid, comm))
        return True
    if jpath.startswith(SYS) and norm(jpath) & owned:
        data = rread_b(mf(pid, f[0]), BIG)
        hit = ioc_hit(data, allow_keyutils=True)
        if hit:
            flags.append('FLAG chroot copy of %s carries an Ebury marker (%s): %s (first pid %s %s)' % (jpath, hit, real, pid, comm))
        elif data is not None and NEVER.search(jpath) and data != rread_b(jpath, BIG):
            flags.append('FLAG chroot copy of %s differs from the installed file: %s (first pid %s %s)' % (jpath, real, pid, comm))
        elif data is not None and data != rread_b(jpath, BIG):
            notes.append('NOTE chroot copy differs from the packaged %s (refresh the copy): %s (pid %s %s)' % (jpath, real, pid, comm))
        return True
    return False
def skip_deleted(pid, comm, path, f):
    # pip/npm replaced a module under /usr/local/lib/python3.X or node_modules while a daemon kept the old one (review r3)
    k = ('skip', f[3], f[4])
    if k in seen: return
    seen.add(k)
    hit = ioc_hit(rread_b(mf(pid, f[0]), BIG), allow_keyutils=True)
    if hit or exe_is(pid, f[3], f[4]):
        flags.append('FLAG DELETED executable mapping under %s %s: %s (first pid %s %s)'
                     % (path.split('/')[4] if path.count('/') > 4 else 'a module dir', 'carries an Ebury marker (%s)' % hit if hit else 'is run as a program', path, pid, comm))
    else:
        notes.append('NOTE module replaced by pip/npm, the old copy is still loaded (restart the holder): %s (pid %s %s)' % (path, pid, comm))
rpm_cand = {}   # (path, dev, inode) -> [(pid, comm, range), ...]
mymnt = rlink('/proc/self/ns/mnt'); MYROOT = root_id('/'); flags = []; notes = []; seen = set(); ncont = [0, 0]
for _mp in [l.split()[4] for l in (rread('/proc/self/mountinfo') or '').splitlines() if len(l.split()) > 4]:
    if re.match(r'^/proc/[0-9]+(/|$)', _mp):   # mount --bind over /proc/PID hides a process from every /proc reader
        flags.append('FLAG a filesystem is mounted over %s (hides a process)' % _mp)
def scan_pid(pid):
    m = rread('/proc/%s/maps' % pid, 1 << 30)
    if not m:
        # an exited main thread empties the leader's maps and clears its ns/root/exe/mem (review r3): read EVERYTHING through
        # a live thread, /proc/<tid> (reachable although /proc does not list it)
        for tid in [t for t in rlist('/proc/%s/task' % pid) if t.isdigit() and t != pid]:
            m = rread('/proc/%s/maps' % tid, 1 << 30)
            if m:
                notes.append('NOTE the main thread of pid %s has exited; scanned through thread %s' % (pid, tid))
                pid = tid; break
    if not m: return
    if len(m) >= (1 << 30) - (1 << 17): flags.append('FLAG /proc/%s/maps was too large to read in full' % pid)
    # 01.12.2026: a private mount namespace with the host's root (systemd sandboxing, unshare -m) gets the full scan;
    # only another root (container, CageFS) limits it to the checks that need no package database
    own_ns = rlink('/proc/%s/ns/mnt' % pid) == mymnt
    hostroot = own_ns or (MYROOT is not None and root_id('/proc/%s/root' % pid) == MYROOT)
    full = hostroot and not NODB          # NODB turns off only the package-based checks (review r3)
    if not hostroot: ncont[0] += 1
    jail = jail_of(pid)
    comm = (rread('/proc/%s/comm' % pid) or '?').strip(); ppid = ppid_of(pid); prev = None
    for line in m.splitlines():
        f = line.split(None, 5); pf, prev = prev, f
        if len(f) < 5 or 'x' not in f[1]: continue
        if len(f) < 6 or not f[5].startswith('/') or is_anon(f):
            if len(f) >= 6 and f[5] in NAMED_SKIP: continue
            if not is_anon(f): continue
            at = anon_elf(pid, f, pf)
            exe = (rlink('/proc/%s/exe' % pid) or '') if at else ''
            if at and ('anon', exe, at) not in seen:   # keyed by the executable, not comm (comm is the attacker's choice)
                seen.add(('anon', exe, at))
                if hostroot and exe in allow and allowed(exe):   # a packed vendor program (LiteSpeed unpacks itself, like UPX)
                    notes.append('NOTE packed program, its executable is allowlisted by sha256: %s (pid %s %s, ELF in memory at 0x%s)'
                                 % (exe, pid, comm, at)); continue
                flags.append('FLAG ANONYMOUS executable memory starts with an ELF header (a program loaded without a file): '
                             'pid %s %s at 0x%s%s' % (pid, comm, at, '' if hostroot else ' (container)'))
            continue
        real = f[5]; deleted = real.endswith(' (deleted)')
        if deleted: real = real[:-10]
        if real.startswith('/memfd:') and f[3].startswith('00:'):   # a disk file named '/memfd:...' is not a memfd (review r3)
            k = ('memfd', f[3], f[4])
            if k in seen: continue
            seen.add(k)
            ok, why = memfd_verdict(pid, real, f[0], hostroot)
            (notes if ok else flags).append('%s executable memfd %s: %s (first pid %s %s%s)' % ('NOTE' if ok else 'FLAG', real, why,
                                            pid, comm, '' if hostroot else ', container'))
            continue
        if deleted and exists_any(pid, f[5], own_ns) and ('disg', f[5]) not in seen:   # a real file named '... (deleted)'
            seen.add(('disg', f[5]))
            flags.append('FLAG executable file whose name ends in " (deleted)" (a disguise): %s (first pid %s %s)' % (f[5], pid, comm))
            continue
        jpath = real[len(jail):] if jail != '/' and real.startswith(jail + '/') else real
        # the jail prefix is stripped for package checks only when the jail directory IS the host directory (a bind mount):
        # a copied library (jailkit, postfix) is not package-managed, and a chroot into /dev/shm must not make code look packaged
        path = jpath if jpath != real and same_dir(jpath, real) else real
        if not full:
            for tp in (jpath, real):
                if tp.startswith(TMP) and (tp, deleted, f[3], f[4]) not in seen:
                    seen.add((tp, deleted, f[3], f[4])); ncont[1] += 1
                    flags.append('FLAG %s executable mapping under a temp dir%s: %s (first pid %s %s)'
                                 % ('DELETED' if deleted else 'PRESENT', '' if hostroot else ' inside a container', real, pid, comm))
                    break
            continue
        if path.startswith(SKIP):
            if deleted: skip_deleted(pid, comm, path, f)
            continue
        if path != jpath and not real.startswith(TMP) and jail_copy(pid, comm, jpath, real, deleted, f): continue
        if not (path.startswith(SYS) or path.startswith(TMP)):
            outside_sys(pid, comm, ppid, path, deleted, f, own_ns, real)
            continue
        if norm(path) & owned and not path.startswith(TMP):   # package file (deleted = replaced by an upgrade)
            if deleted: owned_deleted(pid, comm, path, f, own_ns, real)
            continue
        k = (path, deleted, f[3], f[4]) if deleted else (path, deleted)   # per inode: same name, other file (review 01.12)
        if k in seen: continue
        seen.add(k)
        if not deleted and allowed(real):
            notes.append('NOTE allowlisted (sha256 matches /etc/ebury-check/allow-maps.txt): %s' % path); continue
        if deleted and RPM_TMP.match(path):   # decided after the scan: needs every holder's start time
            rpm_cand.setdefault((path, f[3], f[4]), []).append((pid, comm, f[0])); seen.discard(k); continue
        if deleted and allowed_deleted(real, [(pid, comm, f[0])]):
            notes.append('NOTE allowlisted deleted mapping (sha256 matches /etc/ebury-check/allow-maps.txt): %s' % path); continue
        if deleted and upgrade_remnant(path, pid, f[0], f[3], f[4]):
            notes.append('NOTE upgrade remnant still mapped: %s (pid %s %s)' % (path, pid, comm)); continue
        flags.append('FLAG %s executable mapping not owned by any package: %s (first pid %s %s)' % ('DELETED' if deleted else 'PRESENT', path, pid, comm))
for pid in [d for d in rlist('/proc') if d.isdigit()]:
    try:
        scan_pid(pid)
    except Exception as e:   # one odd process must not end the run without a RESULT; an attacker must not hide behind an error
        flags.append('FLAG could not scan pid %s: %s' % (pid, type(e).__name__))
for (path, dev, ino), holders in sorted(rpm_cand.items()):
    if allowed_deleted(path, holders):
        notes.append('NOTE allowlisted deleted mapping (sha256 matches /etc/ebury-check/allow-maps.txt): %s (first pid %s %s)'
                     % (path, holders[0][0], holders[0][1])); continue
    ok, msg = rpm_remnant(path, holders, dev, ino)
    if ok: notes.append(msg)
    else: flags.append('FLAG DELETED executable mapping not owned by any package: %s (first pid %s %s; not an rpm upgrade remnant: %s)'
                       % (path, holders[0][0], holders[0][1], msg))
if NODB: notes.append('NOTE no package database (rpm -qal): only the memfd, anonymous-ELF and temp-dir checks ran')
if memfail[0]: notes.append('NOTE %d anonymous executable regions could not be read through /proc/PID/mem (kernel.yama.ptrace_scope=3 '
                            'or an LSM): the anonymous-ELF check did not cover them' % memfail[0])
if ncont[0]: notes.append('NOTE %d processes under another root (containers): checked for memfd, anonymous ELF and temp-dir code only'
                          % ncont[0])
def out(s):
    # Python 2 with a pipe as stdout cannot print non-ASCII unicode (review r2): escape it
    e = s.encode('ascii', 'backslashreplace')
    print(e if isinstance(e, str) else e.decode('ascii'))
notes.sort(key=lambda x: 0 if x.startswith(('NOTE credential-handling', 'NOTE no package database')) else 1)   # logged daily
for x in flags[:40] + notes[:20]: out(x)
if NODB and not flags:   # 02.12.2026: not plain 'clean' - most checks did not run (the daily wrapper logs it, no alert)
    print('RESULT: clean-partial (no package database)')
else:
    print('RESULT: %s (%d unowned executable mappings)' % ('SUSPICIOUS' if flags else 'clean', len(flags)))
