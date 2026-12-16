# Read-only rootkit check (py2.7/py3, x86_64/aarch64).
# Compares raw syscalls (getdents64/readlinkat/newfstatat/read) with libc results.
# A libc-hooking rootkit (Ebury-style) hides entries from libc but not from raw syscalls.
# 02.12.2026: the lib dirs' hwcap subdirectories (tls/, haswell/, x86_64/, glibc-hwcaps/x86-64-v3/ ...: the loader searches
# them first, the 2024 build sat in /usr/lib64/tls) get the hidden-file scan and the libkeyutils link check too; any keyutils
# file in one of them is a FLAG, and so is the known trojan libkeyutils.so.1.5 (KNOWN_BAD). Names keep their bytes
# (python 3: surrogateescape, python 2: bytes), so a hidden non-UTF-8 name survives the 0.5 s re-check.
# 03.12.2026: the libc side lists and reads links as BYTES and decodes them like the raw side, whatever the locale (python
# 3.6 under the C/POSIX locale decodes a str listing as ASCII: a valid UTF-8 name read differently and was a false HIDDEN FILE).
import ctypes, os, struct, sys, platform, hashlib, time, re

arch = platform.machine()
if arch in ('x86_64', 'amd64'):
    NR = dict(openat=257, getdents64=217, readlinkat=267, newfstatat=262, read=0, close=3)
    STFMT = 'QQQIIIiQqqqqqqqqq'  # dev ino nlink mode uid gid pad rdev size blksize blocks at atns mt mtns ct ctns
    STIDX = dict(mode=3, uid=4, size=8, mtime=13, ctime=15)
elif arch in ('aarch64', 'arm64'):
    NR = dict(openat=56, getdents64=61, readlinkat=78, newfstatat=79, read=63, close=57)
    STFMT = 'QQIIIIQQqiiqqqqqqq'  # dev ino mode nlink uid gid rdev pad size blksize pad2 blocks at atns mt mtns ct ctns
    STIDX = dict(mode=2, uid=4, size=8, mtime=14, ctime=16)
else:
    print('RESULT: SKIPPED unsupported arch %s' % arch); sys.exit(0)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
AT_FDCWD = -100
O_DIRECTORY = 0o200000 if arch in ('x86_64', 'amd64') else 0o40000
PY2 = str is bytes
# sha256 -> description of trojans under a GENUINE libkeyutils name (the same table as the cure tool's KNOWN_BAD)
KNOWN_BAD = {
    '995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987':
        'trojan libkeyutils.so.1.5 (15688 B, forged rpmdb record; dlopens /usr/lib64/libkeystats.so)',
}
LIBBASES = ['/usr/lib64', '/lib64', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu',
            '/usr/lib/aarch64-linux-gnu', '/lib/aarch64-linux-gnu', '/usr/lib', '/lib']
HWCAP_NAMES = ('tls', 'x86_64', 'haswell', 'sse2', 'avx512_1', 'i686', 'glibc-hwcaps', 'x86-64-v2', 'x86-64-v3',
               'x86-64-v4', 'atomics')
HWCAP_SUB = re.compile(r'^[A-Za-z0-9_.+-]{1,64}$')   # any sane name under glibc-hwcaps/ (power10, z16, ...)

def b(s):
    if isinstance(s, bytes):
        return s
    try:
        return s.encode('utf-8', 'surrogateescape')
    except (LookupError, UnicodeError):
        return s.encode('utf-8', 'replace')

def dec(s):
    # raw bytes -> the form both listings are compared in: python 3 text decoded as UTF-8 with surrogateescape (b() gives
    # the same bytes back), python 2 the bytes themselves (it has no surrogateescape). Never the filesystem encoding:
    # python 3.6 under the C locale uses ASCII there, so a valid UTF-8 name would read differently on the two sides.
    if PY2:
        return s
    return s.decode('utf-8', 'surrogateescape')

def txt(s):
    # display only (python 2: never mix non-ASCII bytes with unicode in one format string)
    return s.decode('utf-8', 'replace') if PY2 and isinstance(s, bytes) else s

def out(s):
    # ASCII only: python 2 writing to a pipe (and python 3.6 under the C locale) cannot print other text
    if isinstance(s, bytes):
        s = s.decode('utf-8', 'replace')
    e = s.encode('ascii', 'backslashreplace')
    print(e if isinstance(e, str) else e.decode('ascii'))

def sc(*a):
    return libc.syscall(*[ctypes.c_long(x) if isinstance(x, int) else x for x in a])

def raw_list(path):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(b(path)), O_DIRECTORY, 0)
    if fd < 0:
        return None
    names = set()
    buf = ctypes.create_string_buffer(1 << 20)
    while True:
        n = sc(NR['getdents64'], fd, buf, len(buf))
        if n <= 0:
            break
        raw = buf.raw[:n]
        off = 0
        while off < n:
            d_reclen = struct.unpack_from('H', raw, off + 16)[0]
            name = dec(raw[off + 19: off + d_reclen].split(b'\0', 1)[0])
            if name not in ('.', '..'):
                names.add(name)
            off += d_reclen
    sc(NR['close'], fd)
    return names

def lib_list(path):
    # libc's listing, in the same form as raw_list(): bytes from libc readdir, decoded by dec() (not by the locale)
    return set(dec(x) for x in os.listdir(b(path)))

def raw_readlink(path):
    buf = ctypes.create_string_buffer(4096)
    n = sc(NR['readlinkat'], AT_FDCWD, ctypes.c_char_p(b(path)), buf, 4096)
    return dec(buf.raw[:n]) if n > 0 else None

def raw_stat(path):
    buf = ctypes.create_string_buffer(256)
    r = sc(NR['newfstatat'], AT_FDCWD, ctypes.c_char_p(b(path)), buf, 0x100)  # AT_SYMLINK_NOFOLLOW
    if r != 0:
        return None
    v = struct.unpack_from(STFMT, buf.raw, 0)
    return dict((k, v[i]) for k, i in STIDX.items())

def raw_sha256(path):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(b(path)), 0, 0)
    if fd < 0:
        return None
    h = hashlib.sha256()
    buf = ctypes.create_string_buffer(65536)
    while True:
        n = sc(NR['read'], fd, buf, 65536)
        if n <= 0:
            break
        h.update(buf.raw[:n])
    sc(NR['close'], fd)
    return h.hexdigest()

def ts(t):
    return time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(t))

def is_dir(p):
    st = raw_stat(p)   # no symlink is followed: a link named tls/ is reported by the listing, never entered (no loops)
    return bool(st) and st['mode'] & 0o170000 == 0o040000

def hwcap_subdirs(d, level=1):
    # hwcap subdirectories of a lib dir from the RAW listing (a hidden one is entered too). At most 3 levels: glibc's
    # deepest legacy search path is tls/haswell/x86_64, and only these names are entered, so the runtime stays flat.
    res = []
    if level > 3:
        return res
    under_gh = d.endswith('/glibc-hwcaps')
    for nm in sorted(raw_list(d) or ()):
        if not (nm in HWCAP_NAMES or (under_gh and HWCAP_SUB.match(nm))):
            continue
        p = d.rstrip('/') + '/' + nm
        if is_dir(p):
            res.append(p)
            res += hwcap_subdirs(p, level + 1)
    return res

found = []
HW = dict((base, hwcap_subdirs(base)) for base in LIBBASES)
dirs = ['/usr/lib64', '/lib64', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu',
        '/usr/lib/aarch64-linux-gnu', '/lib/aarch64-linux-gnu', '/usr/lib', '/lib',
        '/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/local/bin', '/usr/local/sbin', '/etc',
        '/etc/ssh', '/tmp', '/var/tmp', '/dev/shm', '/root', '/root/.ssh',
        '/usr/lib64/security', '/usr/lib/x86_64-linux-gnu/security', '/lib/security']
for base in LIBBASES:
    dirs += HW[base]
seen = set()
for d in dirs:
    try:
        real = os.path.realpath(d)
    except Exception:
        continue
    if real in seen or not os.path.isdir(d):
        continue
    seen.add(real)
    r = raw_list(d)
    if r is None:
        continue
    try:
        l = lib_list(d)
    except Exception:
        continue
    cand = r - l
    if cand:
        # 01.12.2026: re-check, like the hidden PIDs below. A busy MariaDB creates and drops '#sql-temptable-*' files in
        # /tmp between the raw and the libc listing (false HIDDEN FILE on a cPanel host). A name hidden by the rootkit is
        # still raw-only on the second pass and still exists; a race is not.
        time.sleep(0.5)
        r2 = raw_list(d) or set()
        try:
            l2 = lib_list(d)
        except Exception:
            l2 = set()
        cand = set(x for x in cand if x in r2 and x not in l2 and raw_stat(d.rstrip('/') + '/' + x))
    for name in sorted(cand):
        p = d.rstrip('/') + '/' + name
        st = raw_stat(p)
        info = ''
        if st:
            info = 'size=%d mode=%o uid=%d mtime=%s ctime=%s' % (st['size'], st['mode'], st['uid'], ts(st['mtime']), ts(st['ctime']))
            if st['mode'] & 0o170000 == 0o100000 and st['size'] < 50 * 1024 * 1024:
                info += ' sha256=%s' % raw_sha256(p)
        found.append('HIDDEN FILE %s %s' % (p, info))

# hidden PIDs
def lib_pids():
    return set(x for x in os.listdir('/proc') if x.isdigit())
rp = set(x for x in (raw_list('/proc') or set()) if x.isdigit())
hp = rp - lib_pids()
time.sleep(0.5)
hp = set(p for p in hp if raw_stat('/proc/%s/status' % p)) - lib_pids()   # raw (02.12): a hook on stat() too must not drop it
btime = 0
try:
    for line in open('/proc/stat'):
        if line.startswith('btime'):
            btime = int(line.split()[1])
except Exception:
    pass
hz = os.sysconf('SC_CLK_TCK')
for p in sorted(hp, key=int):
    def rd(n):
        try:
            return open('/proc/%s/%s' % (p, n), 'rb').read()
        except Exception:
            return b''
    comm = rd('comm').strip().decode('utf-8', 'replace')
    cmd = rd('cmdline').replace(b'\0', b' ').strip().decode('utf-8', 'replace')
    stat = rd('stat').decode('utf-8', 'replace')
    start = '?'
    try:
        st_ticks = int(stat.rsplit(')', 1)[1].split()[19])
        start = ts(btime + st_ticks / hz)
    except Exception:
        pass
    cg = rd('cgroup').decode('utf-8', 'replace').strip().replace('\n', ' | ')
    exe = raw_readlink('/proc/%s/exe' % p)
    uid = '?'
    for line in rd('status').decode('utf-8', 'replace').splitlines():
        if line.startswith('Uid:'):
            uid = line.split()[1]
    found.append('HIDDEN PID %s comm=%s uid=%s start=%s exe=%s cmd=[%s] cgroup=[%s]' % (txt(p), comm, uid, start, txt(exe), cmd, cg[:200]))

# libkeyutils symlinks raw vs libc, keyutils files in hwcap dirs, the known trojan (every lib dir and its hwcap subdirs)
seen = set()
for base in LIBBASES:
    for d in [base] + HW[base]:
        p = d + '/libkeyutils.so.1'   # every spelling (/lib64 and /usr/lib64), as before: a hook may compare path strings
        rr = raw_readlink(p)
        try:
            lr = dec(os.readlink(b(p)))   # libc readlink, bytes decoded like raw_readlink() (03.12.2026)
        except Exception:
            lr = None
        if rr != lr:
            found.append('SYMLINK MISMATCH %s raw->%s libc->%s' % (p, txt(rr), txt(lr)))
        try:
            real = os.path.realpath(d)
        except Exception:
            real = d
        if real in seen:
            continue
        seen.add(real)
        for nm in sorted(x for x in (raw_list(d) or ()) if 'keyutils' in x):
            q = d + '/' + nm
            if d != base:
                found.append('FLAG keyutils file inside a hwcap/tls directory (the loader prefers it): %s' % q)
            st = raw_stat(q)
            if st and st['mode'] & 0o170000 == 0o100000 and st['size'] < 50 * 1024 * 1024:
                h = raw_sha256(q)
                if h in KNOWN_BAD:
                    found.append('FLAG known trojan libkeyutils %s sha256=%s (%s)' % (q, h, KNOWN_BAD[h]))

if not os.path.exists('/etc/ld.so.preload') and raw_stat('/etc/ld.so.preload'):
    found.append('HIDDEN /etc/ld.so.preload')
elif os.path.exists('/etc/ld.so.preload'):
    found.append('NOTE /etc/ld.so.preload exists: %s' % open('/etc/ld.so.preload').read().strip()[:200])

for f in found:
    out(f)
up = ''
try:
    up = 'uptime_days=%.0f' % (float(open('/proc/uptime').read().split()[0]) / 86400)
except Exception:
    pass
print('RESULT: %s (arch=%s py=%s %s)' % ('SUSPICIOUS' if any(not x.startswith('NOTE') for x in found) else 'clean', arch, sys.version.split()[0], up))
