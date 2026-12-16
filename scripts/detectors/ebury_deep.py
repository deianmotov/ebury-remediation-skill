# Deeper read-only Ebury/libkeyutils check for any x86_64 host (py2.7/py3). Package checksums: dpkg md5sums for the core
# packages; each libkeyutils file also against its dpkg or rpm digest and /etc/ebury-check/trusted-sha256.
# Unlike ebury_check2.py it does not rely on the hook being active in this python process:
# it looks at libkeyutils files/symlinks directly (incl. the lib dirs' tls/hwcap subdirectories), verifies package files
# against dpkg md5sums with raw read() syscalls, scans every process's memory maps, raw /proc/net/unix, and walks
# more directories recursively comparing raw getdents64 with libc.
# 02.12.2026: hwcap/tls subdirectories (a keyutils file there is a finding); the known trojan libkeyutils.so.1.5 is always
# a finding, even when a forged rpmdb record matches it; with /etc/ebury-check/trusted-sha256 (written by the cure tool)
# every libkeyutils file must be listed there or match its package digest; hidden sockets keyed by (inode, path).
# 03.12.2026: libc listings and the libc read of /proc/net/unix are bytes decoded like the raw side (a C locale under
# python 3.6 decoded them as ASCII: false HIDDEN FILE on UTF-8 names, no RESULT on a non-ASCII socket path); the walk
# visits the small high-value roots first (hwcap dirs, /tmp, /dev/shm, /run, /boot, /etc ...; /usr/local and /home last)
# and says where it stopped: 'INFO WALK truncated ...' and 'RESULT: clean-partial' instead of a silent clean.
# 16.12.2026: a keyutils file of ANY known implant size is a finding (64600 only before): Ebury 1.8.5 is 67480 B, and the
# older generations the cure tool knows (KNOWN_IMPLANT_SIZES) are listed too. The line keeps its '<size>-byte keyutils
# file' form (sweep.sh matches any size).
import ctypes, os, struct, sys, platform, hashlib, time, glob, re, subprocess

arch = platform.machine()
if arch not in ('x86_64', 'amd64'):
    print('RESULT: SKIPPED arch %s' % arch); sys.exit(0)
NR = dict(openat=257, getdents64=217, readlinkat=267, newfstatat=262, read=0, close=3)
STFMT = 'QQQIIIiQqqqqqqqqq'
STIDX = dict(mode=3, uid=4, size=8, mtime=13, ctime=15, ino=1)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
AT_FDCWD = -100
PY2 = str is bytes
# sha256 -> description of trojans under a GENUINE libkeyutils name (the same table as the cure tool's KNOWN_BAD): always a
# finding, whatever the trusted file or the package database say (the rpmdb record of this one was forged)
KNOWN_BAD = {
    '995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987':
        'trojan libkeyutils.so.1.5 (15688 B, forged rpmdb record; dlopens /usr/lib64/libkeystats.so)',
}
TRUSTED_FILE = '/etc/ebury-check/trusted-sha256'   # '<sha256> <basename> <provenance...>' lines (the cure tool's step 11)
# sizes of known implant builds (the cure tool's KNOWN_IMPLANT_SIZES): 1.8.4a 64600, 1.8.5 67480, older 63368 63328 57808
# 63312, the libllz564 build 67464
IMPLANT_SIZES = {64600: 'Ebury 1.8.4a', 67480: 'Ebury 1.8.5', 63368: 'Ebury 1.8.3', 63328: 'an older Ebury build',
                 57808: 'an older Ebury build', 63312: 'an older Ebury build', 67464: 'the libllz564 build'}
HWCAP_NAMES = ('tls', 'x86_64', 'haswell', 'sse2', 'avx512_1', 'i686', 'glibc-hwcaps', 'x86-64-v2', 'x86-64-v3',
               'x86-64-v4', 'atomics')
HWCAP_SUB = re.compile(r'^[A-Za-z0-9_.+-]{1,64}$')   # any sane name under glibc-hwcaps/

def sc(*a):
    return libc.syscall(*[ctypes.c_long(x) if isinstance(x, int) else x for x in a])
def B(s):
    # 29.11.2026: names come from getdents64 decoded with surrogateescape; encode them back the same way
    if isinstance(s, bytes):
        return s
    try:
        return s.encode('utf-8', 'surrogateescape')
    except Exception:
        return s.encode('utf-8', 'replace')
def dec(s):
    # raw bytes -> the form both listings are compared in (libc listings are read as bytes too, 03.12.2026): python 3 text
    # decoded as UTF-8 with surrogateescape (B() gives the same bytes back), python 2 the bytes themselves (python 2.7 has
    # no surrogateescape: a non-UTF-8 name raised LookupError and ended the run without a RESULT). Never the filesystem
    # encoding: python 3.6 under the C locale uses ASCII there, so a UTF-8 name would read differently on the two sides.
    if PY2:
        return s
    return s.decode('utf-8', 'surrogateescape')
def out(s):
    # ASCII only: python 2 writing to a pipe (and python 3.6 under the C locale) cannot print other text
    if isinstance(s, bytes):
        s = s.decode('utf-8', 'replace')
    e = s.encode('ascii', 'backslashreplace')
    print(e if isinstance(e, str) else e.decode('ascii'))

def raw_list(path):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(B(path)), 0o200000, 0)
    if fd < 0:
        return None
    names = set(); buf = ctypes.create_string_buffer(1 << 20)
    while True:
        n = sc(NR['getdents64'], fd, buf, len(buf))
        if n <= 0:
            break
        raw = buf.raw[:n]; off = 0
        while off < n:
            rl = struct.unpack_from('H', raw, off + 16)[0]
            nm = dec(raw[off + 19: off + rl].split(b'\0', 1)[0])
            if nm not in ('.', '..'):
                names.add(nm)
            off += rl
    sc(NR['close'], fd)
    return names

def raw_readlink(path):
    buf = ctypes.create_string_buffer(4096)
    n = sc(NR['readlinkat'], AT_FDCWD, ctypes.c_char_p(B(path)), buf, 4096)
    return dec(buf.raw[:n]) if n > 0 else None

def raw_stat(path):
    buf = ctypes.create_string_buffer(256)
    if sc(NR['newfstatat'], AT_FDCWD, ctypes.c_char_p(B(path)), buf, 0x100) != 0:
        return None
    v = struct.unpack_from(STFMT, buf.raw, 0)
    return dict((k, v[i]) for k, i in STIDX.items())

def raw_read(path, limit=1 << 26):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(B(path)), 0, 0)
    if fd < 0:
        return None
    out = []; tot = 0; buf = ctypes.create_string_buffer(1 << 16)
    while tot < limit:
        n = sc(NR['read'], fd, buf, 1 << 16)
        if n <= 0:
            break
        out.append(buf.raw[:n]); tot += n
    sc(NR['close'], fd)
    return b''.join(out)

def raw_hash(path, algo):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(B(path)), 0, 0)
    if fd < 0:
        return None
    h = hashlib.new(algo); buf = ctypes.create_string_buffer(1 << 16)
    while True:
        n = sc(NR['read'], fd, buf, 1 << 16)
        if n <= 0:
            break
        h.update(buf.raw[:n])
    sc(NR['close'], fd)
    return h.hexdigest()

def ts(t):
    return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(t))

bad = []
def flag(msg):
    bad.append(msg); out('!! ' + msg)

# 0. identity
try:
    vend = open('/sys/class/dmi/id/sys_vendor').read().strip() + ' / ' + open('/sys/class/dmi/id/product_name').read().strip()
except Exception:
    vend = '?'
osr = ''
try:
    for l in open('/etc/os-release'):
        if l.startswith('PRETTY_NAME='):
            osr = l.split('=', 1)[1].strip().strip('"')
except Exception:
    pass
print('HOST %s | %s | %s | kernel %s | tainted=%s' % (platform.node(), osr, vend, platform.release(),
      (raw_read('/proc/sys/kernel/tainted') or b'?').strip().decode()))

# 1. every libkeyutils* file in lib dirs and their hwcap subdirectories (raw), with symlink targets and hashes
def is_dir(p):
    st = raw_stat(p)   # no symlink is followed: a link named tls/ is never entered (no loops)
    return bool(st) and st['mode'] & 0o170000 == 0o040000
def hwcap_subdirs(d, level=1):
    # tls/, haswell/, x86_64/, glibc-hwcaps/x86-64-v3/ ... from the RAW listing (a hidden one is entered too). At most 3
    # levels: glibc's deepest legacy search path is tls/haswell/x86_64, and only these names are entered (flat runtime)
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
libdirs = ['/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu', '/usr/lib64', '/lib64', '/usr/lib', '/lib', '/usr/local/lib']
seen = set(); keyfiles = []; hwdirs = []
for base in libdirs:
    for d in [base] + hwcap_subdirs(base):
        rp = os.path.realpath(d)
        if rp in seen:
            continue
        seen.add(rp)
        if d != base:
            hwdirs.append(d)
        r = raw_list(d)
        if r is None:
            continue
        for nm in sorted(x for x in r if 'keyutils' in x):
            p = d + '/' + nm
            st = raw_stat(p)
            tgt = raw_readlink(p)
            line = 'LIBKEYUTILS %s size=%s mode=%o mtime=%s ctime=%s' % (p, st and st['size'], st and st['mode'] or 0,
                   st and ts(st['mtime']), st and ts(st['ctime']))
            if tgt:
                line += ' -> %s' % tgt
            elif st and st['mode'] & 0o170000 == 0o100000:
                sha = raw_hash(p, 'sha256')
                line += ' sha256=%s' % sha
                keyfiles.append((p, nm, sha))
            out(line)
            if st and st['mode'] & 0o6000:
                flag('setuid/setgid bit on %s' % p)
            if nm.count('.') >= 4 and nm.endswith('.2') and not tgt:
                flag('Ebury-style extra library file %s' % p)
            if st and st['size'] in IMPLANT_SIZES:
                flag('%d-byte keyutils file %s (size of a known implant build: %s)' % (st['size'], p, IMPLANT_SIZES[st['size']]))
            if d != base:
                flag('keyutils file inside a hwcap/tls directory (the loader prefers it): %s' % p)

# 1b. libkeyutils content (02.12.2026). The known trojan is always a finding. With /etc/ebury-check/trusted-sha256 every
# libkeyutils* regular file must be listed there under its name, or match its package digest (dpkg md5sums, rpm
# FILEDIGESTS); a package update changes the hash but keeps the digest valid. Without the file only the trojan table is
# used: a forged rpmdb matches the trojan, so a digest alone proves nothing on an infected fleet.
def aliases(p):
    c = [p]
    for a in ('/lib/', '/lib64/', '/bin/', '/sbin/'):
        if p.startswith(a): c.append('/usr' + p)
        if p.startswith('/usr' + a): c.append(p[4:])
    return c
DPKGSUM = {}
for mf in glob.glob('/var/lib/dpkg/info/libkeyutils*.md5sums'):
    for l in (raw_read(mf, 1 << 20) or b'').splitlines():
        f = l.split(None, 1)
        if len(f) == 2 and re.match(br'^[0-9a-f]{32}$', f[0]):
            DPKGSUM[dec(b'/' + f[1].strip().lstrip(b'/'))] = f[0].decode('ascii')
def rpm_digest(p):
    # the FILEDIGESTS entry of p in its owning package; None when rpm is missing, fails or nothing owns p
    try:
        pr = subprocess.Popen(['rpm', '-q', '--qf', '[%{FILENAMES}\t%{FILEDIGESTS}\n]', '-f', p], stdout=subprocess.PIPE,
                              stderr=open(os.devnull, 'w'), universal_newlines=True)
        res = pr.communicate()[0]
    except Exception:
        return None
    if pr.returncode != 0:
        return None
    al = aliases(p)
    for l in res.splitlines():
        f = l.rsplit('\t', 1)
        if len(f) == 2 and f[0] in al and re.match(r'^[0-9a-f]{32,128}$', f[1]):
            return f[1]
    return None
def pkg_digest(p):
    for a in aliases(p):
        if a in DPKGSUM:
            return DPKGSUM[a], 'dpkg md5sums'
    if DPKGSUM:
        return None, ''
    return rpm_digest(p), 'rpm database'
DIGEST_ALGO = {32: 'md5', 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512'}
trusted = {}
tdata = raw_read(TRUSTED_FILE, 1 << 20)
for l in (tdata or b'').splitlines():
    f = l.split()
    if len(f) >= 2 and re.match(br'^[0-9a-f]{64}$', f[0]):
        trusted[f[0].decode('ascii')] = dec(f[1])
for p, nm, sha in keyfiles:
    if sha in KNOWN_BAD:
        flag('known trojan libkeyutils %s sha256=%s (%s)' % (p, sha, KNOWN_BAD[sha]))
        continue
    if not nm.startswith('libkeyutils'):
        continue
    dg, src = pkg_digest(p)
    pkg_ok = dg is not None and raw_hash(p, DIGEST_ALGO.get(len(dg), 'sha256')) == dg
    if tdata is not None:
        if trusted.get(sha) == nm:
            out('TRUSTED %s (listed in %s)' % (p, TRUSTED_FILE))
        elif pkg_ok:
            out('PKG-DIGEST %s matches the %s (not in %s)' % (p, src, TRUSTED_FILE))
        else:
            flag('libkeyutils file not trusted: %s sha256=%s is not in %s%s and %s' % (
                p, sha, TRUSTED_FILE, (' under its name (listed as %s)' % trusted[sha]) if sha in trusted else '',
                'differs from its package digest (%s)' % src if dg else 'has no package digest (no package owns it)'))
    elif dg is not None and not pkg_ok:
        out('INFO %s differs from its package digest (%s); not a finding without %s - verify it with the cure tool'
            % (p, src, TRUSTED_FILE))
if tdata is None:
    print('INFO no %s: libkeyutils files were checked against the known trojan hashes only' % TRUSTED_FILE)

# 2. ld.so.preload and ld.so.cache entries for keyutils
st = raw_stat('/etc/ld.so.preload')
if st:
    flag('/etc/ld.so.preload exists (raw): %r' % (raw_read('/etc/ld.so.preload') or b'')[:300])
else:
    print('OK no /etc/ld.so.preload (raw)')
cache = raw_read('/etc/ld.so.cache') or b''
ents = sorted(set(x for x in cache.split(b'\0') if b'keyutils' in x))
out('LDCACHE keyutils strings: %s' % [e.decode('utf-8', 'replace') for e in ents])   # out(): python 3.6 + C locale (03.12 review)
for e in ents:
    if e.count(b'.') >= 4 and e.endswith(b'.2'):
        flag('ld.so.cache references %s' % e.decode('utf-8', 'replace'))

# 3. dpkg md5sums verification with raw reads
pkgs = ['libkeyutils1', 'openssh-server', 'openssh-client', 'openssh-sftp-server', 'libc6', 'libc-bin', 'libpam-modules',
        'libpam-modules-bin', 'libpam0g', 'libpam-runtime', 'libpam-systemd', 'procps', 'coreutils', 'findutils', 'util-linux',
        'libselinux1', 'libaudit1', 'libssl3t64', 'libssl3', 'libcrypt1', 'libsystemd0', 'libkrb5-3', 'libgssapi-krb5-2',
        'libk5crypto3', 'libkrb5support0', 'libcom-err2', 'zlib1g', 'libwrap0', 'sudo', 'login', 'passwd', 'iproute2',
        'net-tools', 'systemd', 'libgcc-s1', 'libcap2', 'libpcre2-8-0', 'libzstd1', 'liblzma5', 'libgnutls30t64', 'libnss-systemd']
checked = 0; mism = []
for pk in pkgs:
    for mf in glob.glob('/var/lib/dpkg/info/%s.md5sums' % pk) + glob.glob('/var/lib/dpkg/info/%s:amd64.md5sums' % pk):
        for line in open(mf, 'rb'):
            try:
                h, rel = line.rstrip(b'\n').split(b'  ', 1)
            except ValueError:
                continue
            p = b'/' + rel
            st = raw_stat(p)
            if not st or st['mode'] & 0o170000 != 0o100000:
                continue
            got = raw_hash(p, 'md5'); checked += 1
            if got != h.decode():
                mism.append((pk, p.decode('utf-8', 'replace'), ts(st['ctime'])))
print('DPKG verified %d files from %d packages, %d mismatches' % (checked, len(pkgs), len(mism)))
for m in mism:
    flag('dpkg md5 MISMATCH pkg=%s file=%s ctime=%s' % m)
# also: top-level .so files in the multiarch dir not owned by any package list
owned = set()
for lf in glob.glob('/var/lib/dpkg/info/*.list'):
    try:
        for l in open(lf, 'rb'):
            owned.add(l.rstrip(b'\n'))
    except Exception:
        pass
unowned = []
for d in ['/usr/lib/x86_64-linux-gnu']:
    for nm in sorted(raw_list(d) or []):
        if '.so' not in nm:
            continue
        p = d + '/' + nm
        alt = '/lib/x86_64-linux-gnu/' + nm
        if B(p) not in owned and B(alt) not in owned:
            st = raw_stat(p)
            unowned.append('%s ctime=%s%s' % (p, st and ts(st['ctime']), (' -> ' + raw_readlink(p)) if raw_readlink(p) else ''))
print('UNOWNED .so in multiarch dir: %d' % len(unowned))
for u in unowned[:60]:
    out('   ' + u)

# 4. processes: raw vs libc, mapped libkeyutils, deleted exe, LD_PRELOAD
rpids = set(x for x in (raw_list('/proc') or []) if x.isdigit())
lpids = set(x for x in os.listdir('/proc') if x.isdigit())
time.sleep(0.5)
hid = set(p for p in rpids - lpids if raw_stat('/proc/%s' % p)) - set(x for x in os.listdir('/proc') if x.isdigit())
for p in sorted(hid, key=int):
    flag('HIDDEN PID %s comm=%s exe=%s' % (p, dec((raw_read('/proc/%s/comm' % p) or b'').strip()), raw_readlink('/proc/%s/exe' % p)))
kmaps = {}; deleted = []; preload = []
for p in sorted(rpids, key=int):
    mp = raw_read('/proc/%s/maps' % p, 1 << 24)
    if not mp:
        continue
    comm = dec((raw_read('/proc/%s/comm' % p) or b'').strip())
    libs = set(l.split(None, 5)[5] for l in dec(mp).splitlines() if len(l.split(None, 5)) == 6)
    for lb in libs:
        if 'keyutils' in lb or 'llz564' in lb or 'keystats' in lb:
            kmaps.setdefault(lb, set()).add(comm)
    exe = raw_readlink('/proc/%s/exe' % p) or ''
    if exe.endswith(' (deleted)'):
        deleted.append('%s %s %s' % (p, comm, exe))
    env = raw_read('/proc/%s/environ' % p, 1 << 20) or b''
    for kv in env.split(b'\0'):
        if kv.startswith(b'LD_PRELOAD=') or kv.startswith(b'LD_AUDIT='):
            preload.append('%s %s %s' % (p, comm, dec(kv[:200])))
print('PROCS raw=%d libc=%d hidden=%d' % (len(rpids), len(lpids), len(hid)))
for lb, cs in sorted(kmaps.items()):
    out('MAPPED %s by %d procs: %s' % (lb, len(cs), ', '.join(sorted(cs))[:300]))
    # 30.11.2026: strip ' (deleted)' first; the first-wave pattern is a DELETED .2 still mapped
    lbn = lb[:-len(' (deleted)')] if lb.endswith(' (deleted)') else lb
    if (lbn.count('.') >= 4 and lbn.endswith('.2')) or 'llz564' in lbn or 'keystats' in lbn or 'ebury' in lbn.lower():
        flag('process maps Ebury-style %s' % lb)
for x in deleted:
    out('DELETED-EXE ' + x)
for x in preload:
    flag('LD_PRELOAD/LD_AUDIT in env: ' + x)

# 5. /proc/net/unix raw vs libc, abstract @tmp- sockets
# 01.12.2026: compare sockets, not whole lines: RefCount and St change on live connections, and short-lived connections
# (cPHulk on a cPanel host) come and go between the two reads. Re-check after 0.5 s, like the hidden PIDs: a socket hidden
# by the rootkit is raw-only both times.
# 02.12.2026: the key is (Inode, Path), which stay fixed while the socket lives. The first column (Num) is the socket's
# kernel address printed with %pK: all zeros under kernel.kptr_restrict=2 (and for a reader without CAP_SYSLOG, e.g. in an
# unprivileged container), so keying on it collapsed every socket into one key and a hidden socket was never reported.
def unix_keys(lines):
    # Num RefCount Protocol Flags Type St Inode [Path]
    k = {}
    for l in lines[1:]:
        f = l.split()
        if len(f) >= 7:
            k[(f[6], ' '.join(f[7:]))] = l
        elif f:
            k[tuple(f)] = l
    return k
# 03.12.2026: the libc view is read through libc read() as BYTES and decoded like the raw view (text mode raised
# UnicodeDecodeError on a non-UTF-8 socket path, or on any non-ASCII byte under a C locale on python 3.6: no RESULT;
# python 2 compared unicode with bytes: a false hidden socket)
def lib_unix():
    f = open('/proc/net/unix', 'rb')
    try:
        return f.read().decode('utf-8', 'replace').splitlines()
    finally:
        f.close()
rawu = (raw_read('/proc/net/unix') or b'').decode('utf-8', 'replace').splitlines()
libu = lib_unix()
rk, lk = unix_keys(rawu), unix_keys(libu)
cand = set(rk) - set(lk)
if cand:
    time.sleep(0.5)
    rk2 = unix_keys((raw_read('/proc/net/unix') or b'').decode('utf-8', 'replace').splitlines())
    lk2 = unix_keys(lib_unix())
    cand = set(k for k in cand if k in rk2 and k not in lk2)
onlyraw = [rk[k] for k in cand]
print('UNIX sockets raw=%d libc=%d raw-only=%d' % (len(rawu), len(libu), len(onlyraw)))
for l in sorted(onlyraw)[:20]:
    flag('socket hidden from libc: ' + l)
tmpabs = [l.split()[-1] for l in rawu if len(l.split()) >= 8 and l.split()[-1].startswith('@tmp-')]
out('ABSTRACT @tmp- sockets: %s' % tmpabs[:20])   # out(): any user can bind a non-ASCII @tmp- name (03.12 review)

# 6. kernel modules: /sys/module raw vs /proc/modules
pm = set(l.split()[0] for l in (raw_read('/proc/modules') or b'').decode().splitlines() if l)
sm = set(x for x in (raw_list('/sys/module') or []) if raw_stat('/sys/module/%s/initstate' % x))
print('MODULES /proc/modules=%d /sys/module(loadable)=%d' % (len(pm), len(sm)))
for m in sorted(sm - pm):
    flag('module in /sys/module but not /proc/modules: %s' % m)

# 7. recursive raw-vs-libc directory walk
# 02.12.2026: + /usr/lib64 (EL: its tls/, glibc-hwcaps/ and security/ one level down) and every hwcap dir from section 1
# 03.12.2026: the walk has a budget (WALK_MAX directories). The small roots where an implant or its helpers live come
# first; /usr/local (all of cPanel) and /home (about 70 directories per account at depth 4) come last, so a big shared
# host spends the budget there and not before /tmp, /dev/shm or the hwcap dirs. Where the budget ran out is printed.
WALK_MAX = 40000
roots = [(d, 1) for d in hwdirs]
roots += [('/tmp', 3), ('/var/tmp', 3), ('/dev/shm', 3), ('/run', 2), ('/boot', 2), ('/etc', 3), ('/usr/lib64', 2),
          ('/usr/lib/x86_64-linux-gnu', 2), ('/usr/lib/x86_64-linux-gnu/security', 1), ('/usr/sbin', 1), ('/usr/bin', 1),
          ('/usr/lib/systemd', 2), ('/var/lib/dpkg/info', 1), ('/root', 3), ('/var/spool', 3), ('/opt', 2),
          ('/usr/local', 4), ('/home', 4)]
ndirs = [0]; hidden_files = []; walk_cand = []; walked = {}; candset = set(); truncated = []
def lib_names(d):
    # libc's listing as bytes (readdir through libc), decoded like raw_list()
    return set(dec(x) for x in os.listdir(B(d)))
def walk(d, depth):
    if walked.get(d, 0) >= depth:   # a dir reached from two roots is listed once
        return
    if ndirs[0] >= WALK_MAX:
        if not truncated:
            truncated.append(d)     # the first directory the budget did not cover
        return
    walked[d] = depth
    r = raw_list(d)
    if r is None:
        return
    ndirs[0] += 1
    try:
        l = lib_names(d)
    except Exception:
        l = None
    if l is not None:
        for nm in sorted(r - l):
            if (d, nm) not in candset:
                candset.add((d, nm)); walk_cand.append((d, nm))   # re-checked after the walk (01.12.2026: busy /tmp, /run, /home races)
    if depth <= 1:
        return
    for nm in r:
        p = d.rstrip('/') + '/' + nm
        st = raw_stat(p)
        if st and st['mode'] & 0o170000 == 0o040000:
            walk(p, depth - 1)
notreached = []
for d, dep in roots:
    if truncated and d not in walked:
        notreached.append(d)
    walk(d, dep)
if walk_cand:
    time.sleep(0.5)
    relist = {}
    for d, nm in walk_cand:
        if d not in relist:
            try:
                relist[d] = (raw_list(d) or set(), lib_names(d))
            except Exception:
                relist[d] = (raw_list(d) or set(), None)
        r2, l2 = relist[d]
        p = d.rstrip('/') + '/' + nm
        st = raw_stat(p)
        if nm in r2 and l2 is not None and nm not in l2 and st:
            hidden_files.append('%s size=%s ctime=%s' % (p, st['size'], ts(st['ctime'])))
print('WALK dirs=%d hidden=%d' % (ndirs[0], len(hidden_files)))
if truncated:
    out('INFO WALK truncated at %s after %d dirs (budget %d): the raw-vs-libc walk did not cover the rest of that root%s'
        % (truncated[0], ndirs[0], WALK_MAX, ('; roots not reached: ' + ' '.join(notreached)[:300]) if notreached else ''))
for h in hidden_files[:40]:
    flag('HIDDEN FILE ' + h)

# clean-partial (03.12.2026): nothing found, but the walk stopped at its budget (the daily wrapper does not alert on it,
# sweep.sh shows partial(deep))
print('RESULT: %s (%d findings%s)' % ('SUSPICIOUS' if bad else ('clean-partial' if truncated else 'clean'), len(bad),
                                     '; walk truncated' if truncated else ''))
