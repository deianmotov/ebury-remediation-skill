# READ-ONLY survey for planning a no-reboot Ebury cleanup (py2/py3, x86_64).
# Everything security-relevant is read with raw syscalls so libc hooks cannot lie.
# Prints one JSON document. Changes nothing on the host.
from __future__ import print_function
import ctypes, os, struct, sys, platform, hashlib, json, re, time

if platform.machine() not in ('x86_64', 'amd64'):
    print(json.dumps({'skipped': 'arch ' + platform.machine()})); sys.exit(0)
NR = dict(openat=257, getdents64=217, readlinkat=267, newfstatat=262, read=0, close=3)
STFMT = 'QQQIIIiQqqqqqqqqq'
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
AT_FDCWD = -100
O_DIRECTORY = 0o200000

def B(s):
    return s if isinstance(s, bytes) else s.encode('utf-8', 'surrogateescape') if sys.version_info[0] > 2 else s
def U(s):
    if isinstance(s, bytes):
        try:
            return s.decode('utf-8', 'replace')
        except Exception:
            return repr(s)
    return s
def sc(*a):
    return libc.syscall(*[ctypes.c_long(x) if isinstance(x, int) else x for x in a])

def rlist(path):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(B(path)), O_DIRECTORY, 0)
    if fd < 0:
        return None
    out = []
    buf = ctypes.create_string_buffer(1 << 18)
    while True:
        n = sc(NR['getdents64'], fd, buf, len(buf))
        if n <= 0:
            break
        raw = buf.raw[:n]; off = 0
        while off < n:
            rl = struct.unpack_from('H', raw, off + 16)[0]
            nm = U(raw[off + 19:off + rl].split(b'\0', 1)[0])
            if nm not in ('.', '..'):
                out.append(nm)
            off += rl
    sc(NR['close'], fd)
    return out

def rread(path, lim=1 << 22):
    fd = sc(NR['openat'], AT_FDCWD, ctypes.c_char_p(B(path)), 0, 0)
    if fd < 0:
        return None
    parts = []; tot = 0
    buf = ctypes.create_string_buffer(65536)
    while tot < lim:
        n = sc(NR['read'], fd, buf, 65536)
        if n <= 0:
            break
        parts.append(buf.raw[:n]); tot += n
    sc(NR['close'], fd)
    return b''.join(parts)

def rlink(path):
    buf = ctypes.create_string_buffer(4096)
    n = sc(NR['readlinkat'], AT_FDCWD, ctypes.c_char_p(B(path)), buf, 4096)
    return U(buf.raw[:n]) if n > 0 else None

def rstat(path, follow=False):
    buf = ctypes.create_string_buffer(256)
    r = sc(NR['newfstatat'], AT_FDCWD, ctypes.c_char_p(B(path)), buf, 0 if follow else 0x100)
    if r != 0:
        return None
    v = struct.unpack_from(STFMT, buf.raw, 0)
    return dict(dev=v[0], ino=v[1], mode=v[3], uid=v[4], size=v[8], mtime=v[13], ctime=v[15])

def sha16(path):
    d = rread(path, 1 << 26)
    return hashlib.sha256(d).hexdigest()[:16] if d is not None else None

def iso(t):
    return time.strftime('%Y-%m-%d %H:%M', time.gmtime(t))

R = {}
osr = U(rread('/etc/os-release') or b'')
m = re.search(r'^PRETTY_NAME="?([^"\n]*)', osr, re.M)
R['os'] = m.group(1) if m else U(rread('/etc/redhat-release') or b'?').strip()
R['kernel'] = U(rread('/proc/sys/kernel/osrelease') or b'?').strip()
R['uptime_days'] = round(float(U(rread('/proc/uptime') or b'0 0').split()[0]) / 86400, 1)
R['hostname'] = U(rread('/proc/sys/kernel/hostname') or b'?').strip()

# ---- keyutils files ----
KNOWN = (64600, 63368, 63328, 57808, 63312, 67464, 67480)   # 2.0.9: the cure tool's KNOWN_IMPLANT_SIZES (67480 = Ebury 1.8.5)
MALRE = re.compile(r'^libkeyutils\.so\.1\.\d+\.2$')
kdirs = ['/usr/lib64', '/lib64', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu', '/usr/lib64/tls', '/lib64/tls',
         '/usr/lib/x86_64-linux-gnu/tls', '/lib/x86_64-linux-gnu/tls', '/usr/lib', '/lib', '/usr/local/lib', '/usr/local/lib64']
seen = set(); kfiles = []; mal_names = set(); mal_inodes = set(); links = []
for d in kdirs:
    st = rstat(d, follow=True)
    if not st or (st['dev'], st['ino']) in seen:
        continue
    seen.add((st['dev'], st['ino']))
    raw = rlist(d) or []
    try:
        vis = set(U(x) for x in os.listdir(d))
    except Exception:
        vis = set()
    for nm in raw:
        if 'keyutils' not in nm:
            continue
        p = d + '/' + nm
        s = rstat(p)
        if not s:
            continue
        e = dict(path=p, hidden_from_libc=(nm not in vis), size=s['size'], mode='%o' % s['mode'], ctime=iso(s['ctime']), mtime=iso(s['mtime']))
        if s['mode'] & 0o170000 == 0o120000:
            e['link'] = rlink(p)
            try:
                e['libc_link'] = os.readlink(p)
            except Exception:
                e['libc_link'] = None
            links.append(e)
        else:
            e['sha16'] = sha16(p)
            e['suid'] = bool(s['mode'] & 0o4000)
            bad = e['suid'] or MALRE.match(nm) or s['size'] in KNOWN or e['hidden_from_libc'] or '/tls' in d
            e['malicious'] = bool(bad)
            if bad:
                mal_names.add(nm); mal_inodes.add((s['dev'], s['ino']))
        kfiles.append(e)
R['keyutils_files'] = kfiles

# ---- preload / env persistence ----
R['ld_so_preload'] = None
s = rstat('/etc/ld.so.preload')
if s:
    R['ld_so_preload'] = dict(size=s['size'], content=U(rread('/etc/ld.so.preload', 4096) or b'')[:300],
                              hidden_from_libc=not os.path.exists('/etc/ld.so.preload'))
env_hits = []
for f in ['/etc/environment', '/etc/profile', '/etc/bashrc', '/etc/bash.bashrc', '/root/.bashrc', '/root/.bash_profile', '/root/.profile', '/etc/sysconfig/sshd', '/etc/default/ssh']:
    d = rread(f, 1 << 20)
    if d and (b'LD_PRELOAD' in d or b'LD_AUDIT' in d or b'LD_LIBRARY_PATH' in d):
        env_hits.append(f)
for dd in ['/etc/profile.d', '/etc/systemd/system', '/etc/systemd/system.conf.d', '/etc/systemd/system/sshd.service.d', '/etc/systemd/system/ssh.service.d']:
    for nm in rlist(dd) or []:
        d = rread(dd + '/' + nm, 1 << 20)
        if d and (b'LD_PRELOAD' in d or b'LD_AUDIT' in d):
            env_hits.append(dd + '/' + nm)
R['ld_env_in_config'] = env_hits

# ---- static helper binaries usable for a live fix ----
def elf_static(path):
    d = rread(path, 1 << 16)
    if not d or d[:4] != b'\x7fELF' or len(d) < 64:
        return None
    phoff = struct.unpack_from('<Q', d, 32)[0]; phent, phnum = struct.unpack_from('<HH', d, 54)
    for i in range(phnum):
        o = phoff + i * phent
        if o + 4 > len(d):
            return None
        if struct.unpack_from('<I', d, o)[0] == 3:
            return False
    return True
static = {}
for p in ['/sbin/ldconfig', '/usr/sbin/ldconfig', '/sbin/ldconfig.real', '/usr/sbin/ldconfig.real', '/sbin/sln', '/usr/sbin/sln',
          '/bin/busybox', '/usr/bin/busybox', '/sbin/busybox', '/usr/sbin/busybox', '/usr/lib/initramfs-tools/bin/busybox', '/usr/libexec/busybox']:
    r = elf_static(p)
    if r is not None:
        static[p] = 'static' if r else 'dynamic'
R['static_tools'] = static
R['has_gcc'] = any(rstat(p) for p in ['/usr/bin/gcc', '/usr/bin/cc'])
R['pkg'] = 'dpkg' if rstat('/var/lib/dpkg/status') else ('rpm' if rstat('/var/lib/rpm') else '?')

# ---- processes ----
hz = os.sysconf('SC_CLK_TCK')
btime = 0
for line in U(rread('/proc/stat') or b'').splitlines():
    if line.startswith('btime'):
        btime = int(line.split()[1])
raw_pids = [p for p in (rlist('/proc') or []) if p.isdigit()]
try:
    libc_pids = set(p for p in os.listdir('/proc') if p.isdigit())
except Exception:
    libc_pids = set()
mymnt = rlink('/proc/self/ns/mnt')
mypid = str(os.getpid()); myppid = str(os.getppid())

# socket IOC inodes
unix = U(rread('/proc/net/unix', 1 << 24) or b'')
ioc_inodes = {}
pat = re.compile(r'^@(event|tmp)-[A-Za-z0-9]{10}$')
for l in unix.splitlines()[1:]:
    f = l.split()
    if len(f) >= 8 and pat.match(f[-1]):
        ioc_inodes[f[6]] = f[-1]
R['ioc_sockets'] = sorted(set(ioc_inodes.values()))

def unit_of(cg):
    u = None
    for line in cg.splitlines():
        parts = line.split(':', 2)
        if len(parts) == 3 and (parts[1] in ('name=systemd', '') ):
            path = parts[2]
            segs = [s for s in path.split('/') if s]
            for sg in reversed(segs):
                if sg.endswith(('.service', '.scope')):
                    u = sg; break
            if u:
                break
            u = path or u
    return u

procs = []; by_unit = {}; total = 0
qemu = dict(total=0, mapped=0); dbs = []
for p in raw_pids:
    if p in (mypid, myppid):
        continue
    maps = rread('/proc/%s/maps' % p, 1 << 24)
    if maps is None:
        continue
    total += 1
    maps = U(maps)
    kpaths = set()
    for line in maps.splitlines():
        if 'keyutils' in line:
            f = line.split(None, 5)
            if len(f) == 6:
                kpaths.add(f[5])
    malmap = sorted(k for k in kpaths if MALRE.match(os.path.basename(k.replace(' (deleted)', ''))) or '(deleted)' in k or '/tls/' in k
                    or os.path.basename(k) in mal_names)
    comm = U(rread('/proc/%s/comm' % p) or b'?').strip()
    exe = rlink('/proc/%s/exe' % p)
    if 'qemu' in comm or (exe and 'qemu' in exe):
        qemu['total'] += 1
        if malmap:
            qemu['mapped'] += 1
    stat = U(rread('/proc/%s/stat' % p) or b'')
    try:
        rest = stat.rsplit(')', 1)[1].split()
        ppid = rest[1]; start = iso(btime + int(rest[19]) / hz)
    except Exception:
        ppid = '?'; start = '?'
    env = rread('/proc/%s/environ' % p, 1 << 20) or b''
    lp = [U(x) for x in env.split(b'\0') if x.startswith(b'LD_PRELOAD=') or x.startswith(b'LD_AUDIT=')]
    hidden = p not in libc_pids and rstat('/proc/%s' % p) is not None
    socks = []
    if hidden or malmap or p == '1' or ioc_inodes:
        for fdn in rlist('/proc/%s/fd' % p) or []:
            t = rlink('/proc/%s/fd/%s' % (p, fdn)) or ''
            if t.startswith('socket:['):
                ino = t[8:-1]
                if ino in ioc_inodes:
                    socks.append(ioc_inodes[ino])
    if comm in ('mysqld', 'mariadbd', 'postgres') and not dbs.count(comm):
        dbs.append(comm)
    if not (malmap or lp or hidden or socks or p == '1'):
        continue
    unit = unit_of(U(rread('/proc/%s/cgroup' % p) or b''))
    uid = '?'
    for line in U(rread('/proc/%s/status' % p) or b'').splitlines():
        if line.startswith('Uid:'):
            uid = line.split()[1]
    e = dict(pid=int(p), ppid=ppid, comm=comm, exe=exe, uid=uid, start=start, unit=unit,
             other_mntns=(rlink('/proc/%s/ns/mnt' % p) != mymnt), maps_mal=malmap, ld_env=lp[:2], hidden=hidden, ioc_sockets=socks)
    procs.append(e)
    k = unit or '?'
    u = by_unit.setdefault(k, dict(n=0, comms={}, hidden=0, sockets=0))
    u['n'] += 1; u['comms'][comm] = u['comms'].get(comm, 0) + 1
    u['hidden'] += int(hidden); u['sockets'] += int(bool(socks))

R['proc_total'] = total
R['pid1'] = [x for x in procs if x['pid'] == 1]
R['hidden_procs'] = [x for x in procs if x['hidden']][:30]
R['socket_owners'] = [x for x in procs if x['ioc_sockets'] and not x['hidden']][:30]
R['mapped_by_unit'] = by_unit
R['mapped_count'] = sum(1 for x in procs if x['maps_mal'])
R['ld_env_count'] = sum(1 for x in procs if x['ld_env'])
R['other_mntns_mapped'] = sum(1 for x in procs if x['other_mntns'] and x['maps_mal'])
R['qemu'] = qemu
R['databases'] = dbs
R['sshd_masters'] = [dict(pid=x['pid'], unit=x['unit'], maps_mal=bool(x['maps_mal']), ld_env=bool(x['ld_env']), start=x['start'])
                     for x in procs if x['comm'] == 'sshd' and x['ppid'] == '1']
R['sample_procs'] = [dict((k, x[k]) for k in ('pid', 'comm', 'unit', 'start', 'maps_mal', 'ld_env', 'uid')) for x in procs if x['maps_mal'] or x['ld_env']][:25]
for u in ['ssh.socket', 'sshd.socket']:
    for d in ['/etc/systemd/system/sockets.target.wants', '/lib/systemd/system/sockets.target.wants', '/usr/lib/systemd/system/sockets.target.wants']:
        if rstat(d + '/' + u):
            R['ssh_socket_activation'] = d + '/' + u
print(json.dumps(R, sort_keys=True))
