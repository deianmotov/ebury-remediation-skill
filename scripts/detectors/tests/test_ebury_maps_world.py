# Whole-script tests for ebury_maps.py (01.12.2026): the real script runs against a simulated /proc (processes, mount
# namespaces, roots, maps, memfd, /proc/PID/mem, files) and a simulated rpm. Contacts nothing, needs no Linux.
#   python3 -I test_ebury_maps_world.py [path/to/ebury_maps.py]
# 02.12.2026: rpm answers 'rpm -q --qf %{INSTALLTID} -f PATH' from a per-test dict (w.tids), and the rpm ';hex' remnant
# path runs end to end (holders across processes, allow-maps, FLAG/NOTE text); RESULT: clean-partial without a package db.
# The harness needs Python >= 3.8. The detectors must also run under python2.7 (CentOS 7): before a deploy, run all five
# read-only on one EL7 host or a centos:7 container ('python -E -s ebury_maps.py'), see test_py27_compat.py.
import ast, contextlib, io, os, platform, struct, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'ebury_maps.py')
platform.machine = lambda: 'x86_64'

def elf(soname=None, needed=(b'libc.so.6',), interp=False, et=3, extra=b''):
    strtab = b'\0'; offs = {}
    for s in ([soname] if soname else []) + list(needed):
        offs[s] = len(strtab); strtab += s + b'\0'
    ip = b'/lib64/ld-linux-x86-64.so.2\0'
    n_ph = 3 if interp else 2
    dyn_off = 64 + 56 * n_ph
    d = [(1, offs[s]) for s in needed] + ([(14, offs[soname])] if soname else [])
    str_off = dyn_off + 16 * (len(d) + 2)
    d += [(5, str_off), (0, 0)]
    dynb = b''.join(struct.pack('<qQ', t, v) for t, v in d)
    int_off = str_off + len(strtab); end = int_off + len(ip) + len(extra)
    hdr = b'\x7fELF\x02\x01\x01' + b'\0' * 9 + struct.pack('<HHIQQQIHHHHHH', et, 62, 1, 0, 64, 0, 0, 64, 56, n_ph, 64, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 0, 0, 0, end, end, 4096) + struct.pack('<IIQQQQQQ', 2, 6, dyn_off, dyn_off, dyn_off, len(dynb), len(dynb), 8)
    if interp: ph += struct.pack('<IIQQQQQQ', 3, 4, int_off, int_off, int_off, len(ip), len(ip), 1)
    b = hdr + ph + dynb
    return b + b'\0' * (str_off - len(b)) + strtab + ip + extra
PROG = elf(interp=True); LIB = elf(soname=b'libz.so.1')
BTIME = 1700000000; HOSTNS = 'mnt:[4026531840]'

class World:
    def __init__(self):
        self.procs = {}; self.files = {}; self.mem = {}; self.memfail = False; self.bind = set(); self.boom = set()
        self.tids = {}; self.runs = set()   # rpm INSTALLTIDs per path; pids whose /proc/PID/exe is the mapped inode
        self.owned = set('/usr/share/pad/%d' % i for i in range(1200)) | {'/usr/bin/bash', '/usr/sbin/sshd', '/usr/lib64/libz.so.1.2.7',
                     '/usr/lib64/libc.so.6', '/opt/cpanel/ea-php83/root/usr/sbin/php-fpm'}
        self.ondisk = {'host': set(self.owned) | {'/usr/local/cpanel/libexec/cphulkd'}}
        self.proc(1, 'systemd', [('55aa00000000-55aa00100000', 'r-xp', 'fd:00', '10', '/usr/lib/systemd/systemd', PROG)])
        self.owned.add('/usr/lib/systemd/systemd')
    def proc(self, pid, comm, maps, mnt=HOSTNS, root='host', ppid='1', start=BTIME + 100, exe=None, jail='/', tasks=None, listed=True):
        self.procs[str(pid)] = dict(comm=comm, maps=maps, mnt=mnt, root=root, ppid=ppid, start=start, exe=exe, jail=jail, tasks=tasks, listed=listed)
        for rng, perms, dev, ino, path, content in maps:
            a, b = rng.split('-')
            if content is not None: self.files['/proc/%s/map_files/%x-%x' % (pid, int(a, 16), int(b, 16))] = content

def run(w):
    def mapstext(maps):
        return ''.join(('%s %s 00000000 %s %s %s\n' % (r, pe, dv, ino, pa)).replace(' \n', '\n') for r, pe, dv, ino, pa, c in maps).encode()
    def rread_b(p, lim=1 << 23):
        parts = p.split('/')
        if len(parts) > 2 and parts[2] in w.boom: raise ValueError('simulated')
        if p == '/proc/stat': return ('btime %d\n' % BTIME).encode()
        parts = p.split('/')
        if p.startswith('/proc/') and len(parts) == 4 and parts[2] in w.procs:
            pr = w.procs[parts[2]]
            if parts[3] == 'maps':
                return mapstext(pr['maps'])
            if parts[3] == 'comm': return (pr['comm'] + '\n').encode()
            if parts[3] == 'stat':
                rest = ['S', pr['ppid']] + ['0'] * 17 + [str(int((pr['start'] - BTIME) * 100))] + ['0'] * 10
                return ('%s (%s) %s\n' % (parts[2], pr['comm'], ' '.join(rest))).encode()
        v = w.files.get(p)
        return v[:lim] if v is not None else None
    def rread(p, lim=1 << 24):
        b = rread_b(p, lim); return None if b is None else b.decode('utf-8', 'surrogateescape')
    def rlist(p):
        if p == '/proc': return sorted([k for k, v in w.procs.items() if v['listed']], key=int) + ['self', 'stat']
        parts = p.split('/')
        if len(parts) == 4 and parts[3] == 'task' and parts[2] in w.procs:
            return [parts[2]] + sorted(w.procs[parts[2]]['tasks'] or [])
        return []
    def rlink(p):
        parts = p.split('/')
        if p == '/proc/self/ns/mnt': return HOSTNS
        if len(parts) > 3 and parts[2] in w.procs:
            if parts[3] == 'ns': return w.procs[parts[2]]['mnt']
            if parts[3] == 'exe': return w.procs[parts[2]]['exe']
            if parts[3] == 'root': return w.procs[parts[2]]['jail']
        return None
    def rpread(p, off, n):
        if w.memfail: return None
        pid = p.split('/')[2]; return w.mem.get((pid, off), b'\0\0\0\0')[:n]
    def root_id(p):
        if p == '/': return ('host',)
        pid = p.split('/')[2]; return (w.procs[pid]['root'],) if pid in w.procs and w.procs[pid]['root'] else None
    def where(pid, own_ns):
        return w.ondisk.get('host' if own_ns else w.procs[pid]['root'], set())
    def exists_file(pid, p, own_ns): return p in where(pid, own_ns)
    def exists_any(pid, p, own_ns): return p in where(pid, own_ns)
    def exe_is(pid, dev, ino):
        return pid in w.runs
    def same_dir(a, b):
        return a in w.bind   # w.bind: host paths whose directory is bind-mounted into the jail
    class P:
        def __init__(self, argv, **kw):
            self.returncode = 0
            self.out = '\n'.join(sorted(w.owned)) + '\n' if argv[:2] == ['rpm', '-qal'] else ''
            if argv[:2] == ['rpm', '-q']:
                t = w.tids.get(argv[-1])
                if t: self.out = ''.join('%d\n' % x for x in t)
                else: self.returncode = 1
        def communicate(self): return (self.out, None)
    subprocess.Popen = P
    INJ = dict(rread=rread, rlist=rlist, rlink=rlink, rread_b=rread_b, rpread=rpread, root_id=root_id,
               exists_file=exists_file, exists_any=exists_any, exe_is=exe_is, same_dir=same_dir)
    tree = ast.parse(open(SRC).read())
    tree.body = [n for n in tree.body if not (isinstance(n, ast.FunctionDef) and n.name in INJ)]
    NS = dict(INJ, __name__='ebury_maps')
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try: exec(compile(tree, SRC, 'exec'), NS)
        except SystemExit: pass
    return out.getvalue()

fails = 0
def check(name, w, want_result, want=(), not_want=()):
    global fails
    out = run(w); res = [l for l in out.splitlines() if l.startswith('RESULT')]
    good = bool(res) and res[0].startswith('RESULT: ' + want_result) and all(x in out for x in want) and not any(x in out for x in not_want)
    print('%s  %-66s %s' % ('PASS' if good else 'FAIL', name, (res or ['NO RESULT'])[0][:60]))
    if not good:
        fails += 1; print('      ' + out.replace('\n', '\n      ')[:1500])
SANDBOX = 'mnt:[4026532201]'; CONT = 'mnt:[4026533000]'
R = lambda a: '%x-%x' % (a, a + 0x1000)

print('--- mount namespaces')
w = World(); check('baseline: host process with packaged code', w, 'clean')
w = World(); w.proc(500, 'logind', [(R(0x7f0000000000), 'r-xp', 'fd:00', '77', '/usr/lib64/libevil.so.9 (deleted)', LIB)], mnt=SANDBOX)
check('systemd-sandboxed service (own mnt ns, host root) is scanned now', w, 'SUSPICIOUS', ['/usr/lib64/libevil.so.9'])
w = World(); w.proc(501, 'implant', [(R(0x400000), 'r-xp', 'fd:00', '78', '/usr/sbin/crond-x', PROG)], mnt=SANDBOX)
check('unshare -m implant at an unowned system path', w, 'SUSPICIOUS', ['/usr/sbin/crond-x'])
w = World(); w.proc(502, 'chronyd', [(R(0x7f0000000000), 'r-xp', 'fd:00', '79', '/usr/lib64/libz.so.1.2.7', LIB)], mnt=SANDBOX)
check('sandboxed service with packaged code', w, 'clean')
w = World(); w.proc(503, 'lsphp', [(R(0x7f0000000000), 'r-xp', 'fd:01', '80', '/usr/lib64/libcontainer-only.so', LIB)], mnt=CONT, root='cage')
check('container: its own unowned libraries are not judged against the host rpm db', w, 'clean', ['processes under another root'])
w = World(); w.proc(504, 'xmrig', [(R(0x400000), 'r-xp', 'fd:01', '81', '/tmp/.x/xmrig', PROG)], mnt=CONT, root='cage')
check('container: code under /tmp', w, 'SUSPICIOUS', ['temp dir inside a container', '/tmp/.x/xmrig'])
w = World(); w.proc(505, 'sshd', [(R(0x400000), 'r-xp', 'fd:00', '82', '/usr/sbin/sshd', PROG)], root='var-empty')
check('chroot in the host mnt ns (sshd privsep) keeps the full scan', w, 'clean', not_want=['another root'])

print('--- memfd')
w = World(); w.proc(510, 'kworkerd', [(R(0x7f0000000000), 'r-xp', '00:01', '90', '/memfd: (deleted)', PROG)])
check('memfd holding an ELF (fileless exec) in the host ns', w, 'SUSPICIOUS', ['ELF program loaded from memory'])
w = World(); w.proc(511, 'x', [(R(0x7f0000000000), 'r-xp', '00:01', '91', '/memfd:doublemapper (deleted)', PROG)], mnt=CONT, root='docker')
check('memfd named doublemapper but holding an ELF: still FLAG', w, 'SUSPICIOUS', ['ELF program loaded from memory'])
w = World(); w.proc(512, 'dotnet', [(R(0x7f0000000000), 'r-xs', '00:01', '92', '/memfd:doublemapper (deleted)', b'\x48\x89\xe5' * 10)], mnt=CONT, root='docker')
check('.NET doublemapper JIT memfd in a container', w, 'clean', ['JIT code'])
w = World(); w.proc(513, 'svc', [(R(0x7f0000000000), 'r-xp', '00:01', '93', '/memfd:payload (deleted)', b'\x90' * 64)])
check('memfd with an unknown name and shellcode', w, 'SUSPICIOUS', ['unknown name'])
UMH = elf(interp=True, extra=b'bpfilter: loaded\0')
w = World(); w.proc(514, 'none', [(R(0x558d59ef0000), 'r-xp', '00:01', '24840', '/ (deleted)', UMH)], ppid='2', exe='/ (deleted)')
w.proc(515, 'bpfilter_umh', [(R(0x556722b4b000), 'r-xp', '00:24', '2', '/bpfilter_umh', UMH)], ppid='2', exe='/bpfilter_umh')
check('kernel bpfilter_umh helpers (parent kthreadd)', w, 'clean', ['kernel user-mode helper'])
w = World(); w.proc(516, 'none', [(R(0x558d59ef0000), 'r-xp', '00:01', '24841', '/ (deleted)', PROG)], ppid='1')
check('same shape but parent is not kthreadd', w, 'SUSPICIOUS', ['never holds code'])

print('--- anonymous executable memory')
w = World(); w.proc(520, 'php-fpm', [(R(0x7f1000000000), 'rwxp', '00:00', '0', '', None)])
check('JIT buffer (anonymous rwx, no ELF header)', w, 'clean')
w = World(); w.proc(521, 'sshd', [(R(0x7f2000000000), 'r-xp', '00:00', '0', '', None)]); w.mem[('521', 0x7f2000000000)] = b'\x7fELF'
check('anonymous r-x region that starts with an ELF header', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'])
w = World(); w.proc(522, 'cron', [(R(0x7f3000000000), 'r--p', '00:00', '0', '', None), ('7f3000001000-7f3000005000', 'r-xp', '00:00', '0', '', None)])
w.mem[('522', 0x7f3000000000)] = b'\x7fELF'
check('ELF header in the anonymous r-- region right before the code', w, 'SUSPICIOUS', ['ANONYMOUS executable memory', '0x7f3000000000'])
w = World(); w.proc(523, 'bash', [(R(0x7ffd00000000), 'r-xp', '00:00', '0', '[vdso]', None)]); w.mem[('523', 0x7ffd00000000)] = b'\x7fELF'
check('[vdso] is an ELF image and is skipped', w, 'clean')
w = World(); w.proc(524, 'java', [(R(0x7f4000000000), 'r-xs', '00:05', '99', '/dev/zero (deleted)', None)])
check('shared anonymous code (/dev/zero (deleted)) without ELF', w, 'clean')
w = World(); w.proc(525, 'java', [(R(0x7f4000000000), 'r-xs', '00:05', '99', '/dev/zero (deleted)', None)]); w.mem[('525', 0x7f4000000000)] = b'\x7fELF'
check('shared anonymous code with an ELF header', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'])
w = World(); w.proc(526, 'lsphp', [(R(0x7f5000000000), 'r-xp', '00:00', '0', '', None)], mnt=CONT, root='cage'); w.mem[('526', 0x7f5000000000)] = b'\x7fELF'
check('anonymous ELF inside a container', w, 'SUSPICIOUS', ['(container)'])

print('--- outside the system dirs')
w = World(); w.proc(530, 'kdevtmpfsi', [(R(0x400000), 'r-xp', 'fd:00', '100', '/root/.cache/kdevtmpfsi (deleted)', PROG)])
check('deleted program in /root with nothing at its path', w, 'SUSPICIOUS', ['nothing at that path now'])
w = World(); w.files['/usr/local/cpanel/libexec/cphulkd'] = PROG; w.proc(531, 'cPhulkd', [(R(0x400000), 'r-xp', 'fd:00', '101', '/usr/local/cpanel/libexec/cphulkd (deleted)', PROG)])
check('vendor binary replaced in place (cPanel update)', w, 'clean', ['replaced in place'])
w = World(); w.files['/usr/local/cpanel/libexec/cphulkd'] = PROG; w.proc(532, 'cPhulkd', [(R(0x400000), 'r-xp', 'fd:00', '102', '/usr/local/cpanel/libexec/cphulkd (deleted)', elf(interp=True, extra=b'@tmp-AXavD9MZ6M\0'))])
check('replaced in place but the old copy carries an Ebury socket name', w, 'SUSPICIOUS', ['Ebury marker'])
w = World(); w.proc(533, 'cpsrvd', [(R(0x7f6000000000), 'r-xp', 'fd:00', '103', '/usr/local/cpanel/3rdparty/lib/libfoo.so', LIB)])
check('present unowned vendor code (/usr/local/cpanel) is left alone', w, 'clean')
w = World(); w.proc(534, 'crond', [(R(0x7f6000000000), 'r-xp', 'fd:00', '104', '/etc/cron.d/.lib.so', LIB)])
check('code mapped from /etc', w, 'SUSPICIOUS', ['never holds code'])
w = World(); w.proc(535, 'x', [(R(0x400000), 'r-xp', 'fd:00', '105', '/var/spool/cron/x', PROG)])
check('code mapped from /var/spool', w, 'SUSPICIOUS', ['never holds code'])
w = World(); w.proc(536, 'x', [(R(0x400000), 'r-xp', 'fd:00', '106', '/.x', PROG)])
check('code directly in /', w, 'SUSPICIOUS', ['never holds code'])
w = World(); w.proc(537, 'php-fpm', [(R(0x400000), 'r-xp', 'fd:00', '107', '/opt/cpanel/ea-php83/root/usr/sbin/php-fpm (deleted)', PROG)])
check('packaged vendor binary replaced by an upgrade (owned path)', w, 'clean')
w = World(); w.proc(538, 'x', [(R(0x400000), 'r-xp', 'fd:00', '108', '/run/user/0/.d/x', PROG)])
check('code mapped from /run', w, 'SUSPICIOUS', ['never holds code'])
w = World(); w.proc(539, 'svc', [(R(0x400000), 'r-xp', 'fd:00', '109', '/tmp/x (deleted)', PROG)], mnt=SANDBOX)
check('PrivateTmp service running code from its /tmp', w, 'SUSPICIOUS', ['/tmp/x'])

print('--- upgrade remnants that sandboxed services expose (01.12 fleet run)')
import hashlib
NMNEW = '/usr/lib64/NetworkManager/1.54.4-3.el9/libnm-device-plugin-team.so'   # a real Alma 9 layout: el9_8 -> el9
w = World(); w.owned.add(NMNEW)
w.proc(540, 'NetworkManager', [(R(0x7f7000000000), 'r-xp', 'fd:00', '110', '/usr/lib64/NetworkManager/1.54.3-3.el9_8/libnm-device-plugin-team.so (deleted)', elf())], mnt=SANDBOX)
check('NetworkManager plugin from the old versioned directory', w, 'clean', ['upgrade remnant'])
w = World(); w.owned.add(NMNEW)
w.proc(541, 'NetworkManager', [(R(0x7f7000000000), 'r-xp', 'fd:00', '111', '/usr/lib64/NetworkManager/1.54.3-3.el9_8/libevil.so (deleted)', elf())], mnt=SANDBOX)
check('unknown library in a versioned directory', w, 'SUSPICIOUS', ['libevil.so'])
w = World(); w.owned.add('/usr/lib64/systemd/libsystemd-shared-257-33.el10.alma.2.so')
w.proc(542, 'systemd-userdbd', [(R(0x7f8000000000), 'r-xp', 'fd:00', '112', '/usr/lib64/systemd/libsystemd-shared-257-23.el10_2.2.alma.1.so (deleted)', elf(soname=b'libsystemd-shared-257-23.el10_2.2.alma.1.so'))], mnt=SANDBOX)
check('libsystemd-shared whose release string changed shape', w, 'clean', ['upgrade remnant'])
w = World(); w.owned.add('/usr/lib64/systemd/libsystemd-shared-257-33.el10.alma.2.so')
w.proc(543, 'x', [(R(0x7f8000000000), 'r-xp', 'fd:00', '113', '/usr/lib64/systemd/libsystemd-shared-257-23.el10_2.2.alma.1.so (deleted)', elf(interp=True))], mnt=SANDBOX)
check('same name but the deleted file is a program', w, 'SUSPICIOUS', ['libsystemd-shared-257-23'])

print('--- packed programs (anonymous ELF) and the exe allowlist')
LS = '/usr/local/lsws/bin/lshttpd.6.3.8'; LSBIN = b'packed-litespeed-binary' * 100
def packed(w, pid, comm, exe, root='host', mnt=HOSTNS):
    w.proc(pid, comm, [('00400000-01185000', 'r-xp', '00:00', '0', '', None)], exe=exe, root=root, mnt=mnt)
    w.mem[(str(pid), 0x400000)] = b'\x7fELF'
w = World(); w.files[LS] = LSBIN; packed(w, 550, 'litespeed', LS)
check('packed LiteSpeed, exe not allowlisted', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'])
w = World(); w.files[LS] = LSBIN; w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest(), LS)).encode()
packed(w, 550, 'litespeed', LS); packed(w, 551, 'litespeed', LS)
check('packed LiteSpeed, exe allowlisted by sha256 (2 workers)', w, 'clean', ['packed program, its executable is allowlisted'])
w = World(); w.files[LS] = b'trojaned' * 10; w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest(), LS)).encode()
packed(w, 550, 'litespeed', LS)
check('allowlisted path but the exe on disk changed', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'])
w = World(); w.files[LS] = LSBIN; w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest(), LS)).encode()
packed(w, 550, 'litespeed', LS); packed(w, 552, 'litespeed', '/dev/shm/.x/upx-miner')
check('impostor with the same comm and address after the allowlisted one', w, 'SUSPICIOUS', ['pid 552'])
w = World(); w.files[LS] = LSBIN; w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest(), LS)).encode()
packed(w, 553, 'litespeed', LS, root='docker', mnt=CONT)
check('allowlist is not applied to container exe paths', w, 'SUSPICIOUS', ['(container)'])
# 16.12.2026: several sha256 lines for one path all count (a dict keyed by path kept only the last line, so a vendor's
# build 1 and build 2 under the same versioned name could not be listed side by side)
LSB2 = b'packed-litespeed-build-2' * 100
def two_builds(order):
    return ''.join('%s %s\n' % (hashlib.sha256(b).hexdigest(), LS) for b in order).encode()
w = World(); w.files[LS] = LSBIN; w.files['/etc/ebury-check/allow-maps.txt'] = two_builds([LSBIN, LSB2])
packed(w, 550, 'litespeed', LS)
check('two builds of one path listed: the first line still excuses build 1', w, 'clean', ['packed program, its executable is allowlisted'])
w = World(); w.files[LS] = LSB2; w.files['/etc/ebury-check/allow-maps.txt'] = two_builds([LSB2, LSBIN])
packed(w, 550, 'litespeed', LS)
check('two builds of one path listed: build 2 matches its line too (order does not matter)', w, 'clean', ['packed program, its executable is allowlisted'])
w = World(); w.files[LS] = b'trojaned' * 10; w.files['/etc/ebury-check/allow-maps.txt'] = two_builds([LSBIN, LSB2])
packed(w, 550, 'litespeed', LS)
check('a third build at that path matches neither line', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'])
w = World(); w.files[LS] = LSBIN; w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest().upper(), LS)).encode()
packed(w, 550, 'litespeed', LS)
check('an upper-case sha256 (sha256sum prints lower case) still matches', w, 'clean', ['packed program, its executable is allowlisted'])

print('--- review round 2')
w = World(); w.proc(560, 'x', [(R(0x7f0000000000), 'r-xp', '00:01', '120', '/memfd: (deleted)', PROG)], ppid='2')
check('ppid 2 (core_pattern helper) does not excuse an ELF memfd', w, 'SUSPICIOUS', ['ELF program loaded from memory'])
w = World(); w.proc(561, 'bpfilter_umh', [(R(0x400000), 'r-xp', 'fd:00', '121', '/root/.x/agent (deleted)', PROG)], ppid='2', exe='/root/.x/agent (deleted)')
check('ppid 2 and comm bpfilter_umh but another path', w, 'SUSPICIOUS', ['nothing at that path'])
w = World(); w.ondisk['host'].add('/home/jail/opt/app/bin/tool'); w.files['/home/jail/opt/app/bin/tool'] = PROG
w.proc(562, 'tool', [(R(0x400000), 'r-xp', 'fd:00', '122', '/home/jail/opt/app/bin/tool (deleted)', PROG)], root='jail', jail='/home/jail')
check('chroot in the host ns: replaced in place is found in the scanner view', w, 'clean', ['replaced in place'])
w = World(); w.proc(563, 'lsphp', [(R(0x400000), 'r-xp', 'fd:01', '123', '/usr/share/cagefs-skeleton/tmp/.x/xmrig', PROG)], mnt=CONT, root='cage', jail='/usr/share/cagefs-skeleton')
check('CageFS chroot: a miner in the jail /tmp', w, 'SUSPICIOUS', ['temp dir inside a container'])
w = World(); w.ondisk['host'].add('/etc/cron.hourly/.upd'); w.files['/etc/cron.hourly/.upd'] = PROG
w.proc(564, 'upd', [(R(0x400000), 'r-xp', 'fd:00', '124', '/etc/cron.hourly/.upd (deleted)', PROG)])
check('deleted code in /etc although a copy sits there again', w, 'SUSPICIOUS', ['never holds code'])
w = World(); w.ondisk['host'].add('/root/.x/agent'); w.files['/root/.x/agent'] = b''
w.proc(565, 'agent', [(R(0x400000), 'r-xp', 'fd:00', '125', '/root/.x/agent (deleted)', PROG)])
check('"touch" at the path does not make it replaced in place', w, 'SUSPICIOUS', ['nothing at that path'])
w = World(); w.owned.add('/usr/lib64/erlang/erts-14.2/bin/beam.smp')
w.proc(566, 'beam.smp', [(R(0x7f0000000000), 'r-xs', '00:01', '126', '/memfd:vmem (deleted)', b'\x55\x48' * 8)], exe='/usr/lib64/erlang/erts-14.2/bin/beam.smp')
check('Erlang JIT memfd in a packaged beam.smp', w, 'clean', ['JIT code in a packaged program'])
w = World(); w.proc(567, 'beam.smp', [(R(0x7f0000000000), 'r-xs', '00:01', '127', '/memfd:vmem (deleted)', b'\x55\x48' * 8)], exe='/dev/shm/.b/beam.smp')
check('JIT-named memfd in an unpackaged program', w, 'SUSPICIOUS', ['not from a package'])
KU = '/usr/lib64/libkeyutils.so.1.6.3'; w = World(); w.owned.add(KU); w.files[KU] = elf(soname=b'libkeyutils.so.1')
w.proc(568, 'sshd', [(R(0x7f9000000000), 'r-xp', 'fd:00', '128', KU + ' (deleted)', elf(soname=b'libkeyutils.so.1', extra=b'trojan'))])
check('deleted libkeyutils at a packaged path that differs from the installed one', w, 'SUSPICIOUS', ['differs from the installed file'])
w = World(); w.owned.add(KU); w.files[KU] = elf(soname=b'libkeyutils.so.1')
w.proc(569, 'sshd', [(R(0x7f9000000000), 'r-xp', 'fd:00', '129', KU + ' (deleted)', elf(soname=b'libkeyutils.so.1'))])
check('deleted libkeyutils identical to the installed one (reinstall)', w, 'clean', ['identical to the installed file'])
w = World(); w.proc(570, 'nginx', [(R(0x7f9000000000), 'r-xp', 'fd:00', '130', '/usr/lib64/libz.so.1.2.7 (deleted)', elf(soname=b'libz.so.1', extra=b'@event-0YsOG9WSOE'))])
check('deleted packaged library carrying an Ebury marker', w, 'SUSPICIOUS', ['carries an Ebury marker'])
w = World(); w.proc(571, 'sshd', [(R(0x400000), 'r-xp', 'fd:00', '131', '/usr/sbin/sshd (deleted)', PROG)])
check('sshd replaced by an update but not restarted (no marker)', w, 'clean', ['restart it'])
w = World(); w.ondisk['host'].add('/usr/lib64/libz.so.1.2.7 (deleted)')
w.proc(572, 'x', [(R(0x7f9000000000), 'r-xp', 'fd:00', '132', '/usr/lib64/libz.so.1.2.7 (deleted)', LIB)])
check('a real file named "... (deleted)" (disguise)', w, 'SUSPICIOUS', ['disguise'])
w = World(); w.proc(573, 'agent', [], mnt=None, root=None, tasks=['574'])   # zombie leader: no ns, root, exe, mm
w.proc(574, 'agent', [(R(0x400000), 'r-xp', 'fd:00', '133', '/root/.x/agent (deleted)', PROG)], listed=False, exe='/root/.x/agent (deleted)')
check('main thread exited: everything is read through the live thread (review r3)', w, 'SUSPICIOUS', ['nothing at that path', 'main thread of pid 573 has exited'], ['another root'])
w = World(); w.files['/proc/self/mountinfo'] = b'1 0 8:1 / / rw - ext4 /dev/sda1 rw\n90 1 0:5 / /proc/4242 rw - tmpfs none rw\n'
check('a filesystem mounted over /proc/PID', w, 'SUSPICIOUS', ['mounted over /proc/4242'])
w = World(); w.owned.add('/usr/lib64/libc-2.17.so')
w.proc(575, 'sshd', [(R(0x7f9000000000), 'r-xp', 'fd:00', '134', '/usr/lib64/libc9x.so (deleted)', elf(soname=b'libc9x.so'))])
check('generic-name preload library next to libc-2.17.so (prefix rule too broad)', w, 'SUSPICIOUS', ['libc9x.so'])
w = World(); w.owned = set(['/usr/bin/bash'])
w.proc(576, 'x', [(R(0x7f0000000000), 'r-xp', '00:01', '135', '/memfd:x (deleted)', PROG), (R(0x7fa000000000), 'r-xp', 'fd:00', '136', '/usr/lib64/libunowned.so', LIB)])
check('no package database: memfd still checked, unowned files not judged', w, 'SUSPICIOUS', ['no package database', 'ELF program loaded'], ['libunowned'])
w = World(); w.owned = set(['/usr/bin/bash']); w.proc(576, 'x', [(R(0x7fa000000000), 'r-xp', 'fd:00', '136', '/usr/lib64/libunowned.so', LIB)])
check('no package database and nothing else: RESULT clean-partial, not clean (02.12)', w, 'clean-partial (no package database)', ['NOTE no package database'])
w = World(); w.proc(577, 'x', [(R(0x7f0000000000), 'r-xp', 'fd:00', '137', '/dev/zeroX (deleted)', PROG)])
check('a disk file named /dev/zeroX is not anonymous memory', w, 'SUSPICIOUS', ['/dev/zeroX'])
w = World(); w.memfail = True; w.proc(578, 'php-fpm', [(R(0x7f1000000000), 'rwxp', '00:00', '0', '', None)])
check('unreadable /proc/PID/mem is reported, not silent', w, 'clean', ['could not be read through /proc/PID/mem'])
w = World(); w.proc(579, 'xé中', [(R(0x7f9000000000), 'r-xp', 'fd:00', '138', '/usr/lib64/libnéw.so', LIB)])
check('non-ASCII comm and path are printed escaped', w, 'SUSPICIOUS', ['\\xe9'])

print('--- review round 3')
w = World(); w.proc(580, 'agent', [], mnt=None, root=None, tasks=['581'])
w.proc(581, 'agent', [(R(0x7f2000000000), 'r-xp', '00:00', '0', '', None)], listed=False); w.mem[('581', 0x7f2000000000)] = b'\x7fELF'
check('main thread exited: anonymous ELF still found', w, 'SUSPICIOUS', ['ANONYMOUS executable memory'], ['(container)'])
w = World(); w.proc(582, 'umh', [(R(0x558d59ef0000), 'r-xp', '00:01', '24842', '/ (deleted)', PROG)], ppid='2', exe='/ (deleted)', )
w.procs['582']['comm'] = 'none'
check('bpfilter shape but the content is not bpfilter', w, 'SUSPICIOUS', ['never holds code'])
PIP = '/usr/local/lib/python3.10/dist-packages/~ryptography/hazmat/bindings/_rust.abi3.so'
w = World(); w.proc(583, 'gunicorn', [(R(0x7fb000000000), 'r-xp', 'fd:00', '140', PIP + ' (deleted)', elf())])
check('pip upgrade left the old native module loaded', w, 'clean', ['replaced by pip/npm'])
w = World(); w.proc(584, 'gunicorn', [(R(0x7fb000000000), 'r-xp', 'fd:00', '141', PIP + ' (deleted)', elf(extra=b'@tmp-AXavD9MZ6M'))])
check('deleted module under a SKIP dir with an Ebury marker', w, 'SUSPICIOUS', ['carries an Ebury marker'])
w = World(); w.proc(585, 'bash', [(R(0x7fc000000000), 'r-xp', 'fd:00', '142', '/home/jail/usr/lib64/libtinfo.so.6.2', LIB)], jail='/home/jail', root='jail')
check('jailkit copy of a library is not judged against the host packages', w, 'clean')
w = World(); w.proc(586, 'x', [(R(0x7fc000000000), 'r-xp', 'fd:00', '143', '/dev/shm/j/usr/lib64/libz.so.1.2.7', LIB)], jail='/dev/shm/j', root='shm')
check('chroot into /dev/shm cannot make its code look packaged', w, 'SUSPICIOUS', ['/dev/shm/j/usr/lib64/libz.so.1.2.7'])
w = World(); w.bind.add('/usr/lib64/libz.so.1.2.7')
w.proc(587, 'named', [(R(0x7fc000000000), 'r-xp', 'fd:00', '144', '/var/named/chroot/usr/lib64/libz.so.1.2.7', LIB)], jail='/var/named/chroot', root='named')
check('named-chroot bind mount of a packaged library', w, 'clean')
LS = '/usr/local/lsws/bin/lshttpd.6.3.8'; LSBIN = b'packed-litespeed-binary' * 100
w = World(); w.owned = set(['/usr/bin/bash']); w.files[LS] = LSBIN
w.files['/etc/ebury-check/allow-maps.txt'] = ('%s %s\n' % (hashlib.sha256(LSBIN).hexdigest(), LS)).encode()
w.proc(588, 'litespeed', [('00400000-01185000', 'r-xp', '00:00', '0', '', None)], exe=LS); w.mem[('588', 0x400000)] = b'\x7fELF'
check('rpm database unreadable: the exe allowlist still works', w, 'clean-partial', ['packed program', 'no package database'], ['(container)'])
w = World(); w.owned.add('/usr/lib64/dotnet/dotnet')
w.proc(589, 'dotnet', [(R(0x7f0000000000), 'r-xs', '00:01', '145', '/memfd:doublemapper (deleted)', b'\x55' * 16)], exe='/usr/lib64/dotnet/dotnet (deleted)')
check('JIT memfd in a packaged program updated but not restarted', w, 'clean', ['restart it'])
w = World(); w.proc(590, 'sshd', [(R(0x7f0000000000), 'r-xp', '00:01', '146', '/memfd:v8 (deleted)', b'\x90' * 16)], exe='/usr/sbin/sshd')
check('JIT-named memfd inside sshd', w, 'SUSPICIOUS', ['credential-handling'])
w = World(); w.proc(591, 'x', [(R(0x7f0000000000), 'r-xp', 'fd:00', '147', '/memfd:v8 (deleted)', b'\x90' * 16)], exe='/usr/bin/bash')
check('a disk file named /memfd:v8 is not a memfd', w, 'SUSPICIOUS', ['never holds code'])
JSA = b'\xc0\xfe\xc0\xde' + b'cds' * 10
w = World(); w.ondisk['host'].add('/opt/jdk/lib/server/classes.jsa'); w.files['/opt/jdk/lib/server/classes.jsa'] = JSA
w.proc(592, 'java', [(R(0x800000000), 'r-xp', 'fd:00', '148', '/opt/jdk/lib/server/classes.jsa (deleted)', JSA)])
check('JDK CDS archive replaced in place (same magic, not ELF)', w, 'clean', ['replaced in place'])
w = World(); w.ondisk['host'].add('/opt/app/agent'); w.files['/opt/app/agent'] = b'#!/bin/sh\n'
w.proc(593, 'agent', [(R(0x400000), 'r-xp', 'fd:00', '149', '/opt/app/agent (deleted)', PROG)])
check('a script dropped at the path of a deleted ELF is not "replaced in place"', w, 'SUSPICIOUS', ['nothing at that path'])
w = World(); w.boom.add('594'); w.proc(594, 'weird', [(R(0x400000), 'r-xp', 'fd:00', '150', '/usr/bin/bash', PROG)])
check('an error while scanning one process gives a FLAG, not a crash', w, 'SUSPICIOUS', ['could not scan pid 594'])

print('--- final check (jails, NODB JIT)')
w = World(); w.bind.add('/usr/lib64/libz.so.1.2.7')
w.proc(600, 'php', [(R(0x7fc000000000), 'r-xp', 'fd:00', '160', '/home/virtfs/u/usr/lib64/libz.so.1.2.7 (deleted)', elf(soname=b'libz.so.1'))], jail='/home/virtfs/u', root='virtfs')
check('bind-mounted jail: a deleted packaged library after an update', w, 'clean', not_want=['nothing at that path'])
KU = '/usr/lib64/libkeyutils.so.1.6.3'; w = World(); w.owned.add(KU); w.files[KU] = elf(soname=b'libkeyutils.so.1'); w.bind.add(KU)
w.proc(601, 'php', [(R(0x7fc000000000), 'r-xp', 'fd:00', '161', '/home/virtfs/u' + KU + ' (deleted)', elf(soname=b'libkeyutils.so.1', extra=b'trojan'))], jail='/home/virtfs/u', root='virtfs')
check('bind-mounted jail: deleted libkeyutils that differs from the installed one', w, 'SUSPICIOUS', ['differs from the installed file'])
w = World(); w.proc(602, 'x', [(R(0x400000), 'r-xp', 'fd:00', '162', '/home/jail/tmp/x', PROG)], jail='/home/jail', root='jail')
check('code in a host-namespace chroot\'s /tmp', w, 'SUSPICIOUS', ['chroot under tmp'])
w = World(); w.proc(603, 'x', [(R(0x7fc000000000), 'r-xp', 'fd:00', '163', '/home/jail/etc/.x.so', LIB)], jail='/home/jail', root='jail')
check('code in a host-namespace chroot\'s /etc', w, 'SUSPICIOUS', ['chroot under etc'])
NSS = '/lib/x86_64-linux-gnu/libnss_files.so.2'; NSSB = elf(soname=b'libnss_files.so.2')
w = World(); w.owned.add(NSS); w.files[NSS] = NSSB
w.proc(604, 'smtpd', [(R(0x7fc000000000), 'r-xp', 'fd:00', '164', '/var/spool/postfix' + NSS, NSSB)], jail='/var/spool/postfix', root='postfix')
check('postfix chroot: identical NSS library copy', w, 'clean', not_want=['FLAG'])
w = World(); w.owned.add(NSS); w.files[NSS] = NSSB
w.proc(605, 'smtpd', [(R(0x7fc000000000), 'r-xp', 'fd:00', '165', '/var/spool/postfix' + NSS, elf(soname=b'libnss_files.so.2', extra=b'old'))], jail='/var/spool/postfix', root='postfix')
check('postfix chroot: stale NSS copy after a libc update', w, 'clean', ['refresh the copy'])
w = World(); w.owned.add(NSS); w.files[NSS] = NSSB
w.proc(606, 'smtpd', [(R(0x7fc000000000), 'r-xp', 'fd:00', '166', '/var/spool/postfix' + NSS, elf(soname=b'libnss_files.so.2', extra=b'@tmp-AXavD9MZ6M'))], jail='/var/spool/postfix', root='postfix')
check('postfix chroot: NSS copy with an Ebury marker', w, 'SUSPICIOUS', ['carries an Ebury marker'])
w = World(); w.owned = set(['/usr/bin/bash'])
w.proc(607, 'beam.smp', [(R(0x7f0000000000), 'r-xs', '00:01', '167', '/memfd:vmem (deleted)', b'\x55' * 16)], exe='/usr/lib64/erlang/bin/beam.smp')
check('rpm database unreadable: a JIT memfd is not a FLAG', w, 'clean-partial', ['package database unavailable'])

print('--- rpm upgrade remnants end to end (02.12: the daily-alert false positive and its limits)')
TID = 0x6ac3b9c6                                          # 2026-10-05, a CentOS 7 transaction id
OLD = BTIME + 100                                         # holders started in 2023 (BTIME is 2023-11-14)
def remnant(w, pid, comm, path, content=PROG, start=OLD, runs=True, ino='200'):
    w.proc(pid, comm, [('00400000-004dd000', 'r-xp', 'fd:00', ino, path + ' (deleted)', content)], start=start,
           exe=path + ' (deleted)')
    if runs: w.runs.add(str(pid))
w = World(); w.tids['/usr/bin/bash'] = [TID]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6')
check('bash;6ac3b9c6 held by an old shell: NOTE, clean', w, 'clean', ['NOTE rpm upgrade remnant still mapped (program): /usr/bin/bash;6ac3b9c6'], ['FLAG'])
w = World(); w.tids['/usr/bin/bash'] = [TID]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6'); remnant(w, 3100, 'bash', '/usr/bin/bash;6ac3b9c6', start=TID + 86400)
check('one old holder among later forks of the same inode', w, 'clean', ['first pid 2954 bash'])
w = World(); w.tids['/usr/bin/bash'] = [TID]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6', start=TID + 86400)
check('every holder started after the transaction: FLAG', w, 'SUSPICIOUS', ['every holder started after the transaction'])
w = World(); w.tids['/usr/bin/bash'] = [TID - 5000]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6')
check('suffix newer than the installed package: FLAG', w, 'SUSPICIOUS', ['newer than the current package install'])
w = World(); remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6')
check('rpm gives no INSTALLTID: FLAG', w, 'SUSPICIOUS', ['rpm gives no INSTALLTID'])
w = World(); w.tids['/usr/sbin/sshd'] = [TID]; remnant(w, 1180, 'sshd', '/usr/sbin/sshd;6ac3b9c6')
check('sshd;6ac3b9c6: credential-handling, FLAG', w, 'SUSPICIOUS', ['credential-handling program: needs a verified sha256'])
w = World(); w.owned.add('/usr/bin/login'); w.tids['/usr/bin/login'] = [TID]; remnant(w, 1237, 'login', '/usr/bin/login;6ac3b9c6')
check('login;6ac3b9c6 on a console: FLAG (the 02.12 alert)', w, 'SUSPICIOUS', ['/usr/bin/login;6ac3b9c6', 'credential-handling'])
SSHD_OLD = elf(interp=True, extra=b'OpenSSH_7.4 old build')
w = World(); w.tids['/usr/sbin/sshd'] = [TID]; remnant(w, 1180, 'sshd', '/usr/sbin/sshd;6ac3b9c6', content=SSHD_OLD)
w.files['/etc/ebury-check/allow-maps.txt'] = ('%s /usr/sbin/sshd;6ac3b9c6\n' % hashlib.sha256(SSHD_OLD).hexdigest()).encode()
check('sshd;6ac3b9c6 with its verified sha256 in allow-maps: NOTE', w, 'clean', ['NOTE allowlisted deleted mapping', 'first pid 1180 sshd'], ['FLAG'])
w = World(); w.tids['/usr/sbin/sshd'] = [TID]; remnant(w, 1180, 'sshd', '/usr/sbin/sshd;6ac3b9c6', content=SSHD_OLD + b'trojan')
w.files['/etc/ebury-check/allow-maps.txt'] = ('%s /usr/sbin/sshd;6ac3b9c6\n' % hashlib.sha256(SSHD_OLD).hexdigest()).encode()
check('allow-maps sha256 of another build does not excuse sshd;hex', w, 'SUSPICIOUS', ['credential-handling'])
w = World(); w.tids['/usr/sbin/sshd'] = [TID]; remnant(w, 1180, 'sshd', '/usr/sbin/sshd;6ac3b9c6', content=SSHD_OLD)
w.files['/etc/ebury-check/allow-maps.txt'] = ('%s /usr/sbin/sshd;6ac3b9c6\n%s /usr/sbin/sshd;6ac3b9c6\n' % (
    hashlib.sha256(SSHD_OLD).hexdigest(), hashlib.sha256(b'another build').hexdigest())).encode()
check('deleted sshd;hex: its sha256 on the first of two lines for the path still counts (16.12)', w, 'clean', ['NOTE allowlisted deleted mapping'], ['FLAG'])
w = World(); w.tids['/usr/bin/bash'] = [TID]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6', content=elf(interp=True, extra=b'@tmp-AXavD9MZ6M'))
check('bash;6ac3b9c6 carrying an Ebury socket name: FLAG', w, 'SUSPICIOUS', ['Ebury marker in the deleted file'])
w = World(); w.tids['/usr/bin/bash'] = [TID]; remnant(w, 2954, 'bash', '/usr/bin/bash;6ac3b9c6', runs=False)
check('nobody runs the remnant as its program: FLAG', w, 'SUSPICIOUS', ['runs it as its program'])
w = World(); w.tids['/usr/sbin/sshd'] = [TID]; w.proc(1181, 'sshd', [(R(0x400000), 'r-xp', 'fd:00', '131', '/usr/sbin/sshd (deleted)', PROG)])
for i in range(25): w.proc(700 + i, 'x%d' % i, [(R(0x7f0000000000), 'r-xs', '00:01', str(300 + i), '/memfd:doublemapper (deleted)', b'\x55' * 16)], mnt=CONT, root='docker')
check('the credential-handling NOTE is printed even behind 25 other NOTEs', w, 'clean', ['NOTE credential-handling program replaced by an update'])

print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
