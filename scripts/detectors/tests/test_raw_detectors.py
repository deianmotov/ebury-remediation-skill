# Whole-script tests of the raw-syscall detectors ebury_check2.py, ebury_deep.py, implant_maps.py and sockets.py
# (02.12.2026). Each real script runs against a simulated kernel: its raw syscalls (openat, getdents64, readlinkat,
# newfstatat, read, close through libc.syscall) and its libc view (os.listdir, os.readlink, os.path.*, open, glob, rpm)
# read one fake filesystem. An entry can be hidden from libc listings, appear or vanish between the two passes
# (time.sleep advances the phase), or read differently raw and through libc (/proc/net/unix). Covers the 01.12 race
# re-checks, the 02.12 hwcap/trusted-sha256/known-trojan checks, the (inode, path) socket key under kptr_restrict=2 and
# non-UTF-8 names; 03.12: a C/POSIX locale (python 3.6 decodes str listings, str paths and text-mode reads as ASCII:
# World.fsenc / World.textenc), non-UTF-8 socket paths, the walk budget (WALK_MAX) and its order.
# Contacts nothing, needs no Linux, Python >= 3.8.
#   python3 -I test_raw_detectors.py [detectors dir]
# The detectors must also run under python2.7 (CentOS 7): before a deploy, run all five read-only on one EL7 host or a
# centos:7 container ('python -E -s ebury_deep.py'); test_py27_compat.py is the offline approximation.
import ast, contextlib, ctypes, fnmatch, hashlib, io, os, platform, posixpath, re, struct, sys, traceback
HERE = os.path.dirname(os.path.abspath(__file__))
DDIR = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..')
platform.machine = lambda: 'x86_64'
REAL_BAD = '995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987'
GENUINE = b'\x7fELF genuine libkeyutils 1.5.8' + b'\0' * 64
TROJAN = b'\x7fELF trojan loader, dlopens /usr/lib64/libkeystats.so' + b'\0' * 64   # stands in for sha 995096...
IMPLANT = b'\x7fELF implant @tmp-AXavD9MZ6M' + b'\0' * 64
sha = lambda b: hashlib.sha256(b).hexdigest()
md5 = lambda b: hashlib.md5(b).hexdigest()
TEST_BAD = sha(TROJAN)

def P(p):
    return p if isinstance(p, bytes) else os.fsencode(p)
def at(v, phase):
    return v[min(phase, len(v) - 1)] if isinstance(v, tuple) else v

class Node(object):
    def __init__(self, kind, data=b'', target=None, libtarget=None, exists=True, lib=True, libstat=True, mode=None, ino=0):
        self.kind, self.data, self.target, self.libtarget = kind, data, target, libtarget
        self.exists, self.lib, self.libstat, self.mode, self.ino = exists, lib, libstat, mode, ino

class World(object):
    # exists: the entry is there (raw view); lib: libc listings show it; libstat: libc stat/open reach it. A bool or a
    # tuple per phase (phase 0 = first pass, 1 = after the first time.sleep(0.5), ...)
    def __init__(self):
        self.phase = 0; self.nodes = {}; self.fds = {}; self.nextfd = 3; self.nino = 1000; self.rpm = {}
        # what python's libc wrappers use for str paths / text-mode files: 'ascii' = python 3.6 under the C locale
        self.fsenc = 'utf-8'; self.textenc = 'utf-8'
        self.mkdir('/')
        for d in ('/tmp', '/etc', '/usr/bin', '/usr/sbin', '/usr/lib64', '/sys/module', '/proc/net', '/proc/sys/kernel', '/root'):
            self.mkdir(d)
        self.file('/proc/stat', b'cpu 1 2 3\nbtime 1700000000\n')
        self.file('/proc/uptime', b'864000.00 1.00\n')
        self.file('/proc/sys/kernel/tainted', b'0\n')
        self.file('/proc/modules', b'ext4 1 0 - Live 0x0\n')
        self.mkdir('/sys/module/ext4'); self.file('/sys/module/ext4/initstate', b'live\n')
        self.socks = [sock(15230, '/run/systemd/notify'), sock(15231, '@/org/freedesktop/systemd1/notify'), sock(20001)]
        self.rawonly = []        # [(socket line, numbers of the raw reads of /proc/net/unix that show it, 1 = first)]
        self.libonly_late = []   # lines libc shows from its second read on (a socket created between the reads)
        self.reads = {'raw': 0, 'lib': 0}
        self.file('/proc/net/unix', self.unix)
        self.proc(1, 'systemd', '/usr/lib/systemd/systemd', ['/usr/lib/systemd/systemd', '/usr/lib64/libkeyutils.so.1.5'])
    def unix(self, view):
        self.reads[view] += 1; k = self.reads[view]
        lines = list(self.socks)
        if view == 'raw':
            lines += [l for l, ks in self.rawonly if k in ks]
        else:
            lines += [l for l in self.libonly_late if k >= 2]
        return (UNIX_HDR + ''.join(lines)).encode()
    def add(self, path, node):
        p = P(path)
        par = posixpath.dirname(p)
        if p != b'/' and par not in self.nodes: self.mkdir(par)
        self.nino += 1; node.ino = node.ino or self.nino
        self.nodes[p] = node; return node
    def mkdir(self, path, **kw): return self.add(path, Node('d', **kw))
    def file(self, path, data=b'', **kw): return self.add(path, Node('f', data=data, **kw))
    def link(self, path, target, **kw): return self.add(path, Node('l', target=P(target), **kw))
    def proc(self, pid, comm, exe, maps, hidden=False, **kw):
        d = '/proc/%d' % pid
        self.mkdir(d, lib=not hidden, **kw)
        self.file(d + '/comm', (comm + '\n').encode(), **kw)
        self.file(d + '/status', ('Name:\t%s\nUid:\t0\t0\t0\t0\n' % comm).encode(), **kw)
        self.file(d + '/stat', ('%d (%s) S 1 ' % (pid, comm) + ' '.join(['0'] * 17) + ' 500 0 0\n').encode(), **kw)
        self.file(d + '/cmdline', exe.encode() + b'\0', **kw)
        self.file(d + '/cgroup', b'0::/system.slice/x.service\n', **kw)
        self.file(d + '/environ', b'PATH=/usr/bin\0', **kw)
        self.file(d + '/maps', ''.join('%x-%x r-xp 00000000 fd:00 %d %s\n' % (0x7f0000000000 + i * 0x10000,
                  0x7f0000001000 + i * 0x10000, 100 + i, m) for i, m in enumerate(maps)).encode(), **kw)
        self.link(d + '/exe', exe, **kw)
    # ---- views
    def alive(self, p, view='raw'):
        n = self.nodes.get(p)
        if n is None or not at(n.exists, self.phase): return None
        if view == 'lib' and not at(n.libstat, self.phase): return None
        if p != b'/' and not self.alive(posixpath.dirname(p)): return None
        return n
    def follow(self, p, view='raw'):
        for _ in range(8):
            n = self.alive(p, view)
            if n is None or n.kind != 'l': return p, n
            p = posixpath.normpath(posixpath.join(posixpath.dirname(p), n.target))
        return p, None
    def children(self, p, view):
        out = []
        for k, n in self.nodes.items():
            if k != b'/' and posixpath.dirname(k) == p and self.alive(k) and (view == 'raw' or at(n.lib, self.phase)):
                out.append((posixpath.basename(k), n))
        return sorted(out, key=lambda x: x[0])
    def content(self, n, view):
        return n.data(view) if callable(n.data) else n.data
    # ---- raw syscalls (x86_64 numbers)
    def sc(self, nr, *a):
        nr, a = nr.value if isinstance(nr, ctypes.c_long) else nr, [x.value if isinstance(x, (ctypes.c_long, ctypes.c_char_p)) else x for x in a]
        if nr == 257:                                     # openat(dirfd, path, flags, mode)
            p, n = self.follow(P(a[1]))
            if n is None: return -2
            fd = self.nextfd; self.nextfd += 1; self.fds[fd] = [p, n, 0, self.content(n, 'raw') if n.kind == 'f' else None]; return fd
        if nr == 217:                                     # getdents64(fd, buf, count)
            p, n, pos, _ = self.fds[a[0]]
            if n.kind != 'd': return -20
            ents = [(b'.', n), (b'..', n)] + self.children(p, 'raw')
            blob = b''
            while pos < len(ents):
                nm, c = ents[pos]
                rl = (19 + len(nm) + 1 + 7) & ~7
                rec = struct.pack('<QqHB', c.ino, pos + 1, rl, 4 if c.kind == 'd' else 8) + nm + b'\0' * (rl - 19 - len(nm))
                if len(blob) + rl > a[2]: break
                blob += rec; pos += 1
            self.fds[a[0]][2] = pos
            ctypes.memmove(a[1], blob, len(blob)); return len(blob)
        if nr == 267:                                     # readlinkat(dirfd, path, buf, size)
            n = self.alive(P(a[1]))
            if n is None or n.kind != 'l': return -22
            ctypes.memmove(a[2], n.target, len(n.target)); return len(n.target)
        if nr == 262:                                     # newfstatat(dirfd, path, buf, AT_SYMLINK_NOFOLLOW)
            n = self.alive(P(a[1]))
            if n is None: return -2
            mode = n.mode or {'d': 0o040755, 'f': 0o100644, 'l': 0o120777}[n.kind]
            size = (0 if callable(n.data) else len(n.data)) if n.kind == 'f' else (len(n.target) if n.kind == 'l' else 4096)
            st = struct.pack('QQQIIIiQqqqqqqqqq', 2049, n.ino, 1, mode, 0, 0, 0, 0, size, 4096, 8, 1700000000, 0,
                             1700000000, 0, 1700000000, 0)
            ctypes.memmove(a[2], st, len(st)); return 0
        if nr == 0:                                       # read(fd, buf, n)
            p, n, pos, snap = self.fds[a[0]]
            data = snap[pos:pos + a[2]]
            self.fds[a[0]][2] = pos + len(data)
            ctypes.memmove(a[1], data, len(data)); return len(data)
        if nr == 3:
            self.fds.pop(a[0], None); return 0
        raise AssertionError('unexpected syscall %r' % nr)
    # ---- libc
    def lopen(self, path, mode='r', *a, **k):
        if 'w' in mode or 'a' in mode: return io.StringIO()
        p, n = self.follow(self.fspath(path), 'lib')
        if n is None or n.kind != 'f': raise IOError(2, 'No such file or directory', path)
        data = self.content(n, 'lib')
        # text mode decodes strictly with the locale's encoding, like python 3 (a C locale on 3.6: ASCII)
        return io.BytesIO(data) if 'b' in mode else io.StringIO(data.decode(self.textenc))
    def fspath(self, p):
        # a str path goes to libc encoded with the filesystem encoding (ASCII under a C locale on 3.6: a non-ASCII
        # name raises UnicodeEncodeError, as it does there)
        return p if isinstance(p, bytes) else p.encode(self.fsenc, 'surrogateescape')
    def fsname(self, b):
        return b.decode(self.fsenc, 'surrogateescape')

def sock(inode, path='', ref=2, st=1, num='0000000000000000'):
    # kernel.kptr_restrict=2: the Num column (%pK) is all zeros on every line
    return ('%s: %08X 00000000 00010000 0001 %02X %d %s' % (num, ref, st, inode, path)).rstrip() + '\n'
UNIX_HDR = 'Num       RefCount Protocol Flags    Type St Inode Path\n'

class FakePath(object):
    def __init__(self, w): self.w = w
    def __getattr__(self, n): return getattr(os.path, n)
    def realpath(self, p): return p
    def isdir(self, p): n = self.w.follow(self.w.fspath(p), 'lib')[1]; return n is not None and n.kind == 'd'
    def exists(self, p): return self.w.follow(self.w.fspath(p), 'lib')[1] is not None
class FakeOS(object):
    def __init__(self, w): self.w = w; self.path = FakePath(w)
    def __getattr__(self, n): return getattr(os, n)
    def listdir(self, path):
        p, n = self.w.follow(self.w.fspath(path), 'lib')
        if n is None or n.kind != 'd': raise OSError(2, 'No such file or directory', path)
        names = [nm for nm, c in self.w.children(p, 'lib')]
        return names if isinstance(path, bytes) else [self.w.fsname(x) for x in names]
    def readlink(self, path):
        n = self.w.alive(self.w.fspath(path), 'lib')
        if n is None or n.kind != 'l': raise OSError(22, 'Invalid argument', path)
        t = n.libtarget if n.libtarget is not None else n.target
        return t if isinstance(path, bytes) else self.w.fsname(t)
class FakeTime(object):
    def __init__(self, w): self.w = w
    def __getattr__(self, n): import time; return getattr(time, n)
    def sleep(self, s): self.w.phase += 1
class FakeGlob(object):
    def __init__(self, w): self.w = w
    def glob(self, pat):
        return sorted(os.fsdecode(k) for k in self.w.nodes if self.w.alive(k) and fnmatch.fnmatchcase(os.fsdecode(k), pat))
class FakeSub(object):
    PIPE = -1
    def __init__(self, w):
        world = w
        class Popen(object):
            def __init__(self, argv, **kw):
                assert argv[:3] == ['rpm', '-q', '--qf'] and argv[-2] == '-f', argv
                ent = world.rpm.get(argv[-1]); self.returncode = 0 if ent else 1
                self.out = ''.join('%s\t%s\n' % e for e in ent) if ent else ''
            def communicate(self): return (self.out, None)
        self.Popen = Popen
class FakeSyscall(object):
    restype = None
    def __init__(self, w): self.w = w
    def __call__(self, *a): return self.w.sc(*a)
class FakeLib(object):
    def __init__(self, w): self.syscall = FakeSyscall(w)
class FakeCtypes(object):
    def __init__(self, w): self.w = w
    def __getattr__(self, n): return getattr(ctypes, n)
    def CDLL(self, *a, **k): return FakeLib(self.w)

def run(script, w, consts=None):
    # consts: {NAME: value} assigned right after the script's own top-level 'NAME = ...' (e.g. a small WALK_MAX)
    src = os.path.join(DDIR, script)
    tree = ast.parse(open(src).read())
    body = []; consts = dict(consts or {}); seen = set()
    for n in tree.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)): continue
        body.append(n)
        for t in (n.targets if isinstance(n, ast.Assign) else []):
            if isinstance(t, ast.Name) and t.id in consts:
                body.append(ast.parse('%s = %r' % (t.id, consts[t.id])).body[0]); seen.add(t.id)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'KNOWN_BAD' for t in n.targets):
            assert REAL_BAD in [k.value for k in n.value.keys], 'the trojan .1.5 hash is missing from KNOWN_BAD in ' + script
            body.append(ast.parse('KNOWN_BAD[%r] = "test trojan (offline harness)"' % TEST_BAD).body[0])
    assert seen == set(consts), 'no top-level assignment of %s in %s' % (sorted(set(consts) - seen), script)
    tree.body = body
    NS = dict(os=FakeOS(w), time=FakeTime(w), glob=FakeGlob(w), subprocess=FakeSub(w), ctypes=FakeCtypes(w), struct=struct,
              sys=sys, platform=platform, hashlib=hashlib, re=re, open=w.lopen, __name__='detector')
    if w.textenc == 'ascii':
        # python 3.6 under a C/POSIX locale writes stdout as ASCII (errors=surrogateescape): printing any other
        # character raises UnicodeEncodeError (03.12.2026 review: a StringIO accepted everything)
        buf = io.BytesIO(); out = io.TextIOWrapper(buf, encoding='ascii', errors='surrogateescape', newline='\n')
    else:
        buf = None; out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            exec(compile(tree, src, 'exec'), NS)
        except SystemExit:
            pass
        except Exception:
            print(('EXCEPTION ' + traceback.format_exc().replace('\n', ' | ')).encode('ascii', 'backslashreplace').decode('ascii'))
    if buf is None:
        return out.getvalue(), NS
    out.flush()
    return buf.getvalue().decode('ascii', 'surrogateescape'), NS

fails = 0
def check(name, script, w, want_result, want=(), not_want=(), consts=None):
    global fails
    out, NS = run(script, w, consts)
    res = [l for l in out.splitlines() if l.startswith('RESULT')]
    if want_result is None:   # sockets.py prints only the IOC names
        good = 'EXCEPTION' not in out
    else:
        good = bool(res) and res[-1].startswith('RESULT: ' + want_result)
    good = good and all(x in out for x in want) and not any(x in out for x in not_want)
    print('%s  %-74s %s' % ('PASS' if good else 'FAIL', name, (res or [out.strip()[:40] or '(no output)'])[-1][:44]))
    if not good:
        fails += 1; print('      ' + out.replace('\n', '\n      ')[:2500])
    return out, NS

def el7():
    w = World()
    w.file('/usr/lib64/libkeyutils.so.1.5', GENUINE); w.link('/usr/lib64/libkeyutils.so.1', 'libkeyutils.so.1.5')
    w.file('/usr/lib64/libc-2.17.so', b'\x7fELF libc'); w.file('/tmp/sess_abc', b'x')
    w.rpm['/usr/lib64/libkeyutils.so.1.5'] = [('/usr/lib64/libkeyutils.so.1', ''), ('/usr/lib64/libkeyutils.so.1.5', sha(GENUINE))]
    return w
def trusted(w, *pairs):
    w.mkdir('/etc/ebury-check')
    w.file('/etc/ebury-check/trusted-sha256', ''.join('%s %s official package, verified 02.12.2026\n' % p for p in pairs).encode())

C2, DEEP = 'ebury_check2.py', 'ebury_deep.py'
print('--- ebury_check2: raw vs libc listings, 0.5 s re-check (01.12)')
check('baseline', C2, el7(), 'clean', not_want=['HIDDEN', 'FLAG', 'SYMLINK'])
w = el7(); w.file('/tmp/.ICE-x', b'implant', lib=False)
check('name hidden from libc on both passes is reported', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /tmp/.ICE-x size=7', 'sha256=' + sha(b'implant')])
w = el7(); w.file('/tmp/#sql-temptable-1a2b-3', b'x', exists=(True, False), lib=False)
check('MariaDB temp file gone on the second pass is not reported', C2, w, 'clean', not_want=['HIDDEN'])
w = el7(); w.file('/tmp/late', b'x', lib=(False, True))
check('name that libc lists on the second pass is not reported', C2, w, 'clean', not_want=['HIDDEN'])
w = el7(); w.file(b'/tmp/\xff\xfehid', b'x', lib=False)
check('hidden non-UTF-8 name survives the re-check (escaped output)', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /tmp/\\udcff\\udcfehid size=1'])
w = el7(); w.file(b'/tmp/\xff\xfevisible', b'x')
check('visible non-UTF-8 name is not reported', C2, w, 'clean', not_want=['HIDDEN'])
w = el7(); w.proc(4242, 'rsyslogd', '/usr/sbin/rsyslogd', [], hidden=True)
check('PID hidden on both passes', C2, w, 'SUSPICIOUS', ['HIDDEN PID 4242 comm=rsyslogd'])
w = el7(); w.proc(4243, 'sh', '/usr/bin/bash', [], hidden=True, exists=(True, False))
check('PID that exited between the passes is not reported', C2, w, 'clean', not_want=['HIDDEN PID'])
w = el7(); w.proc(4244, 'rsyslogd', '/usr/sbin/rsyslogd', [], hidden=True, libstat=False)
check('hidden PID whose /proc entry libc stat also hides (raw re-check)', C2, w, 'SUSPICIOUS', ['HIDDEN PID 4244'])
print('--- ebury_check2: hwcap/tls subdirectories and the known trojan (02.12)')
w = el7(); w.mkdir('/usr/lib64/tls'); w.file('/usr/lib64/tls/libkeyutils.so.1.8', IMPLANT, lib=False, mode=0o104755)
check('2024 build hidden in /usr/lib64/tls', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /usr/lib64/tls/libkeyutils.so.1.8',
      'FLAG keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8'])
w = el7(); w.mkdir('/usr/lib64/tls/haswell/x86_64'); w.file('/usr/lib64/tls/haswell/x86_64/libkeyutils.so.1.8', IMPLANT, lib=False)
check('third level tls/haswell/x86_64 is scanned', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /usr/lib64/tls/haswell/x86_64/libkeyutils.so.1.8'])
w = el7(); w.mkdir('/usr/lib64/tls', lib=False); w.file('/usr/lib64/tls/libkeyutils.so.1.8', IMPLANT, lib=False)
check('hidden tls/ itself: reported, its content reached raw', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /usr/lib64/tls ',
      'FLAG keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8'])
w = el7(); w.mkdir('/usr/lib64/glibc-hwcaps/x86-64-v3')
w.link('/usr/lib64/glibc-hwcaps/x86-64-v3/libkeyutils.so.1', 'libkeyutils.so.1.5.2', libtarget=b'../../libkeyutils.so.1.5')
check('glibc-hwcaps link: raw and libc targets differ', C2, w, 'SUSPICIOUS',
      ['SYMLINK MISMATCH /usr/lib64/glibc-hwcaps/x86-64-v3/libkeyutils.so.1 raw->libkeyutils.so.1.5.2 libc->../../libkeyutils.so.1.5'])
w = el7(); w.nodes[b'/usr/lib64/libkeyutils.so.1'].libtarget = b'libkeyutils.so.1.5'; w.nodes[b'/usr/lib64/libkeyutils.so.1'].target = b'libkeyutils.so.1.5.2'
check('main lib dir link mismatch (unchanged rule)', C2, w, 'SUSPICIOUS', ['SYMLINK MISMATCH /usr/lib64/libkeyutils.so.1 raw->libkeyutils.so.1.5.2'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.5', TROJAN)
check('known trojan libkeyutils.so.1.5 (nothing hidden)', C2, w, 'SUSPICIOUS', ['FLAG known trojan libkeyutils /usr/lib64/libkeyutils.so.1.5 sha256=' + TEST_BAD])
w = el7(); w.mkdir('/usr/lib64/tlsx'); w.file('/usr/lib64/tlsx/libkeyutils.so.1.8', IMPLANT)
check('a directory that is not a hwcap name is not treated as one', C2, w, 'clean', not_want=['FLAG'])

print('--- ebury_deep: sockets keyed by (inode, path) (01.12 re-check, 02.12 key)')
check('baseline (Num column all zeros, kptr_restrict=2)', DEEP, el7(), 'clean', ['UNIX sockets raw=4 libc=4 raw-only=0'])
w = el7(); w.rawonly.append((sock(31337, '@tmp-AXavD9MZ6M'), (1, 2)))
check('socket hidden from libc on both reads, all-zero Num column', DEEP, w, 'SUSPICIOUS', ['!! socket hidden from libc: 0000000000000000: 00000002 00000000 00010000 0001 01 31337 @tmp-AXavD9MZ6M'])
w = el7(); w.rawonly.append((sock(31338), (1, 2)))
check('unnamed hidden socket (inode only)', DEEP, w, 'SUSPICIOUS', ['!! socket hidden from libc', ' 31338'])
w = el7(); w.rawonly.append((sock(40001, '/var/cpanel/cphulkd/socket'), (1,)))
check('short-lived connection seen by the first raw read only', DEEP, w, 'clean', not_want=['socket hidden'])
w = el7(); w.socks = [sock(15230, '/run/systemd/notify', ref=3, st=3)]
w.unix = lambda view, w=w: (UNIX_HDR + (sock(15230, '/run/systemd/notify', ref=2, st=1) if view == 'raw' else sock(15230, '/run/systemd/notify', ref=3, st=3))).encode()
w.nodes[b'/proc/net/unix'].data = w.unix
check('RefCount and St differ between the raw and libc read', DEEP, w, 'clean', not_want=['socket hidden'])
w = el7(); w.rawonly.append((sock(40002, '/run/x.sock'), (1, 2))); w.libonly_late.append(sock(40002, '/run/x.sock'))
check('socket that libc lists from the second read on', DEEP, w, 'clean', not_want=['socket hidden'])
w = el7(); w.socks = [sock(15230 + i, '', num='ffff9a3b%08x' % i) for i in range(3)]; w.rawonly.append((sock(31339, '@UDEV-4kAmkRW3', num='ffff9a3b0000ffff'), (1, 2)))
check('kptr_restrict=0: real addresses, hidden socket still found', DEEP, w, 'SUSPICIOUS', ['31339 @UDEV-4kAmkRW3'])

print('--- ebury_deep: raw-vs-libc walk with re-check (01.12)')
w = el7(); w.file('/tmp/.x/agent', b'x', lib=False)
check('file hidden in /tmp on both passes', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN FILE /tmp/.x/agent size=1'])
w = el7(); w.file('/tmp/#sql-temptable-9-1', b'x', exists=(True, False), lib=False)
check('transient /tmp name is not reported', DEEP, w, 'clean', not_want=['HIDDEN FILE'])
w = el7(); w.file('/tmp/late', b'x', lib=(False, True))
check('name that libc lists after the walk is not reported', DEEP, w, 'clean', not_want=['HIDDEN FILE'])
w = el7(); w.file(b'/tmp/\xffhid', b'x', lib=False); w.file(b'/tmp/\xfevisible', b'x')
check('non-UTF-8 names: the hidden one reported, the visible one not', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN FILE /tmp/\\udcffhid'], ['\\udcfevisible'])
w = el7(); w.file('/usr/lib64/libsystemd-helper.so', b'x', lib=False)
check('hidden file in /usr/lib64 (EL walk root, 02.12)', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN FILE /usr/lib64/libsystemd-helper.so'])
w = el7(); w.proc(4242, 'rsyslogd', '/usr/sbin/rsyslogd', ['/usr/lib64/libkeystats.so'], hidden=True)
check('hidden PID mapping libkeystats', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN PID 4242 comm=rsyslogd exe=/usr/sbin/rsyslogd', '!! process maps Ebury-style /usr/lib64/libkeystats.so'])

print('--- C/POSIX locale under python 3.6: str listings, str paths and text reads are ASCII (03.12)')
def c_locale(w):
    w.fsenc = 'ascii'; w.textenc = 'ascii'; return w
w = c_locale(el7()); w.file(b'/tmp/caf\xc3\xa9.txt', b'x'); w.file(b'/root/\xd0\xb4\xd0\xbe\xd0\xba\xd1\x83\xd0\xbc\xd0\xb5\xd0\xbd\xd1\x82.odt', b'x')
check('check2: visible UTF-8 names are not hidden files', C2, w, 'clean', not_want=['HIDDEN'])
w = c_locale(el7()); w.file(b'/tmp/\xd0\xb4hid', b'x', lib=False)
check('check2: a hidden UTF-8 name is still reported', C2, w, 'SUSPICIOUS', ['HIDDEN FILE /tmp/\\u0434hid size=1'])
w = c_locale(el7()); w.nodes[b'/usr/lib64/libkeyutils.so.1'].target = b'caf\xc3\xa9/libkeyutils.so.1.5'
check('check2: a non-ASCII link target reads the same raw and through libc', C2, w, 'clean', not_want=['SYMLINK MISMATCH'])
w = c_locale(el7()); w.mkdir(b'/home/u1/public_html/\xd0\xbf\xd0\xb0\xd0\xbf\xd0\xba\xd0\xb0'); w.file(b'/home/u1/public_html/\xd0\xbf\xd0\xb0\xd0\xbf\xd0\xba\xd0\xb0/caf\xc3\xa9.jpg', b'x')
check('deep: visible Cyrillic/UTF-8 names under /home are not hidden files', DEEP, w, 'clean', not_want=['HIDDEN'])
w = c_locale(el7()); w.mkdir(b'/home/u1/\xd0\xbf\xd0\xb0\xd0\xbf'); w.file(b'/home/u1/\xd0\xbf\xd0\xb0\xd0\xbf/.agent', b'x', lib=False)
check('deep: a hidden file inside a non-ASCII directory is reported', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN FILE /home/u1/\\u043f\\u0430\\u043f/.agent'])
def unix_extra(w, line):
    base = w.unix
    w.nodes[b'/proc/net/unix'].data = lambda view: base(view) + line
    return w
w = unix_extra(c_locale(el7()), b'0000000000000000: 00000002 00000000 00010000 0001 01 40100 /run/caf\xc3\xa9.sock\n')
check('deep: non-ASCII socket path under a C locale (no crash, not hidden)', DEEP, w, 'clean', ['UNIX sockets raw=5 libc=5 raw-only=0'], ['EXCEPTION'])
w = unix_extra(el7(), b'0000000000000000: 00000002 00000000 00010000 0001 01 40101 /run/\xff\xfe.sock\n')
check('deep: non-UTF-8 socket path (no crash, not hidden)', DEEP, w, 'clean', ['raw-only=0'], ['EXCEPTION'])
w = el7(); w.rawonly.append((sock(31340, '@tmp-AXavD9MZ6M'), (1, 2))); unix_extra(w, b'0000000000000000: 00000002 00000000 00010000 0001 01 40102 /run/\xff.sock\n')
check('deep: hidden socket still found next to a non-UTF-8 path', DEEP, w, 'SUSPICIOUS', ['!! socket hidden from libc', '31340 @tmp-AXavD9MZ6M'])
# 03.12.2026 review: the @tmp- list and the ld.so.cache list were printed with a bare print(): under an ASCII stdout a
# non-ASCII name (any local user can bind such an abstract socket) raised UnicodeEncodeError before sections 6 and 7
w = unix_extra(c_locale(el7()), b'0000000000000000: 00000002 00000000 00010000 0001 01 40103 @tmp-caf\xc3\xa9\n')
check('deep: non-ASCII @tmp- socket name under a C locale (escaped; modules and walk run)', DEEP, w, 'clean (0 findings)',
      ["ABSTRACT @tmp- sockets: ['@tmp-caf\\xe9']", 'MODULES /proc/modules=', 'WALK dirs='], ['EXCEPTION'])
w = unix_extra(c_locale(el7()), b'0000000000000000: 00000002 00000000 00010000 0001 01 40104 @tmp-\xff\xfe\n')
check('deep: non-UTF-8 @tmp- socket name under a C locale', DEEP, w, 'clean (0 findings)',
      ["ABSTRACT @tmp- sockets: ['@tmp-\\ufffd\\ufffd']", 'MODULES /proc/modules=', 'WALK dirs='], ['EXCEPTION'])
w = c_locale(el7()); w.file('/etc/ld.so.cache', b'ld.so-1.7.0\0libkeyutils.so.1\0/usr/lib64/libkeyutils\xd0\xb4.so.1\0')
check('deep: non-ASCII keyutils entry in ld.so.cache under a C locale', DEEP, w, 'clean (0 findings)',
      ['LDCACHE keyutils strings: [', 'libkeyutils\\u0434.so.1', 'MODULES /proc/modules='], ['EXCEPTION'])

print('--- ebury_deep: walk budget and order (03.12)')
def big_home(w, n=30):
    for i in range(n):
        w.mkdir('/home/u%02d/public_html' % i); w.mkdir('/usr/local/app%02d' % i)
    return w
w = big_home(el7()); w.mkdir('/dev/shm'); w.file('/dev/shm/.x', b'x', lib=False)
check('budget spent in /home: /dev/shm is walked first, the cut is reported', DEEP, w, 'SUSPICIOUS',
      ['!! HIDDEN FILE /dev/shm/.x', 'INFO WALK truncated at ', 'roots not reached: /home', 'walk truncated)'], consts={'WALK_MAX': 20})
w = big_home(el7())
check('budget reached, nothing found: RESULT clean-partial, not clean', DEEP, w, 'clean-partial (0 findings; walk truncated)',
      ['INFO WALK truncated at /usr/local/'], consts={'WALK_MAX': 20})
check('within the budget: clean, no INFO line', DEEP, big_home(el7()), 'clean (0 findings)', not_want=['WALK truncated'])
w = el7(); w.mkdir('/usr/lib64/tls'); w.file('/usr/lib64/tls/.h', b'x', lib=False)
check('hwcap dirs are walked even with a budget of 1', DEEP, w, 'SUSPICIOUS', ['!! HIDDEN FILE /usr/lib64/tls/.h', 'INFO WALK truncated at /tmp'], consts={'WALK_MAX': 1})

print('--- ebury_deep: hwcap/tls directories (02.12)')
w = el7(); w.mkdir('/usr/lib64/tls'); w.file('/usr/lib64/tls/libkeyutils.so.1.8', IMPLANT)
check('libkeyutils in /usr/lib64/tls, not hidden', DEEP, w, 'SUSPICIOUS', ['!! keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8'])
w = el7(); w.mkdir('/usr/lib64/glibc-hwcaps/x86-64-v3'); w.link('/usr/lib64/glibc-hwcaps/x86-64-v3/libkeyutils.so.1', '../../tls/libkeyutils.so.1.8')
check('libkeyutils link in glibc-hwcaps/x86-64-v3', DEEP, w, 'SUSPICIOUS', ['!! keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/glibc-hwcaps/x86-64-v3/libkeyutils.so.1'])
w = el7(); w.mkdir('/usr/lib64/tls/haswell/x86_64'); w.file('/usr/lib64/tls/haswell/x86_64/libkeyutils.so.1.8', IMPLANT, lib=False)
check('third level, hidden from libc: hwcap rule and walk', DEEP, w, 'SUSPICIOUS', ['hwcap/tls directory (the loader prefers it): /usr/lib64/tls/haswell/x86_64/libkeyutils.so.1.8',
      '!! HIDDEN FILE /usr/lib64/tls/haswell/x86_64/libkeyutils.so.1.8'])
w = el7(); w.mkdir('/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v2'); w.file('/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v2/libz.so.1', b'z')
check('other libraries in glibc-hwcaps are fine', DEEP, w, 'clean')

print('--- ebury_deep: keyutils files of a known implant size (16.12: Ebury 1.8.5 = 67480 B; 64600 only before)')
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.5.2', b'\x7fELF' + b'\0' * (67480 - 4), mode=0o104755, lib=False)
check('1.8.5 layout: hidden setuid .2 file of 67480 B', DEEP, w, 'SUSPICIOUS',
      ['!! 67480-byte keyutils file /usr/lib64/libkeyutils.so.1.5.2 (size of a known implant build: Ebury 1.8.5)',
       '!! setuid/setgid bit on /usr/lib64/libkeyutils.so.1.5.2', '!! Ebury-style extra library file /usr/lib64/libkeyutils.so.1.5.2'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.7', b'x' * 67480)
check('a plain-looking libkeyutils.so.1.7 of 67480 B: the size alone is a finding', DEEP, w, 'SUSPICIOUS',
      ['!! 67480-byte keyutils file /usr/lib64/libkeyutils.so.1.7'], ['setuid', 'Ebury-style'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.7', b'x' * 64600)
check('64600 B (1.8.4a) keeps its line form', DEEP, w, 'SUSPICIOUS', ['!! 64600-byte keyutils file /usr/lib64/libkeyutils.so.1.7 (size of a known implant build: Ebury 1.8.4a)'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.7', b'x' * 67481)
check('one byte more is not a known size (no trusted file: nothing else flags it)', DEEP, w, 'clean',
      ['LIBKEYUTILS /usr/lib64/libkeyutils.so.1.7 size=67481'], ['-byte keyutils file'])

print('--- ebury_deep: libkeyutils content, trusted-sha256 and package digests (02.12)')
out, _ = check('EL7, no trusted file: info line, clean', DEEP, el7(), 'clean', ['INFO no /etc/ebury-check/trusted-sha256'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.5', TROJAN); w.rpm['/usr/lib64/libkeyutils.so.1.5'] = [('/usr/lib64/libkeyutils.so.1.5', TEST_BAD)]
check('known trojan with a forged rpmdb record that matches it', DEEP, w, 'SUSPICIOUS', ['!! known trojan libkeyutils /usr/lib64/libkeyutils.so.1.5 sha256=' + TEST_BAD])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.5', TROJAN); trusted(w, (TEST_BAD, 'libkeyutils.so.1.5'))
check('known trojan listed in the trusted file is still a finding', DEEP, w, 'SUSPICIOUS', ['!! known trojan libkeyutils'], ['TRUSTED'])
w = el7(); trusted(w, (sha(GENUINE), 'libkeyutils.so.1.5'))
check('trusted file lists the genuine file', DEEP, w, 'clean', ['TRUSTED /usr/lib64/libkeyutils.so.1.5'], ['INFO no'])
w = el7(); trusted(w, ('ab' * 32, 'libkeyutils.so.1.5'))
check('not in the trusted file, but the rpm digest matches (package update)', DEEP, w, 'clean', ['PKG-DIGEST /usr/lib64/libkeyutils.so.1.5 matches the rpm database'])
w = el7(); trusted(w, ('ab' * 32, 'libkeyutils.so.1.5')); w.file('/usr/lib64/libkeyutils.so.1.5', GENUINE + b'patched')
check('not trusted and differs from the rpm digest', DEEP, w, 'SUSPICIOUS', ['!! libkeyutils file not trusted: /usr/lib64/libkeyutils.so.1.5', 'differs from its package digest (rpm database)'])
w = el7(); trusted(w, (sha(GENUINE), 'libkeyutils.so.1.5')); w.file('/usr/lib64/libkeyutils.so.1.7', IMPLANT)
check('unowned libkeyutils.so.1.7 next to a trusted one', DEEP, w, 'SUSPICIOUS', ['!! libkeyutils file not trusted: /usr/lib64/libkeyutils.so.1.7', 'has no package digest'])
w = el7(); trusted(w, (sha(GENUINE), 'libkeyutils.so.1.6')); del w.rpm['/usr/lib64/libkeyutils.so.1.5']
check('hash listed under another name, no digest', DEEP, w, 'SUSPICIOUS', ['under its name (listed as libkeyutils.so.1.6)'])
w = el7(); w.file('/usr/lib64/libkeyutils.so.1.5', GENUINE + b'prelinked')
check('no trusted file, rpm digest differs: INFO only (not a finding)', DEEP, w, 'clean', ['INFO /usr/lib64/libkeyutils.so.1.5 differs from its package digest (rpm database)'])
w = el7(); w.mkdir('/usr/lib/x86_64-linux-gnu'); w.file('/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10', GENUINE)
w.mkdir('/var/lib/dpkg/info'); w.file('/var/lib/dpkg/info/libkeyutils1:amd64.md5sums', ('%s  lib/x86_64-linux-gnu/libkeyutils.so.1.10\n' % md5(GENUINE)).encode())
trusted(w, ('ab' * 32, 'libkeyutils.so.1.5')); del w.rpm['/usr/lib64/libkeyutils.so.1.5']; w.rpm['/usr/lib64/libkeyutils.so.1.5'] = None
out, _ = check('Debian: dpkg md5sums digest via the /lib alias', DEEP, w, 'SUSPICIOUS', ['PKG-DIGEST /usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10 matches the dpkg md5sums'])
if '!! libkeyutils file not trusted: /usr/lib64/libkeyutils.so.1.5' not in out:
    print('FAIL  the EL path in that world has no digest once dpkg md5sums exist'); fails += 1
w = el7(); w.mkdir('/usr/lib/x86_64-linux-gnu'); w.file('/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10', GENUINE + b'x')
w.mkdir('/var/lib/dpkg/info'); w.file('/var/lib/dpkg/info/libkeyutils1:amd64.md5sums', ('%s  usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10\n' % md5(GENUINE)).encode())
trusted(w, (sha(GENUINE), 'libkeyutils.so.1.5'))
check('Debian: dpkg digest differs (and section 3 agrees)', DEEP, w, 'SUSPICIOUS', ['!! libkeyutils file not trusted: /usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10',
      'differs from its package digest (dpkg md5sums)', '!! dpkg md5 MISMATCH pkg=libkeyutils1 file=/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10'])

print('--- implant_maps.py: every process, Ebury-family mappings')
IM = 'implant_maps.py'
check('genuine libkeyutils, libudev.so.1.6.2 (CentOS 7) are not implants', IM, el7(), 'clean')
w = el7(); w.proc(900, 'udevd', '/usr/lib/systemd/systemd-udevd', ['/usr/lib64/libudev.so.1.6.2', '/usr/lib64/libkeyutils.so.1.5'])
check('libudev.so.1.6.2 next to genuine libkeyutils', IM, w, 'clean')
CASES = [('/usr/lib64/libkeyutils.so.1.9.2 (deleted)', True), ('/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.10.2', True),
         ('/usr/lib64/libkeystats.so', True), ('/usr/lib64/libllz564.so (deleted)', True),
         ('/root/ebury-cure/quarantine/ino123__usr_lib64__libkeyutils.so.1.9.2', True),
         ('/usr/lib64/EBURY-QUARANTINED-libkeyutils.so.1.9.2', True)]
for path, hit in CASES:
    w = el7(); w.proc(901, 'sshd', '/usr/sbin/sshd', [path])
    check('maps %s' % path, IM, w, 'MAPPED 1', ['MAPPED pid=901 comm=sshd cgroup=/system.slice/x.service libs=' + path])
_, NS = run(IM, el7())
for s_, hit in [('/usr/lib64/libkeyutils.so.1.9.2 (deleted)', True), ('/usr/lib64/libkeyutils.so.1.5', False),
                ('/usr/lib64/libudev.so.1.6.2', False), ('/usr/lib64/libkeyutils.so.1.9.2.bak', False),
                ('/usr/lib64/libkeyutils.so.1.12.2', True), ('/usr/lib64/libLLZ564.so', True)]:
    ok = bool(NS['pat'].search(s_)) == hit
    print('%s  implant_maps pattern %-60s -> %s' % ('PASS' if ok else 'FAIL', s_, hit))
    if not ok: fails += 1

print('--- sockets.py: Ebury helper socket names (raw /proc/net/unix)')
SO = 'sockets.py'
out, _ = check('clean host prints nothing', SO, el7(), None)
if out.strip(): print('FAIL  sockets.py printed %r on a clean host' % out); fails += 1
w = el7(); w.socks += [sock(1, '@tmp-AXavD9MZ6M'), sock(2, '@event-0YsOG9WSOE'), sock(3, '@UDEV-4kAmkRW3'), sock(4, '@UDEV-abcdef'), sock(5, '@UDEV-abcdefghijkl')]
check('IOC names found (all-zero Num column)', SO, w, None, ['@UDEV-4kAmkRW3 @UDEV-abcdef @UDEV-abcdefghijkl @event-0YsOG9WSOE @tmp-AXavD9MZ6M'])
w = el7(); w.socks += [sock(6, '@UDEV-abcde'), sock(7, '@UDEV-abcdefghijklm'), sock(8, '@tmp-short'), sock(9, '@tmp-AXavD9MZ6MX'),
                       sock(10, '@event-0YsOG9WSOE.x'), sock(11, '/tmp-AXavD9MZ6M'), sock(12, '@UDEV-abc-def1')]
out, _ = check('near misses are not reported', SO, w, None)
if out.strip(): print('FAIL  sockets.py printed %r for near misses' % out); fails += 1
w = el7(); w.socks += [sock(13, '@tmp-l0UBpc2Emb')]
check('Ebury 1.8.5 helper socket (16.12)', SO, w, None, ['@tmp-l0UBpc2Emb'])

print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
