# HELPER MODULE for test_live_cure_v2.py (World, build_elf, GENUINE_EXPORTS, SAMPLES). Run test_live_cure_v2.py;
# this file's own __main__ targets the retired v1 tool, which is not shipped.
# Offline test of ebury_live_cure.py on macOS: the raw-syscall layer is replaced by a mock that maps
# absolute paths into a fake root (with its own /proc). Nothing here contacts any host.
# The Ebury samples are only READ (bytes handed to the tool's ELF parser); they are never executed or copied.
import importlib.util, io, os, re, shutil, struct, subprocess, sys, contextlib, errno, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), 'ebury_live_cure.py')
T = os.path.join(HERE, '_t')
# Real Ebury samples are optional: set EBURY_SAMPLES=/path/a.elf:/path/b.elf (only read as bytes, never executed).
SAMPLES = [p for p in os.environ.get('EBURY_SAMPLES', '').split(':') if p and os.path.exists(p)]


def load():
    spec = importlib.util.spec_from_file_location('elc', TOOL)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def build_elf(soname, exports, pad_to=None, interp=False):
    strtab = b'\0'
    offs = {}
    for n in [soname] + exports:
        offs[n] = len(strtab)
        strtab += n.encode() + b'\0'
    nph = 3 if interp else 2
    off = 64 + 56 * nph
    ib = b'/lib64/ld-linux-x86-64.so.2\0' if interp else b''
    ioff = off
    off += len(ib)
    stroff = off
    off += len(strtab)
    off = (off + 7) & ~7
    symoff = off
    nsyms = 1 + len(exports)
    off += 24 * nsyms
    hashoff = off
    hsec = struct.pack('<III', 1, nsyms, 0) + struct.pack('<%dI' % nsyms, *([0] * nsyms))
    off += len(hsec)
    off = (off + 7) & ~7
    dynoff = off
    dyn = b''.join(struct.pack('<qQ', t, v) for t, v in
                   [(14, offs[soname]), (5, stroff), (6, symoff), (10, len(strtab)), (11, 24), (4, hashoff), (0, 0)])
    off += len(dyn)
    total = max(off, pad_to or 0)
    ehdr = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8 + struct.pack('<HHIQQQIHHHHHH', 3, 62, 1, 0, 64, 0, 0, 64, 56, nph, 64, 0, 0)
    ph = b''
    if interp:
        ph += struct.pack('<IIQQQQQQ', 3, 4, ioff, ioff, ioff, len(ib), len(ib), 1)
    ph += struct.pack('<IIQQQQQQ', 1, 5, 0, 0, 0, total, total, 0x1000)
    ph += struct.pack('<IIQQQQQQ', 2, 6, dynoff, dynoff, dynoff, len(dyn), len(dyn), 8)
    syms = struct.pack('<IBBHQQ', 0, 0, 0, 0, 0, 0)
    for n in exports:
        syms += struct.pack('<IBBHQQ', offs[n], (1 << 4) | 2, 0, 7, 0x1000, 16)
    b = ehdr + ph + ib + strtab
    b += b'\0' * (symoff - len(b)) + syms + hsec
    b += b'\0' * (dynoff - len(b)) + dyn
    b += b'\0' * (total - len(b))
    return b


GENUINE_EXPORTS = ['keyctl', 'add_key', 'request_key', 'keyctl_read', 'keyctl_search']
IMPLANT_EXPORTS = GENUINE_EXPORTS + ['open', 'open64', 'stat', 'lstat', 'readdir', 'readlink', 'execve', 'execv', 'connect', 'popen']


# ------------------------------------------------------------------ fake world
class World(object):
    def __init__(self, m, name):
        self.m = m
        self.root = os.path.join(T, name)
        if os.path.exists(self.root):
            shutil.rmtree(self.root)
        os.makedirs(self.root)
        self.kills = []
        self.spawned = []
        self.hidden_names = {}
        self.rpm = {}

    def P(self, p):
        return self.root + p

    def resolve(self, p, follow_last):
        parts = [x for x in p.split('/') if x]
        cur, hops = '', 0
        while parts:
            c = parts.pop(0)
            if c == '.':
                continue
            if c == '..':
                cur = cur.rsplit('/', 1)[0]
                continue
            nxt = cur + '/' + c
            real = self.root + nxt
            if os.path.islink(real) and (parts or follow_last):
                t = os.readlink(real)
                hops += 1
                if hops > 40:
                    return None
                if t.startswith('/'):
                    cur = ''
                parts = [x for x in t.split('/') if x] + parts
                continue
            cur = nxt
        return self.root + (cur or '/')

    def write(self, p, data, mode=0o644):
        rp = self.P(p)
        os.makedirs(os.path.dirname(rp), exist_ok=True)
        with open(rp, 'wb') as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(rp, mode)
        return rp

    def link(self, target, p):
        rp = self.P(p)
        os.makedirs(os.path.dirname(rp), exist_ok=True)
        os.symlink(target, rp)

    def mm(self, p):
        st = os.stat(self.resolve(p, True))
        return '%x:%x' % self.m.dev_mm(st.st_dev), st.st_ino

    def proc(self, pid, comm, ppid=1, sid=None, uid=0, exe='/usr/bin/x', cg='/system.slice/x.service', maps=(),
             env=b'PATH=/bin\0', cmd=None, fds=None, mnt='mnt:[4026531840]', root='/', start=1000):
        b = '/proc/%d' % pid
        rest = ['S', str(ppid), str(pid), str(sid or pid)] + ['0'] * 15 + [str(start), '0', '0']
        self.write(b + '/stat', '%d (%s) %s\n' % (pid, comm, ' '.join(rest)))
        self.write(b + '/comm', comm + '\n')
        self.write(b + '/status', 'Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n' % (comm, uid, uid, uid, uid))
        self.write(b + '/cgroup', '0::%s\n' % cg)
        self.write(b + '/environ', env)
        self.write(b + '/cmdline', ('\0'.join(cmd or [exe]) + '\0').encode())
        self.link(exe, b + '/exe')
        self.link(mnt, b + '/ns/mnt')
        self.link('net:[4026531992]', b + '/ns/net')
        self.link(root, b + '/root')
        os.makedirs(self.P(b + '/fd'), exist_ok=True)
        os.makedirs(self.P(b + '/map_files'), exist_ok=True)
        for n, t in (fds or {}).items():
            self.link(t, '%s/fd/%s' % (b, n))
        lines = []
        addr = 0x7f0000000000 + pid * 0x100000
        for path in maps:
            dev, ino = self.mm(path) if not path.startswith('!') else ('fd:01', 99)
            shown = path.lstrip('!')
            rng = '%x-%x' % (addr, addr + 0x1000)
            lines.append('%s r-xp 00000000 %s %d                      %s' % (rng, dev, ino, shown))
            if not path.startswith('!'):
                self.link(path, '%s/map_files/%s' % (b, rng))
            addr += 0x10000
        self.write(b + '/maps', '\n'.join(lines) + '\n')

    def install(self):
        m = self.m
        mod = m
        w = self

        def r_stat_(p, follow):
            rp = w.resolve(p, follow)
            if rp is None:
                return None
            try:
                st = os.lstat(rp)
            except OSError:
                return None
            return dict(dev=st.st_dev, ino=st.st_ino, nlink=st.st_nlink, mode=st.st_mode, uid=0, gid=0, size=st.st_size,
                        atime=int(st.st_atime), mtime=int(st.st_mtime), ctime=int(st.st_ctime), ctime_ns=0)

        def r_read_(p, limit=1 << 26, follow=True):
            rp = w.resolve(p, follow)
            try:
                if not follow and os.path.islink(rp):
                    return None
                with open(rp, 'rb') as f:
                    return f.read(limit)
            except (OSError, TypeError):
                return None

        def r_listdir_(p):
            rp = w.resolve(p, True)
            try:
                names = os.listdir(rp)
            except (OSError, TypeError):
                return None
            res = []
            for n in names:
                q = os.path.join(rp, n)
                st = os.lstat(q)
                dt = 10 if os.path.islink(q) else (4 if os.path.isdir(q) else 8)
                res.append((n, dt, st.st_ino))
            return res

        def r_readlink_(p):
            rp = w.resolve(p, False)
            try:
                return os.readlink(rp)
            except (OSError, TypeError):
                return None

        def err(op, e, p):
            raise mod.RawError(op, e, p)

        def r_mkdir_(p, mode):
            rp = w.resolve(p, False)
            try:
                os.mkdir(rp, mode)
                os.chmod(rp, mode)
            except OSError as e:
                err('mkdirat', e.errno, p)

        def r_rename_noreplace_(a, b):
            ra, rb = w.resolve(a, False), w.resolve(b, False)
            if os.path.lexists(rb):
                err('renameat2', errno.EEXIST, b)
            try:
                os.rename(ra, rb)
            except OSError as e:
                err('renameat2', e.errno, a)
            return 'mock-renameat2'

        def r_rename_replace_(a, b):
            os.rename(w.resolve(a, False), w.resolve(b, False))

        def r_link_(a, b):
            try:
                os.link(w.resolve(a, False), w.resolve(b, False), follow_symlinks=False)
            except OSError as e:
                err('linkat', e.errno, a)

        def r_symlink_(t, p):
            os.symlink(t, w.resolve(p, False))

        def r_chmod_(p, mode):
            os.chmod(w.resolve(p, True), mode)

        def r_write_new_(p, data, mode=0o400):
            rp = w.resolve(p, False)
            try:
                fd = os.open(rp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            except OSError as e:
                err('openat', e.errno, p)
            os.write(fd, data)
            os.close(fd)
            os.chmod(rp, mode)

        def r_open_(p, flags, mode=0):
            err('openat', errno.EACCES, p)

        def r_kill_(pid, sig):
            w.kills.append((pid, sig))
            d = w.P('/proc/%d' % pid)
            if os.path.exists(d):
                shutil.move(d, w.P('/dead-%d' % pid))
            unix = w.P('/proc/net/unix')
            lines = open(unix).read().splitlines()
            gone = set()
            for f in os.listdir(w.P('/dead-%d' % pid) + '/fd'):
                t = os.readlink(w.P('/dead-%d' % pid) + '/fd/' + f)
                if t.startswith('socket:['):
                    gone.add(t[8:-1])
            open(unix, 'w').write('\n'.join(l for l in lines if not (len(l.split()) >= 7 and l.split()[6] in gone)) + '\n')
            return 0

        def r_spawn_(argv, env, timeout=120):
            w.spawned.append((list(argv), list(env)))
            assert 'I=1' in env and not any(e.startswith('LD_') for e in env)
            if argv[0].endswith('rpm'):
                path = argv[-1]
                info = w.rpm.get(path)
                if not info:
                    return 1, 'file %s is not owned by any package\n' % path
                pkg, digest = info
                if 'FILEDIGESTALGO' in argv[3]:
                    return 0, '%s\t8\n' % pkg
                return 0, '%s\t%s\t\n' % (path, digest)
            return 0, ''

        def libc_listdir_(p):
            names = r_listdir_(p)
            if names is None:
                return None
            return set(n for n, _, _ in names) - w.hidden_names.get(p, set())

        class FakeK(object):
            mode = 'mock'
            notes = []

            def sc(self, nr, *a):
                return (0, 0)
        for n, f in dict(r_read=r_read_, r_listdir=r_listdir_, r_readlink=r_readlink_, r_mkdir=r_mkdir_,
                         r_rename_noreplace=r_rename_noreplace_, r_rename_replace=r_rename_replace_, r_link=r_link_,
                         r_symlink=r_symlink_, r_chmod=r_chmod_, r_write_new=r_write_new_, r_open=r_open_,
                         r_close=lambda fd: None, r_fsync_path=lambda p: None, r_fsflags=lambda p: None,
                         r_kill=r_kill_, r_pidfd_open=lambda pid: None, r_pidfd_signal=lambda fd, s: 0,
                         r_spawn=r_spawn_, libc_listdir=libc_listdir_, my_pid=lambda: 4000, platform_ok=lambda: True,
                         r_lstat=lambda p: r_stat_(p, False), r_stat=lambda p: r_stat_(p, True)).items():
            setattr(m, n, f)
        m.K = FakeK()
        m.C = m.Ctx()


def run(m, args):
    buf = io.StringIO()
    m.C = m.Ctx()
    with contextlib.redirect_stdout(buf):
        rc = m.main(args)
    return rc, buf.getvalue()


def el9_world(m, name, two_genuine=False, genuine_bytes=None):
    w = World(m, name)
    gen = genuine_bytes or build_elf('libkeyutils.so.1', GENUINE_EXPORTS)
    imp = build_elf('libkeyutils.so.1', IMPLANT_EXPORTS, pad_to=64600)
    libc = build_elf('libc.so.6', ['open', 'open64', 'stat', 'lstat', 'readdir', 'readlink', 'execve', 'execv', 'connect', 'popen'])
    w.write('/etc/os-release', 'PRETTY_NAME="AlmaLinux 9.9 (fake)"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n')
    w.write('/etc/ld.so.conf', 'include ld.so.conf.d/*.conf\n')
    w.write('/etc/ld.so.conf.d/extra.conf', '/opt/extra/lib\n')
    w.write('/etc/ld.so.cache', b'glibc-ld.so.cache1.1\0libkeyutils.so.1\0/lib64/libkeyutils.so.1\0')
    w.write('/usr/lib64/libkeyutils.so.1.10', gen, 0o755)
    if two_genuine:
        w.write('/usr/lib64/libkeyutils.so.1.9', gen, 0o755)
    w.write('/usr/lib64/libkeyutils.so.1.10.2', imp, 0o4755)
    w.link('libkeyutils.so.1.10.2', '/usr/lib64/libkeyutils.so.1')
    w.link('/usr/lib64/libkeyutils.so.1', '/usr/lib64/libkeyutils.so')
    w.write('/usr/lib64/libc.so.6', libc, 0o755)
    w.link('usr/lib64', '/lib64')
    os.makedirs(w.P('/usr/lib'), exist_ok=True)
    os.makedirs(w.P('/root'), exist_ok=True)
    w.write('/usr/bin/rpm', b'#fake', 0o755)
    w.write('/sbin/ldconfig', build_elf('ldconfig', []), 0o755)
    # CageFS skeleton with its own copies
    S = '/usr/share/cagefs-skeleton'
    w.write(S + '/lib64/libkeyutils.so.1.10', gen, 0o755)
    w.write(S + '/lib64/libkeyutils.so.1.10.2', imp, 0o4755)
    w.link('libkeyutils.so.1.10.2', S + '/lib64/libkeyutils.so.1')
    w.write(S + '/lib64/libc.so.6', libc, 0o755)
    w.rpm['/usr/lib64/libkeyutils.so.1.10'] = ('keyutils-libs-1.6.3-1.el9.x86_64', hashlib.sha256(gen).hexdigest())
    w.write('/proc/stat', 'cpu 0\nbtime 1764000000\n')
    w.write('/proc/uptime', '864000.0 0\n')
    w.write('/proc/sys/kernel/hostname', 'fakehost\n')
    w.write('/proc/sys/kernel/osrelease', '5.14.0-fake\n')
    w.write('/proc/net/unix', 'Num       RefCount Protocol Flags    Type St Inode Path\n'
                              '0000000000000000: 00000002 00000000 00010000 0001 01 777 @tmp-AXavD9MZ6M\n'
                              '0000000000000000: 00000002 00000000 00010000 0001 01 778 @event-0YsOG9WSOE\n'
                              '0000000000000000: 00000002 00000000 00010000 0001 01 100 /run/systemd/notify\n')
    IMP = '/usr/lib64/libkeyutils.so.1.10.2'
    LIBC = '/usr/lib64/libc.so.6'
    w.proc(1, 'systemd', ppid=0, exe='/usr/lib/systemd/systemd', cg='/init.scope', maps=[LIBC])
    w.proc(770, 'sshd', exe='/usr/sbin/sshd', cg='/system.slice/sshd.service', maps=[LIBC, IMP])
    w.proc(751, 'rsyslogd', exe='/usr/sbin/rsyslogd', cg='/system.slice/sshd.service', maps=[LIBC, IMP], fds={'3': 'socket:[777]'})
    w.proc(752, 'rsyslogd', ppid=751, sid=751, exe='/usr/sbin/rsyslogd', cg='/system.slice/sshd.service', maps=[LIBC, IMP])
    w.proc(980, 'auditd', exe='/usr/sbin/auditd', cg='/system.slice/sshd.service', maps=[LIBC], fds={'3': 'socket:[778]'})
    w.proc(900, 'httpd', exe='/usr/sbin/httpd', cg='/system.slice/httpd.service', maps=[LIBC, IMP])
    w.proc(901, 'qemu-kvm', exe='/usr/libexec/qemu-kvm', cg='/machine.slice/machine-qemu\\x2d1\\x2dkvm-test1.scope/libvirt/emulator',
           maps=[LIBC, IMP], cmd=['/usr/libexec/qemu-kvm', '-name', 'guest=kvm-test1,debug-threads=on'])
    w.proc(950, 'lsphp', ppid=900, uid=1034, exe='/usr/local/bin/lsphp', cg='/system.slice/lshttpd.service',
           maps=[S + '/lib64/libc.so.6', S + '/lib64/libkeyutils.so.1.10.2'], mnt='mnt:[4026532999]', root=S)
    # make the cage mapping show the in-namespace path
    maps = open(w.P('/proc/950/maps')).read().replace(S + '/lib64/', '/lib64/')
    open(w.P('/proc/950/maps'), 'w').write(maps)
    w.proc(960, 'screen', ppid=1, sid=960, exe='/usr/bin/screen', cg='/user.slice/user-0.slice/session-7.scope',
           maps=[LIBC], env=b'LD_PRELOAD=libkeyutils.so.1\0TERM=xterm\0')
    w.proc(3990, 'sshd-session', ppid=1, sid=3990, exe='/usr/libexec/openssh/sshd-session', cg='/user.slice/user-0.slice/session-5.scope',
           maps=[LIBC, IMP])
    w.proc(3995, 'bash', ppid=3990, sid=3995, exe='/usr/bin/bash', cg='/user.slice/user-0.slice/session-5.scope', maps=[LIBC, IMP],
           env=b'TERM=xterm\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0HOME=/root\0')
    w.proc(4000, 'python3', ppid=3995, sid=3995, exe='/usr/bin/python3.9', cg='/user.slice/user-0.slice/session-5.scope',
           maps=[LIBC, IMP])
    w.write('/proc/4000/mountinfo', '22 1 fd:01 / / rw,relatime shared:1 - xfs /dev/vda1 rw\n')
    w.hidden_names = {'/usr/lib64': {'libkeyutils.so.1.10.2'}, '/proc': {'751', '752'}}
    w.install()
    return w


def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        check.failed += 1
check.failed = 0


def test_elf(m):
    print('--- ELF parser on the real samples (bytes read only)')
    for p in SAMPLES:
        if not os.path.exists(p):
            print('skip (missing) %s' % p)
            continue
        with open(p, 'rb') as f:
            data = f.read()
        info = m.elf_info(data)
        print('  %s: ok=%s soname=%s interp=%s shnum=%s nsyms=%s exports=%d hooked=%d prelinked=%s verdict=%s' % (
            os.path.basename(p)[:44], info.get('ok'), info.get('soname'), info.get('interp'), info.get('shnum'), info.get('nsyms'),
            len(info.get('exports') or ()), len(info.get('hooked') or ()), info.get('prelinked'), m.interposer_verdict(info)))
        if 'libkeyutils' in p:
            check(len(info['hooked']) == 36 and info['soname'] == 'libkeyutils.so.1' and m.interposer_verdict(info) == 'implant',
                  'sample %s classified as implant with 36 hooked exports' % os.path.basename(p)[:40])
            missing = sorted(m.HOOKED - set(info['exports']))
            check(not missing, 'all HOOKED names exported (missing: %s)' % missing)
        else:
            check(m.interposer_verdict(info) is None and info.get('interp'), 'bpfilter_umh is not flagged')
    g = m.elf_info(build_elf('libkeyutils.so.1', GENUINE_EXPORTS))
    check(g['ok'] and not g['hooked'] and g['soname'] == 'libkeyutils.so.1', 'synthetic genuine parses clean')


def test_trampoline(m):
    print('--- trampoline disassembly')
    code = m.TRAMPOLINE
    shstr = b'\0.text\0.shstrtab\0'
    text_off = 64
    shstr_off = text_off + len(code)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    eh = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8 + struct.pack('<HHIQQQIHHHHHH', 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 2)
    sh = b'\0' * 64
    sh += struct.pack('<IIQQQQIIQQ', 1, 1, 6, 0, text_off, len(code), 0, 0, 16, 0)
    sh += struct.pack('<IIQQQQIIQQ', 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    blob = eh + code + shstr
    blob += b'\0' * (shoff - len(blob)) + sh
    obj = os.path.join(T, 'tramp.o')
    with open(obj, 'wb') as f:
        f.write(blob)
    objdump = subprocess.run(['xcrun', '-f', 'llvm-objdump'], capture_output=True, text=True).stdout.strip()
    r = subprocess.run([objdump, '-d', '--no-show-raw-insn', '-M', 'intel', obj], capture_output=True, text=True)
    lines = [l.strip() for l in r.stdout.splitlines() if re.match(r'^\s*[0-9a-f]+:\s', l)]
    print('\n'.join('  ' + l for l in lines))
    want = ['endbr64', 'mov rax, rdi', 'mov rdi, rsi', 'mov rsi, rdx', 'mov rdx, rcx', 'mov r10, r8', 'mov r8, r9',
            'mov r9, qword ptr [rsp + 0x8]', 'syscall', 'ret']
    got = [' '.join(l.split('\t', 1)[1].split()) for l in lines]
    check(got == want, 'trampoline decodes to the intended 10 instructions')


def test_flow(m):
    print('--- end-to-end on a fake EL9/CloudLinux host (mock syscalls)')
    w = el9_world(m, 'el9')
    rc, o = run(m, ['--watch', '0'])
    check(rc == 1, 'dry run exit 1 (work to do), got %s' % rc)
    check('PLAN re-point /usr/lib64/libkeyutils.so.1: libkeyutils.so.1.10.2 -> libkeyutils.so.1.10' in o, 'host relink planned')
    check('PLAN re-point /usr/share/cagefs-skeleton/lib64/libkeyutils.so.1' in o, 'CageFS skeleton relink planned')
    check('VERIFIED' in o and 'sha256 digest of keyutils-libs' in o, 'genuine verified against rpm digest')
    check('HIDDEN-from-libc' in o, 'hidden implant reported')
    check('REFUSALS' not in o, 'no refusals')
    check(not os.path.exists(w.P('/root/q1')), 'dry run wrote nothing')
    check(all('I=1' in e for _, e in w.spawned), 'rpm spawned with clean env + I=1')
    if check.failed:
        print(o)
    rc, o = run(m, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/q1'])
    print('\n'.join('    | ' + l for l in o.splitlines()[:400]))
    check(os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10', 'host link now -> genuine')
    check(os.readlink(w.P('/usr/share/cagefs-skeleton/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10', 'skeleton link now -> genuine')
    q = w.P('/root/q1/quarantine')
    qs = sorted(os.listdir(q))
    print('    quarantine: %s' % qs)
    imp_q = [x for x in qs if x.startswith('ino') and x.endswith('.10.2')]
    check(len(imp_q) == 2, 'two implants quarantined')
    check(all((os.lstat(os.path.join(q, x)).st_mode & 0o7777) == 0 for x in imp_q), 'quarantined implants are mode 000')
    check(not os.path.exists(w.P('/usr/lib64/libkeyutils.so.1.10.2')), 'implant gone from lib dir')
    old = [x for x in qs if 'old-symlink' in x]
    check(len(old) == 2 and all(os.readlink(os.path.join(q, x)) == 'libkeyutils.so.1.10.2' for x in old), 'old symlinks preserved')
    check(os.path.exists(w.P('/root/q1/files/usr__lib64__libkeyutils.so.1.10.2.bin')), 'implant bytes copied as evidence')
    check(os.path.exists(w.P('/root/q1/procs/751-rsyslogd/maps')), 'helper /proc evidence captured')
    killed = sorted(p for p, s in w.kills)
    check(killed == [751, 752, 980], 'killed exactly helper, its child and the @event owner: %s' % killed)
    check(any(a[0][0] == '/sbin/ldconfig' for a in w.spawned), 'static ldconfig run via raw exec')
    check('Post-fix file check: CLEAN' in o, 'post-fix file check clean')
    check(rc == 1, 'apply exit 1 (processes still map the implant), got %s' % rc)
    for pid in (770, 900, 950, 3990, 3995):
        check(' %d ppid' % pid in o or '%7d ppid' % pid in o, 'pid %d listed as still mapping' % pid)
    check('kvm-test1' in o, 'VM listed by name')
    check('sshd -t && systemctl restart sshd.service' in o, 'sshd restart advised')
    check('/scripts/restartsrv_httpd' in o, 'httpd full restart advised')
    check('loginctl terminate-session 5' in o, 'own session listed')
    check('LD_PRELOAD carriers' in o and 'screen' in o, 'screen carrier listed')
    rep = [x for x in os.listdir(w.P('/root/q1')) if x.startswith('report-')]
    check(len(rep) == 1, 'report written into qdir')
    # second apply is idempotent
    rc2, o2 = run(m, ['--apply', '--watch', '0', '--qdir', '/root/q1'])
    check('Nothing to fix on disk' in o2, 'second --apply finds nothing to fix')
    # whoami: our chain still maps the (now quarantined) implant
    rc, o = run(m, ['--whoami'])
    check(rc == 1 and 'SUSPICIOUS' in o, 'whoami flags the old session')
    # simulate the restarts: every process now maps the genuine library
    GEN = '/usr/lib64/libkeyutils.so.1.10'
    for pid in (770, 900, 901, 3990, 3995, 4000):
        cg = open(w.P('/proc/%d/cgroup' % pid)).read()[3:].strip()
        comm = open(w.P('/proc/%d/comm' % pid)).read().strip()
        exe = os.readlink(w.P('/proc/%d/exe' % pid))
        shutil.rmtree(w.P('/proc/%d' % pid))
        w.proc(pid, comm, ppid={3995: 3990, 4000: 3995}.get(pid, 1), exe=exe, cg=cg, maps=['/usr/lib64/libc.so.6', GEN])
    w.write('/proc/4000/mountinfo', '22 1 fd:01 / / rw,relatime shared:1 - xfs /dev/vda1 rw\n')
    shutil.rmtree(w.P('/proc/950'))
    shutil.rmtree(w.P('/proc/960'))
    w.hidden_names = {}
    rc, o = run(m, ['--verify', '--qdir', '/root/q1'])
    print('\n'.join('    | ' + l for l in o.splitlines()[-6:]))
    check(rc == 0 and 'RESULT: clean' in o, 'verify clean after restarts (rc %s)' % rc)
    rc, o = run(m, ['--whoami'])
    check(rc == 0, 'whoami clean in the new session')


def test_refusals(m):
    print('--- refusals')
    w = el9_world(m, 'two')
    w.write('/usr/lib64/libkeyutils.so.1.9', build_elf('libkeyutils.so.1', GENUINE_EXPORTS), 0o755)
    rc, o = run(m, ['--apply', '--qdir', '/root/q2'])
    check(rc == 2 and 'several genuine candidates' in o and not os.path.exists(w.P('/root/q2')), 'two genuine candidates -> refused, no writes')
    # tampered genuine (rpm digest mismatch), then cure with an official replacement
    w = el9_world(m, 'tampered', genuine_bytes=build_elf('libkeyutils.so.1', GENUINE_EXPORTS + ['keyctl_x']))
    official = build_elf('libkeyutils.so.1', GENUINE_EXPORTS)
    w.rpm['/usr/lib64/libkeyutils.so.1.10'] = ('keyutils-libs-1.6.3-1.el9.x86_64', hashlib.sha256(official).hexdigest())
    rc, o = run(m, [])
    check(rc == 2 and 'digest differs from package' in o, 'tampered genuine -> refused')
    src = w.write('/root/official/libkeyutils.so.1.10', official, 0o644)
    sha = hashlib.sha256(official).hexdigest()
    rc, o = run(m, ['--apply', '--watch', '0', '--qdir', '/root/q3', '--replace-genuine',
                    'libkeyutils.so.1.10=/root/official/libkeyutils.so.1.10:' + sha])
    check(open(w.P('/usr/lib64/libkeyutils.so.1.10'), 'rb').read() == official, 'official copy installed')
    kept = [x for x in os.listdir(w.P('/root/q3/quarantine')) if 'replaced-genuine' in x]
    check(len(kept) == 2, 'old genuine inodes (host + skeleton) kept in quarantine: %s' % kept)
    check('Post-fix file check: CLEAN' in o, 'post-fix clean after replacement')
    if check.failed:
        print(o)
    # ld.so.preload present
    w = el9_world(m, 'preload')
    w.write('/etc/ld.so.preload', '/lib64/libx.so\n')
    rc, o = run(m, ['--apply', '--qdir', '/root/q4'])
    check(rc == 2 and 'ld.so.preload exists' in o, 'ld.so.preload -> refused')
    # extra hard link of the implant outside library dirs
    w = el9_world(m, 'hardlink')
    os.link(w.P('/usr/lib64/libkeyutils.so.1.10.2'), w.P('/root/.hidden-copy'))
    rc, o = run(m, ['--hunt-links'])
    check(rc == 2 and '/root/.hidden-copy' in o, 'extra hard link found by --hunt-links and refused')


if __name__ == '__main__' and not os.path.exists(TOOL):
    sys.exit('helper module: run test_live_cure_v2.py (the v1 tool ebury_live_cure.py is not shipped)')
if __name__ == '__main__':
    os.makedirs(T, exist_ok=True)
    m = load()
    test_elf(m)
    test_trampoline(m)
    m = load()
    test_flow(m)
    m = load()
    test_refusals(m)
    print('FAILED: %d' % check.failed if check.failed else 'ALL PASSED')
    shutil.rmtree(T)
