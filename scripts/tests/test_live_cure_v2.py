# Offline test of ebury_live_cure_v2.py on macOS (mock raw-syscall layer over a fake root, as in test_live_cure.py).
# Nothing here contacts any host. The Ebury samples are only READ (bytes handed to the ELF parser), never executed.
import base64, contextlib, errno, hashlib, importlib.util, io, json, os, random, re, shutil, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_live_cure as v1  # noqa: E402  (our own harness: World, build_elf, samples list)

TOOL = os.path.join(os.path.dirname(HERE), 'ebury_live_cure_v2.py')
T = os.path.join(HERE, '_t2')
v1.T = T
GEN = v1.build_elf('libkeyutils.so.1', v1.GENUINE_EXPORTS)
GEN_SHA = hashlib.sha256(GEN).hexdigest()
EXP = ['--expect-sha256', 'libkeyutils.so.1.10=' + GEN_SHA]


def load():
    spec = importlib.util.spec_from_file_location('elc2', TOOL)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


BaseWorld = v1.World


class W2(BaseWorld):
    def install(self):
        BaseWorld.install(self)
        m, w = self.m, self
        w.sigs, w.spawn_override = [], {}
        o_read, o_kill, o_spawn, o_lstat, o_stat = m.r_read, m.r_kill, m.r_spawn, m.r_lstat, m.r_stat
        w.fail_write = None

        def fix(st):
            if st is not None:
                st.setdefault('atime_ns', 0)
                st.setdefault('mtime_ns', 0)
            return st
        m.r_lstat = lambda p: fix(o_lstat(p))
        m.r_stat = lambda p: fix(o_stat(p))
        m.r_read = lambda p, limit=1 << 26, follow=True, noatime=True: o_read(p, limit, follow)

        def kill_(pid, sig):
            w.sigs.append((pid, sig))
            if sig in (m.SIGSTOP, m.SIGCONT):
                return 0
            return o_kill(pid, sig)
        m.r_kill = kill_

        def spawn_(argv, env, timeout=120):
            for k, v in w.spawn_override.items():
                if argv[0].endswith(k):
                    w.spawned.append((list(argv), list(env)))
                    return v
            if argv[0].endswith('sshd'):
                w.spawned.append((list(argv), list(env)))
                return 0, ''
            return o_spawn(argv, env, timeout)
        m.r_spawn = spawn_
        o_open = m.r_open

        def open_(p, flags, mode=0, noatime=False):
            if p.endswith('/mem'):
                return 77
            return o_open(p, flags, mode)
        m.r_open = open_
        m.r_pread = lambda fd, size, off: b'\xcc' * min(size, 4096)
        m.r_statfs = lambda p: dict(bavail_bytes=50 << 30, total_bytes=100 << 30)
        m.r_statx_btime = lambda p: None
        m.r_read_part = lambda p, cap, where='tail': (None, None)
        o_wn = m.r_write_new

        def write_new_(p, data, mode=0o400):
            if w.fail_write and w.fail_write in p:
                raise m.RawError('write', errno.ENOSPC, p)
            return o_wn(p, data, mode)
        m.r_write_new = write_new_
        w.reg_reads = []

        def read_reg_(p, limit=1 << 20, follow=False):
            # 2.0.6 r_read_reg: O_NONBLOCK|O_NOFOLLOW + fstat; only a regular file is ever opened (never a FIFO here)
            w.reg_reads.append(p)
            rp = w.resolve(p, follow)
            try:
                if rp is None or (os.lstat(rp).st_mode & 0o170000) != 0o100000:
                    return None
                with open(rp, 'rb') as f:
                    return f.read(limit)
            except OSError:
                return None
        m.r_read_reg = read_reg_


def make(m, name):
    # build the v1 EL9/CloudLinux world, then re-install with the v2 mocks
    orig = v1.World
    v1.World = W2
    try:
        w = v1.el9_world(m, name)
    finally:
        v1.World = orig
    # an anonymous RWX + heap region for the helper, so the memory capture has something to dump
    with open(w.P('/proc/751/maps'), 'a') as f:
        f.write('7fff00000000-7fff00002000 rwxp 00000000 00:00 0 \n7fff10000000-7fff10004000 rw-p 00000000 00:00 0                          [heap]\n')
    return w


def run(m, args):
    buf = io.StringIO()
    m.C = m.Ctx()
    with contextlib.redirect_stdout(buf):
        rc = m.main(args)
    return rc, buf.getvalue()


check = v1.check


def test_hash(m):
    print('--- pure-python SHA-256 / MD5 against hashlib')
    rnd = random.Random(7)
    ok = True
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 65537):
        d = bytes(rnd.getrandbits(8) for _ in range(n))
        ok &= m._sha256_py(d) == hashlib.sha256(d).digest() and m._md5_py(d) == hashlib.md5(d).digest()
    for p in v1.SAMPLES[:1]:
        if os.path.exists(p):
            d = open(p, 'rb').read()
            ok &= m._sha256_py(d) == hashlib.sha256(d).digest()
    check(ok, 'pure-python digests equal hashlib on 11 lengths and a real sample')


def test_flow(m):
    print('--- v2 end-to-end on a fake EL9/CloudLinux host')
    w = make(m, 'flow')
    rc, o = run(m, ['--watch', '0'])
    check(rc == 2 and 'VERIFIED-WEAK' in o and '--expect-sha256' in o and 'RESULT: REFUSED' in o,
          'dry run without an off-host anchor: genuine weak -> refused (rc %s)' % rc)
    rc, o = run(m, ['--watch', '0'] + EXP)
    check(rc == 2 and 'VERIFIED-STRONG' in o and 'RESULT: SUSPICIOUS' in o, 'dry run with --expect: strong, suspicious (rc %s)' % rc)
    check('751:1000' in o and 'helper ' in o and 'AUTO' in o, 'KILL PLAN lists helper 751 as AUTO')
    check('752:1000' in o and 'helper-child' in o, 'KILL PLAN lists child 752 as helper-child')
    check('980:1000' in o and ' dud ' in o and 'TERM' in o, 'KILL PLAN lists auditd 980 as dud / manual / TERM')
    check('!! MAPPED pid=900' in o, 'greppable MAPPED line for httpd')
    check(not os.path.exists(w.P('/root/q1')), 'dry run wrote nothing')
    if check.failed:
        print(o)
    rc, o = run(m, ['--apply', '--kill-helpers', '--kill-only', '751:1,752:1000', '--watch', '0', '--qdir', '/root/q0'] + EXP)
    check(rc == 2 and 'not kill candidates' in o and not os.path.exists(w.P('/root/q0')) and
          os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2', 'bad --kill-only token -> refused before any change')
    rc, o = run(m, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/q1'] + EXP)
    print('\n'.join('    | ' + l for l in o.splitlines()[:60]))
    check(os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10', 'host link now -> genuine')
    check(os.readlink(w.P('/usr/share/cagefs-skeleton/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10', 'skeleton link -> genuine')
    qs = sorted(os.listdir(w.P('/root/q1/quarantine')))
    imp_q = [x for x in qs if x.startswith('ino') and x.endswith('.10.2')]
    check(len(imp_q) == 2 and all((os.lstat(w.P('/root/q1/quarantine/' + x)).st_mode & 0o7777) == 0 for x in imp_q),
          'two implants quarantined at mode 000')
    kills = sorted(p for p, s in w.sigs if s == m.SIGKILL)
    stops = sorted(p for p, s in w.sigs if s == m.SIGSTOP)
    check(kills == [751, 752] and stops == [751, 752], 'auto set only: SIGSTOP then SIGKILL 751+752 (kills %s stops %s)' % (kills, stops))
    check(not [1 for p, s in w.sigs if p == 980], 'dud auditd 980 untouched without --kill-only')
    mem = w.P('/root/q1/prekill/procs/751-rsyslogd/mem')
    check(os.path.isdir(mem) and len(os.listdir(mem)) >= 2, 'helper memory (anon rwx + heap) captured before the kill')
    check(os.path.exists(w.P('/root/q1/files/usr__lib64__libkeyutils.so.1.10.2.bin')), 'implant bytes copied as evidence')
    mf = [x for x in os.listdir(w.P('/root/q1')) if x.startswith('MANIFEST-')]
    man = open(w.P('/root/q1/' + mf[0])).read() if mf else ''
    check('report-' in man and 'state-before-' in man and 'UNDO-' in man, 'MANIFEST covers report, state-before and UNDO')
    check('MANIFEST /root/q1/MANIFEST-' in o and 'sha256' in o, 'manifest sha256 printed for off-host custody')
    check(any(x.startswith('UNDO-') for x in os.listdir(w.P('/root/q1'))), 'UNDO notes written')
    check('@event-0YsOG9WSOE' in o and 'RESULT: SUSPICIOUS' in o, 'dud socket still alive -> SUSPICIOUS')
    check('no terminate command' in o or 'loginctl terminate-session 5' in o, 'session list printed')
    rc, o = run(m, ['--kill-helpers', '--kill-only', '980:1000', '--watch', '0', '--qdir', '/root/q1'] + EXP)
    check((980, m.SIGTERM) in w.sigs and (980, m.SIGSTOP) not in w.sigs, 'explicit dud kill uses SIGTERM, no SIGSTOP')
    rc, o = run(m, ['--whoami'] + EXP)
    check(rc == 2 and 'SUSPICIOUS' in o, 'whoami flags the old session')
    # simulate restarts + step 11 trusted file
    G = '/usr/lib64/libkeyutils.so.1.10'
    for pid in (770, 900, 901, 3990, 3995, 4000):
        cg = open(w.P('/proc/%d/cgroup' % pid)).read()[3:].strip()
        comm = open(w.P('/proc/%d/comm' % pid)).read().strip()
        exe = os.readlink(w.P('/proc/%d/exe' % pid))
        shutil.rmtree(w.P('/proc/%d' % pid))
        w.proc(pid, comm, ppid={3995: 3990, 4000: 3995}.get(pid, 1), exe=exe, cg=cg, maps=['/usr/lib64/libc.so.6', G])
    w.write('/proc/4000/mountinfo', '22 1 fd:01 / / rw,relatime shared:1 - xfs /dev/vda1 rw\n')
    shutil.rmtree(w.P('/proc/950'))
    shutil.rmtree(w.P('/proc/960'))
    w.hidden_names = {}
    w.write('/etc/ebury-check/trusted-sha256', '%s libkeyutils.so.1.10 official el9 package extracted off-host\n' % GEN_SHA)
    rc, o = run(m, ['--verify'])
    print('\n'.join('    | ' + l for l in o.splitlines()[-4:]))
    check(rc == 0 and 'RESULT: clean' in o, 'verify clean after restarts with the trusted file (rc %s)' % rc)
    rc, o = run(m, ['--whoami'])
    check(rc == 0, 'whoami clean in the new session')
    # baseline: one infected httpd left
    shutil.rmtree(w.P('/proc/900'))
    w.proc(900, 'httpd', exe='/usr/sbin/httpd', cg='/system.slice/httpd.service', maps=['/usr/lib64/libc.so.6', '/root/q1/quarantine/' + imp_q[0]])
    rc, o = run(m, ['--verify'])
    check(rc == 2 and '!! MAPPED pid=900' in o, 'residual mapper without baseline -> SUSPICIOUS')
    rc, o = run(m, ['--verify', '--write-baseline', '/root/base.json'])
    rc, o = run(m, ['--verify', '--baseline', '/root/base.json'])
    check(rc == 1 and 'RESULT: RESIDUAL' in o, 'with the baseline -> RESIDUAL rc 1 (rc %s)' % rc)
    w.proc(906, 'httpd', ppid=900, exe='/usr/sbin/httpd', cg='/system.slice/httpd.service', start=2000,
           maps=['/usr/lib64/libc.so.6', '/root/q1/quarantine/' + imp_q[0]])
    rc, o = run(m, ['--verify', '--baseline', '/root/base.json'])
    check(rc == 1, 'a fork of a baselined mapper is covered (rc %s)' % rc)
    w.proc(907, 'crond', ppid=1, exe='/usr/sbin/crond', cg='/system.slice/crond.service', start=3000,
           maps=['/usr/lib64/libc.so.6', '/root/q1/quarantine/' + imp_q[0]])
    rc, o = run(m, ['--verify', '--baseline', '/root/base.json'])
    check(rc == 2 and '!! MAPPED pid=907' in o, 'a NEW unrelated mapper -> SUSPICIOUS (rc %s)' % rc)
    shutil.rmtree(w.P('/proc/907'))
    w.write('/etc/ebury-check/unexplained', 'node-a first-wave component not identified\n')
    rc, o = run(m, ['--verify', '--baseline', '/root/base.json'])
    check(rc == 2 and 'UNEXPLAINED' in o, 'unexplained marker -> SUSPICIOUS')


def test_more(m):
    print('--- v2 refusals and special cases')
    w = make(m, 'evfail')
    w.fail_write = '/files/'
    rc, o = run(m, ['--apply', '--watch', '0', '--qdir', '/root/qe'] + EXP)
    check(rc == 3 and 'BEFORE ANY CHANGE' in o and os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2',
          'evidence write failure -> stopped before any change (rc %s)' % rc)
    w = make(m, 'ldc')
    w.proc(5555, 'ldconfig', exe='/sbin/ldconfig', cg='/system.slice/upcp.service')
    rc, o = run(m, ['--apply', '--qdir', '/root/ql'] + EXP)
    check(rc == 2 and 'ldconfig running' in o, 'running ldconfig -> refused')
    w = make(m, 'smoke')
    w.write('/usr/bin/keyctl', b'#fake', 0o755)
    w.spawn_override['keyctl'] = (127, 'keyctl: error while loading shared libraries: libkeyutils.so.1: cannot open shared object file')
    rc, o = run(m, ['--apply', '--watch', '0', '--qdir', '/root/qs'] + EXP)
    check(rc == 3 and os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2' and
          os.path.exists(w.P('/usr/lib64/libkeyutils.so.1.10.2')), 'smoke-test loader error -> previous link restored, implant not moved')
    w = make(m, 'audit')
    w.write('/sbin/auditctl', b'#fake', 0o755)
    w.spawn_override['auditctl'] = (0, 'enabled 1\nfailure 2\npid 980\nrate_limit 0\n')
    rc, o = run(m, ['--watch', '0'] + EXP)
    check('registered audit daemon with failure=2' in o, 'registered auditd with failure=2 is protected')
    w = make(m, 'backdoor')
    w.proc(7001, 'sshd', ppid=770, exe='/usr/sbin/sshd', cg='/system.slice/sshd.service', start=1000)
    w.proc(7002, 'sh', ppid=7001, exe='/usr/bin/bash', cg='/system.slice/sshd.service', start=1001,
           env=b'HISTFILE=/dev/null\0PATH=/bin\0')
    w.proc(970, 'qemu-kvm', ppid=1, sid=960, exe='/usr/libexec/qemu-kvm', cg='/user.slice/user-0.slice/session-7.scope', maps=['/usr/lib64/libc.so.6'])
    rc, o = run(m, ['--watch', '0'] + EXP)
    check('BACKDOOR-CANDIDATE pid 7001' in o and '7001:1000' in o and 'ssh-backdoor-candidate' in o, 'backdoor session in sshd.service found')
    check('DO NOT terminate: contains qemu' in o and 'session-7.scope' in o, 'unflagged qemu in a session blocks the terminate command')
    w = make(m, 'ct')
    imp = v1.build_elf('libkeyutils.so.1', v1.IMPLANT_EXPORTS, pad_to=64600)
    w.write('/srv/ct1/usr/lib64/libkeyutils.so.1.9', GEN, 0o755)
    w.write('/srv/ct1/usr/lib64/libkeyutils.so.1.9.2', imp, 0o4755)
    w.link('libkeyutils.so.1.9.2', '/srv/ct1/usr/lib64/libkeyutils.so.1')
    w.proc(8000, 'systemd', ppid=1, exe='/usr/lib/systemd/systemd', cg='/lxc.payload.ct1/init.scope', mnt='mnt:[4026533111]',
           root='/srv/ct1', env=b'LD_PRELOAD=libkeyutils.so.1\0')
    rc, o = run(m, ['--watch', '0'] + EXP)
    check('implant copy inside this namespace' in o and 'libkeyutils.so.1.9.2' in o, 'container rootfs implant found via /proc/PID/root')
    w = make(m, 'replaced')
    bad = v1.build_elf('libkeyutils.so.1', v1.GENUINE_EXPORTS + ['keyctl_x'])
    with open(w.P('/usr/lib64/libkeyutils.so.1.10'), 'wb') as f:
        f.write(bad)
    with open(w.P('/usr/share/cagefs-skeleton/lib64/libkeyutils.so.1.10'), 'wb') as f:
        f.write(bad)
    src = w.write('/root/official/libkeyutils.so.1.10', GEN, 0o644)
    rc, o = run(m, ['--watch', '0'])
    check(rc == 2 and 'digest differs from package' in o, 'tampered genuine -> refused')
    st_old = os.stat(w.P('/usr/lib64/libkeyutils.so.1.10'))
    rc, o = run(m, ['--apply', '--watch', '0', '--qdir', '/root/q3', '--replace-genuine',
                    'libkeyutils.so.1.10=/root/official/libkeyutils.so.1.10:' + GEN_SHA])
    check(open(w.P('/usr/lib64/libkeyutils.so.1.10'), 'rb').read() == GEN and 'Post-fix file check: CLEAN' in o, 'official copy installed')
    kept = [x for x in os.listdir(w.P('/root/q3/quarantine')) if 'replaced-genuine' in x]
    check(len(kept) == 2, 'old genuine inodes kept: %s' % kept)
    # a dovecot that still maps the replaced (distrusted) inode, shown as (deleted)
    host_kept = [x for x in kept if x.startswith('usr__lib64')][0]
    w.proc(1200, 'dovecot', exe='/usr/sbin/dovecot', cg='/system.slice/dovecot.service', maps=['/usr/lib64/libc.so.6'])
    dev = '%x:%x' % m.dev_mm(st_old.st_dev)
    with open(w.P('/proc/1200/maps'), 'a') as f:
        f.write('7f1000000000-7f1000001000 r-xp 00000000 %s %d                      /usr/lib64/libkeyutils.so.1.10 (deleted)\n'
                % (dev, st_old.st_ino))
    w.link('/root/q3/quarantine/' + host_kept, '/proc/1200/map_files/7f1000000000-7f1000001000')
    rc, o = run(m, ['--verify', '--qdir', '/root/q3', '--expect-sha256', 'libkeyutils.so.1.10=' + GEN_SHA])
    check(rc == 2 and 'MAPPED pid=1200' in o and 'distrusted' in o, 'mapper of the replaced genuine inode is reported (rc %s)' % rc)
    rc, o = run(m, ['--verify', '--expect-sha256', 'libkeyutils.so.1.10=' + GEN_SHA])
    check(rc == 2 and 'MAPPED pid=1200' in o and 'not a verified genuine' in o, 'same mapper caught by hash even without the quarantine')


def test_purepython_mode(m):
    print('--- CentOS 7 mode: hashlib unsafe -> pure python until the link is genuine')
    w = make(m, 'pp')
    m.hashlib_pulls_keyutils = lambda: True
    rc, o = run(m, ['--watch', '0'] + EXP)
    check('pure-python' in o and 'VERIFIED-STRONG' in o, 'dry run hashes with pure python and still verifies the genuine')
    rc, o = run(m, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qp'] + EXP)
    check('Post-fix file check: CLEAN' in o and 'hashlib enabled' in o, 'after the relink hashlib is enabled')


# ------------------------------------------------------------ 29.11.2026: pre-auth skip, NUL padding, listener, init helper
BTIME = 1764000000                                 # btime of el9_world (/proc/stat); hz 100
CG_SSH = '/system.slice/sshd.service'
PAD = b'\0' * 457                                  # OpenSSH setproctitle() padding as seen on an Ubuntu 24.04 host
LIBC = ['/usr/lib64/libc.so.6']
IMP = '/usr/lib64/libkeyutils.so.1.10.2'
TCP_HDR = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'


def _st(age):
    return int((time.time() - BTIME - age) * 100)          # starttime (jiffies) of a process <age> seconds old


def _sp(w, pid, title, age, ppid=770, uid=0, exe='/usr/sbin/sshd', comm=None, env=PAD, cg=CG_SSH, fds=None):
    w.proc(pid, comm or exe.rsplit('/', 1)[-1], ppid=ppid, uid=uid, exe=exe, cg=cg, start=_st(age), cmd=[title], env=env,
           maps=LIBC, fds=fds)


def _case(name, build, cfg=None, args=('--watch', '0'), hook=None):
    m = load()
    w = make(m, name)
    if cfg:
        w.write('/etc/ssh/sshd_config', cfg)
    build(w)
    if hook:
        hook(m, w)
    rc, o = run(m, list(args) + ['--report', '/root/r.json'] + EXP)
    rep = json.load(open(w.P('/root/r.json')))
    return dict((r['pid'], r) for r in rep['state']['residents']), o, rc


def _weak(r, pid, text):
    return bool(r.get(pid)) and any(text in x for x in r[pid]['weak'])


def test_ssh_residents(m):
    print('--- ssh-unit residents: pre-auth skip, setproctitle NUL padding, listener (29.11.2026)')

    def bots(w):                                   # every genuine pre-auth shape seen or expected on the fleet
        _sp(w, 7101, 'sshd: [accepted]', 22)                                 # bot pair seen on an Ubuntu 24.04 host
        _sp(w, 7102, 'sshd: [net]', 20, ppid=7101, uid=109)
        _sp(w, 7111, 'sshd: root [priv]', 0)                                 # user name known
        _sp(w, 7112, 'sshd: root [net]', 0, ppid=7111, uid=109)
        _sp(w, 7121, 'sshd: root [priv]', 30)                                # PAM keyboard-interactive triple
        _sp(w, 7122, 'sshd: root [net]', 29, ppid=7121, uid=74)
        _sp(w, 7123, 'sshd: root [priv]', 5, ppid=7121)
        SS, SA = '/usr/libexec/openssh/sshd-session', '/usr/libexec/openssh/sshd-auth'
        _sp(w, 7131, 'sshd-session: unknown [priv]', 10, exe=SS)          # OpenSSH 10 sshd-session + sshd-auth
        _sp(w, 7132, 'sshd-auth: unknown [net]', 9, ppid=7131, uid=74, exe=SA)
        _sp(w, 7141, '/usr/sbin/sshd -D -R', 0)                              # just re-exec'd
        _sp(w, 7142, 'sshd: [rexeced]', 0)
        _sp(w, 7143, 'sshd: [accepted]', 1)                                  # [net] not forked yet
        _sp(w, 7144, '/usr/sbin/sshd', 0)                                    # listener fork before exec (same title)
        _sp(w, 7151, 'sshd: [accepted]', 125)                                # LoginGraceTime 120 + scan slack
        _sp(w, 7152, 'sshd: [net]', 124, ppid=7151, uid=109)
        _sp(w, 7161, 'sshd: [accepted]', 40, ppid=1)                         # orphaned by an sshd restart, still pre-auth
        _sp(w, 7162, 'sshd: [net]', 39, ppid=7161, uid=109)
        _sp(w, 7171, '/usr/sbin/sshd -t', 1, ppid=1)                         # ExecReload/ExecStartPre 'sshd -t'
    r, o, rc = _case('pa-bots', bots)
    check(r == {} and '!! ssh-unit resident' not in o, 'genuine pre-auth pairs/leaves (bots, kbdint, sshd-auth, rexec, '
          'orphaned pre-auth, sshd -t) are not residents (%s)' % sorted(r))
    check('LD_PRELOAD scrubbed' not in o, 'no "LD_PRELOAD scrubbed" text for setproctitle-padded pre-auth sshd processes')

    def old_pair(w):
        _sp(w, 7201, 'sshd: [accepted]', 900)
        _sp(w, 7202, 'sshd: [net]', 899, ppid=7201, uid=109)
        _sp(w, 7211, '/usr/sbin/sshd -D -R', 900, env=b'A=1\0' + PAD + b'B=2\0')           # argv NOT rewritten
        _sp(w, 7221, 'sshd: root@notty', 900, exe='/usr/bin/perl', comm='sshd', env=b'A=1\0' + PAD + b'B=2\0')
        w.proc(7222, 'cat', ppid=7221, exe='/usr/bin/cat', cg=CG_SSH, start=_st(899), maps=LIBC)
    r, o, rc = _case('pa-nul', old_pair)
    check(7201 in r and _weak(r, 7201, 'pre-auth title') and not [x for x in r[7201]['weak'] if 'NUL run' in x],
          'old pre-auth pair: resident flagged for its age, setproctitle NUL padding not a "scrubbed" marker')
    check(_weak(r, 7211, 'bytes in the environment of pid 7211 (LD_PRELOAD scrubbed'), 'NUL run still counts for an sshd whose argv was not rewritten')
    check(_weak(r, 7221, 'bytes in the environment of pid 7221 (LD_PRELOAD scrubbed'), 'NUL run still counts for a non-sshd exe faking comm and title')

    def shells(w):
        _sp(w, 7301, 'sshd: root@pts/0', 30)                                 # young root shell session in sshd.service
        w.proc(7302, 'bash', ppid=7301, exe='/usr/bin/bash', cg=CG_SSH, start=_st(29), maps=LIBC, cmd=['-bash'])
        _sp(w, 7311, 'sshd: root [priv]', 40)                                # forged pre-auth title + HISTFILE python
        w.proc(7312, 'python3', ppid=7311, exe='/usr/bin/python3.9', cg=CG_SSH, start=_st(39), maps=LIBC,
               env=b'HISTFILE=/dev/null\0PATH=/bin\0')
        _sp(w, 7321, 'sshd: root@notty', 50)                                 # young command session, renamed shell
        w.proc(7322, 'k', ppid=7321, exe='/dev/shm/k', cg=CG_SSH, start=_st(49), maps=LIBC, env=b'HISTFILE=/dev/null\0')
    r, o, rc = _case('pa-shell', shells, args=('--verify',))
    check(r.get(7301, {}).get('cls') == 'backdoor-candidate' and 'possible backdoor session in sshd.service: pid 7301' in o,
          'young root shell under sshd.service is a BACKDOOR-CANDIDATE (hard finding in --verify)')
    check(r.get(7311, {}).get('cls') == 'backdoor-candidate', 'forged "[priv]" title over a HISTFILE=/dev/null python is a BACKDOOR-CANDIDATE')
    check(r.get(7321, {}).get('cls') == 'backdoor-candidate', 'young non-shell command with HISTFILE=/dev/null is a BACKDOOR-CANDIDATE')
    check(rc == 2 and 'RESULT: SUSPICIOUS' in o, '--verify is SUSPICIOUS (rc %s)' % rc)

    def tunnels(w):
        _sp(w, 7401, 'sshd: root@notty', 900)                                # old root -N tunnel: a single post-auth leaf
        _sp(w, 7411, 'sshd: alice [priv]', 900)                              # old non-root forward-only session
        _sp(w, 7412, 'sshd: alice@notty', 899, ppid=7411, uid=1000)
        _sp(w, 7421, 'sshd: root', 30)                                       # YOUNG root -N tunnel
        _sp(w, 7431, 'sshd: bob [priv]', 30)                                 # YOUNG non-root -N forward
        _sp(w, 7432, 'sshd: bob@notty', 29, ppid=7431, uid=1001)
        w.proc(7441, 'python3', ppid=1, exe='/usr/bin/python3', cg=CG_SSH, start=_st(30), cmd=['sshd: root [priv]'], maps=LIBC)
        w.proc(7442, 'nc', ppid=7441, exe='/usr/bin/nc', cg=CG_SSH, start=_st(29), maps=LIBC)
        _sp(w, 7451, 'sshd: [accepted]', 10, exe='/usr/bin/perl', comm='sshd')         # fake pre-auth pair (non-sshd exe)
        _sp(w, 7452, 'sshd: [net]', 9, ppid=7451, uid=74, exe='/usr/bin/perl', comm='sshd')
    r, o, rc = _case('pa-tun', tunnels, args=('--verify',))
    check(7401 in r and r[7401]['cls'] == 'resident' and 'ssh-unit resident pid 7401' in o,
          'long-lived post-auth sshd without a shell (root -N tunnel) is a resident in --verify')
    check(7411 in r and 7412 in r, 'long-lived non-root forward-only session (monitor + user child) is a resident')
    check(7421 in r, 'young root -N tunnel (single post-auth leaf) is a resident')
    check(7431 in r and 7432 in r, 'young non-root forward-only session ("bob [priv]" + "bob@notty") is a resident')
    check(7441 in r, 'non-sshd process with a forged "sshd: root [priv]" title is a resident')
    check(7451 in r, 'comm "sshd" with a non-sshd exe posing as a pre-auth pair is a resident')
    for g in ('0', '2w'):
        r, o, rc = _case('pa-lgt' + g, lambda w: (_sp(w, 7461, 'sshd: alice [priv]', 3000),
                                                  _sp(w, 7462, 'sshd: alice@notty', 2999, ppid=7461, uid=1000),
                                                  _sp(w, 7463, 'sshd: [accepted]', 3000),
                                                  _sp(w, 7464, 'sshd: [net]', 2999, ppid=7463, uid=109)),
                         cfg='LoginGraceTime %s\n' % g)
        check(7461 in r and 7463 in r and 'longer than 600 s' in o,
              'LoginGraceTime %s does not widen the pre-auth window past 600 s (%s)' % (g, sorted(r)))
    r, o, rc = _case('pa-lgt5m', lambda w: (_sp(w, 7465, 'sshd: [accepted]', 250), _sp(w, 7466, 'sshd: [net]', 249, ppid=7465, uid=109)),
                     cfg='LoginGraceTime 5m\n')
    check(r == {}, 'LoginGraceTime 5m (below the cap) is honoured: a 250 s old pre-auth pair is not a resident (%s)' % sorted(r))

    def pam_no(w):
        _sp(w, 7471, 'sshd: root@pts/0', 900)
        w.proc(7472, 'bash', ppid=7471, exe='/usr/bin/bash', cg=CG_SSH, start=_st(899), maps=LIBC)
    r, o, rc = _case('pa-pamno', pam_no, cfg='UsePAM no\n', args=('--verify',))
    check(r.get(7471, {}).get('cls') == 'resident' and 'ssh-unit resident pid 7471' in o and rc == 2,
          'UsePAM no: a root shell session in sshd.service is still reported (review item) by --verify')

    def vanish(m, w):                              # the pair exits between the process scan and ssh_residents()
        orig = m.ssh_residents

        def gone(procs, table):
            for pid in (7481, 7482):
                if os.path.isdir(w.P('/proc/%d' % pid)):
                    shutil.rmtree(w.P('/proc/%d' % pid))
            return orig(procs, table)
        m.ssh_residents = gone
    r, o, rc = _case('pa-race', lambda w: (_sp(w, 7481, 'sshd: [accepted]', 5), _sp(w, 7482, 'sshd: [net]', 4, ppid=7481, uid=109)),
                     hook=vanish)
    check(r == {} and '!! ssh-unit resident' not in o, 'a pre-auth pair that exits during the scan is not reported (%s)' % sorted(r))

    def tcp(w, rows):
        w.write('/proc/net/tcp', TCP_HDR + ''.join(
            '   %d: 0A00000A:0016 0B00000B:D431 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1\n' % (i, st, ino)
            for i, (st, ino) in enumerate(rows)))
        os.symlink('socket:[5001]', w.P('/proc/770/fd/9'))              # the listener: LISTEN only

    def orphan(w):                                 # backdoor -N session that outlived "systemctl restart sshd"
        tcp(w, [('0A', 5001), ('01', 5002), ('01', 5003)])
        _sp(w, 7501, 'sshd: root@notty', 3 * 86400, ppid=1, fds={'3': 'socket:[5002]'})
        _sp(w, 7511, '/usr/sbin/sshd -D', 86400, ppid=1, fds={'3': 'socket:[5003]'})    # listener disguise, client conn
    r, o, rc = _case('pa-orphan', orphan)
    check(7501 in r and _weak(r, 7501, 'outlived an sshd restart') and 770 not in r,
          'session orphaned by an sshd restart (ppid 1, comm sshd) is a resident, the real listener is not (%s)' % sorted(r))
    check(7511 in r and _weak(r, 7511, 'holds a client TCP connection'), 'listener-titled ppid-1 sshd with a client connection is a resident')

    def second(w):
        tcp(w, [('0A', 5001), ('0A', 5004)])
        _sp(w, 7521, '/usr/sbin/sshd -D', 3600, ppid=1, fds={'3': 'socket:[5004]'})    # rogue second listener
    r, o, rc = _case('pa-2nd', second)
    check(7521 in r and 770 in r and _weak(r, 7521, 'listener-shaped') and r[770]['children'] == [],
          'a second listener-shaped sshd in the unit is reported (both, without descendants) (%s)' % sorted(r))

    def transient(m, w):                           # the listener holds an accepted socket only for an instant
        calls = []
        orig = m.tcp_peer_socket

        def once(pid):
            calls.append(pid)
            return True if (pid == 770 and calls.count(770) == 1) else orig(pid)
        m.tcp_peer_socket = once
    r, o, rc = _case('pa-trans', lambda w: tcp(w, [('0A', 5001)]), hook=transient)
    check(770 not in r, 'a client socket seen once on the listener (accept race) does not make it a resident (%s)' % sorted(r))


def test_init_helper(m):
    print('--- --allow-init-helper: an init.scope helper is killable only by its explicit token; PID 1 never (29.11.2026)')

    def world(name, pid1_infected=False):
        mm = load()
        w = make(mm, name)
        w.proc(599, 'systemd-udevd', ppid=1, exe='/usr/bin/udevadm (deleted)', cg='/init.scope', maps=LIBC + [IMP],
               fds={'3': 'socket:[777]'}, mnt='mnt:[4026532001]')
        w.proc(600, 'systemd-udevd', ppid=599, sid=599, exe='/usr/bin/udevadm (deleted)', cg='/init.scope', maps=LIBC + [IMP])
        if pid1_infected:
            shutil.rmtree(w.P('/proc/1'))
            w.proc(1, 'systemd', ppid=0, exe='/usr/lib/systemd/systemd', cg='/init.scope', maps=LIBC + [IMP], fds={'3': 'socket:[777]'})
        return mm, w

    def sigs(w, pid):
        return [s for p, s in w.sigs if p == pid]
    mm, w = world('ih-dry')
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('PROTECTED: protected (init; after review: --allow-init-helper --kill-only 599:1000)' in o and
          re.search(r'--kill-helpers --allow-init-helper --kill-only \S*599:1000,600:1000', o) is not None,
          'dry run: init.scope helper + worker protected, exact flag/token hint printed')
    base = ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qi'] + EXP
    mm, w = world('ih-noflag')
    rc, o = run(mm, base + ['--kill-only', '599:1000'])
    check(rc == 2 and 'listed but protected: 599:1000' in o and not w.sigs and
          os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2',
          'without --allow-init-helper the init.scope helper stays protected; refused before any change')
    mm, w = world('ih-noonly')
    try:
        run(mm, ['--kill-helpers', '--allow-init-helper', '--watch', '0'] + EXP)
        check(False, '--allow-init-helper without --kill-only must be an argument error')
    except SystemExit:
        check(not w.sigs, '--allow-init-helper without --kill-only is an argument error (nothing killed)')
    mm, w = world('ih-one')
    rc, o = run(mm, base + ['--allow-init-helper', '--kill-only', '599:1000'])
    check(sigs(w, 599) == [mm.SIGSTOP, mm.SIGKILL] and not sigs(w, 600) and not sigs(w, 751) and not sigs(w, 1),
          'flag + token: only the listed helper 599 is stopped and killed (not 600, not the AUTO helper 751, not PID 1) %s' % w.sigs)
    mm, w = world('ih-both')
    rc, o = run(mm, base + ['--allow-init-helper', '--kill-only', '599:1000,600:1000'])
    check(sorted(set(p for p, s in w.sigs if s == mm.SIGKILL)) == [599, 600] and not sigs(w, 1),
          'flag + both tokens: helper and its implant-mapping worker in init.scope are killed')
    mm, w = world('ih-pid1', pid1_infected=True)
    rc, o = run(mm, base + ['--allow-init-helper', '--kill-only', '1:1000,599:1000'])
    check(rc == 2 and not sigs(w, 1) and not sigs(w, 599) and ('PID 1 maps the implant' in o or 'listed but protected' in o),
          'PID 1 is never signalled, even mapping the implant, owning an IOC socket, with the flag and its token')
    mm, w = world('ih-pid1b')
    rc, o = run(mm, base + ['--allow-init-helper', '--kill-only', '1:1000'])
    check(rc == 2 and not w.sigs and ('not kill candidates' in o or 'listed but protected' in o), 'a PID 1 token is refused with the flag')


def test_ns_root_path(m):
    print('--- other mount namespace showing a renamed implant as "/" (fwupd in its own namespace, 29.11.2026)')
    mm = load()
    w = make(mm, 'nsroot')
    dev, ino = w.mm(IMP)
    w.proc(7700, 'fwupd', exe='/usr/libexec/fwupd/fwupd', cg='/system.slice/fwupd.service', mnt='mnt:[4026533500]', maps=LIBC)
    with open(w.P('/proc/7700/maps'), 'a') as f:
        f.write('7f2000000000-7f2000001000 r-xp 00000000 %s %d                      /\n' % (dev, ino))
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('MAPPED pid=7700' in o and 'other mount namespaces' not in o, 'maps path "/" is a MAPPED soft line, not an implant copy in another namespace')


# ------------------------------------------------------------ 2.0.6 (30.11.2026): libkeystats family, KNOWN_BAD, upcp, ...
C7 = '/usr/lib64/libkeyutils.so.1.5'
KS_PATH = '/usr/lib64/libkeystats.so'
TROJ = v1.build_elf('libkeyutils.so.1', v1.GENUINE_EXPORTS + ['keyctl_dh_compute'], pad_to=15688)   # synthetic stand-in
TROJ_SHA = hashlib.sha256(TROJ).hexdigest()
KS = v1.build_elf('libkeystats.so', ['ks_open', 'ks_send'], pad_to=40224)                        # no libc hooks
LLZ = v1.build_elf('libkeyutils.so.1', v1.IMPLANT_EXPORTS, pad_to=67464)                         # 1.8.3 renamed
EXP5 = ['--expect-sha256', 'libkeyutils.so.1.5=' + GEN_SHA]
REP5 = ['--replace-genuine', 'libkeyutils.so.1.5=/root/official/libkeyutils.so.1.5:' + GEN_SHA]
UNIX_HDR = 'Num       RefCount Protocol Flags    Type St Inode Path\n'


def fam_world(m, name, gen=TROJ, extra=(('libkeystats.so', KS),), link=True, helper_maps=None, sshd_maps=None):
    """CentOS 7 host of the older family: genuine-NAMED libkeyutils.so.1.5 (trojan or official), companions, a forged
    rpmdb record (it always matches what is installed), a helper rsyslogd owning @UDEV-4kAmkRW3. No .2 file."""
    if hasattr(m, 'KNOWN_BAD'):                  # (absent before 2.0.6: lets this file run against 2.0.5 for comparison)
        m.KNOWN_BAD[TROJ_SHA] = 'synthetic test trojan libkeyutils.so.1.5'
    w = W2(m, name)
    libc = v1.build_elf('libc.so.6', ['open', 'open64', 'stat', 'lstat', 'readdir', 'readlink', 'execve', 'execv', 'connect', 'popen'])
    w.write('/etc/os-release', 'PRETTY_NAME="CentOS Linux 7 (fake)"\nID="centos"\nID_LIKE="rhel fedora"\n')
    w.write('/etc/ld.so.conf', 'include ld.so.conf.d/*.conf\n')
    os.makedirs(w.P('/etc/ld.so.conf.d'), exist_ok=True)
    w.write('/etc/ld.so.cache', b'glibc-ld.so.cache1.1\0libkeyutils.so.1\0/lib64/libkeyutils.so.1\0')
    w.write(C7, gen, 0o755)
    if link:
        w.link('libkeyutils.so.1.5', '/usr/lib64/libkeyutils.so.1')
    for n, b in extra:
        w.write('/usr/lib64/' + n, b, 0o755)
    w.write('/usr/lib64/libc.so.6', libc, 0o755)
    w.link('usr/lib64', '/lib64')
    os.makedirs(w.P('/usr/lib'), exist_ok=True)
    os.makedirs(w.P('/root'), exist_ok=True)
    w.write('/usr/bin/rpm', b'#fake', 0o755)
    w.write('/sbin/ldconfig', v1.build_elf('ldconfig', []), 0o755)
    w.write('/root/official/libkeyutils.so.1.5', GEN, 0o644)
    w.rpm[C7] = ('keyutils-libs-1.5.8-3.el7.x86_64', hashlib.sha256(gen).hexdigest())        # forged rpmdb record
    w.write('/proc/stat', 'cpu 0\nbtime 1764000000\n')
    w.write('/proc/uptime', '864000.0 0\n')
    w.write('/proc/sys/kernel/hostname', 'fakec7\n')
    w.write('/proc/sys/kernel/osrelease', '3.10.0-fake.el7\n')
    w.write('/proc/net/unix', UNIX_HDR + '0000000000000000: 00000002 00000000 00010000 0001 01 779 @UDEV-4kAmkRW3\n'
                              '0000000000000000: 00000002 00000000 00010000 0001 01 100 /run/systemd/notify\n')
    infected = LIBC + [C7] + [('/usr/lib64/' + n) for n, _b in extra]
    w.proc(1, 'systemd', ppid=0, exe='/usr/lib/systemd/systemd', cg='/init.scope', maps=LIBC)
    w.proc(770, 'sshd', exe='/usr/sbin/sshd', cg='/system.slice/sshd.service', maps=infected if sshd_maps is None else sshd_maps)
    w.proc(751, 'rsyslogd', exe='/usr/sbin/rsyslogd', cg='/system.slice/rsyslog.service', fds={'3': 'socket:[779]'},
           maps=infected if helper_maps is None else helper_maps)
    with open(w.P('/proc/751/maps'), 'a') as f:
        f.write('7fff00000000-7fff00002000 rwxp 00000000 00:00 0 \n7fff10000000-7fff10004000 rw-p 00000000 00:00 0                          [heap]\n')
    w.proc(4000, 'python', ppid=1, exe='/usr/bin/python2.7', cg='/system.slice/eb-apply.service', maps=LIBC)
    w.write('/proc/4000/mountinfo', '22 1 fd:01 / / rw,relatime shared:1 - xfs /dev/vda1 rw\n')
    w.install()
    return w


def _rep(w, path='/root/r.json'):
    return json.load(open(w.P(path)))


def _why(rep, pid):
    return [x['why'] for p in rep['state']['procs'] if p['pid'] == pid for x in p['maps']]


def _kp(rep, pid):
    return ([c for c in rep['kill_plan'] if c['pid'] == pid] or [{}])[0]


def test_206_sizes(m):
    print('--- 2.0.6 change 2: known implant sizes 63312 (older generation on an Alma 8 node) and 67464 (libllz564)')
    for size in (63312, 67464):
        e = dict(name='libkeyutils.so.1.7', mode=0o100755, size=size,
                 elf=dict(ok=True, hooked=[], soname='libkeyutils.so.1', error=None))
        m.classify_entry(e, dict(hwcap=False, rel='/usr/lib64'))
        check(e['class'] == 'implant' and ('size %d B = known implant generation' % size) in e['reasons'],
              'a genuine-named, hook-less %d B file is classed implant by its size' % size)
    mm = load()
    w = make(mm, 'sz63312')
    w.write('/usr/lib64/libkeyutils.so.1.7', v1.build_elf('libkeyutils.so.1', v1.GENUINE_EXPORTS, pad_to=63312), 0o755)
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('size 63312 B = known implant generation' in o and 'PLAN move /usr/lib64/libkeyutils.so.1.7 ' in o,
          'dry run: a 63312 B libkeyutils.so.1.7 in /usr/lib64 is an implant and is planned for quarantine')


def test_206_known_bad(m):
    print('--- 2.0.6 change 3: KNOWN_BAD genuine-named trojan (995096 family) never verifies; dry run names --replace-genuine')
    check('995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987' in m.KNOWN_BAD, 'KNOWN_BAD holds the 995096 trojan')
    mm = load()
    w = fam_world(mm, 'kb-dry')
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'])
    check(rc == 2 and 'RESULT: REFUSED' in o and 'NOT VERIFIED' in o and 'KNOWN-BAD trojan loader' in o,
          'dry run: KNOWN_BAD genuine with a matching (forged) rpmdb record -> NOT VERIFIED, REFUSED (rc %s)' % rc)
    check('use --replace-genuine libkeyutils.so.1.5=<official file from the signed package>:<sha>' in o,
          'dry run prints the --replace-genuine suggestion for that name')
    check('upstream-known official sha256 for libkeyutils.so.1.5: dfe70bd63f57' in o,
          'the suggestion names the upstream-known official sha256 for libkeyutils.so.1.5 (vault RPM)')
    rep = _rep(w)
    check(any('KNOWN-BAD trojan loader' in x for x in _why(rep, 770)),
          'classify_maps flags sshd 770 mapping the KNOWN_BAD inode with the KNOWN-BAD reason (%s)' % _why(rep, 770))
    # even with --expect-sha256 for the trojan hash and the trusted file listing it
    mm = load()
    w = fam_world(mm, 'kb-exp')
    w.write('/etc/ebury-check/trusted-sha256', '%s libkeyutils.so.1.5 operator mistake\n' % TROJ_SHA)
    rc, o = run(mm, ['--watch', '0', '--expect-sha256', 'libkeyutils.so.1.5=' + TROJ_SHA])
    check(rc == 2 and 'RESULT: REFUSED' in o and 'VERIFIED-STRONG' not in o and 'KNOWN-BAD trojan loader' in o,
          '--expect-sha256 and the trusted file listing the KNOWN_BAD hash do not make it verify')
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qk', '--expect-sha256', 'libkeyutils.so.1.5=' + TROJ_SHA])
    check(rc == 2 and not os.path.exists(w.P('/root/qk')) and os.path.exists(w.P(KS_PATH)),
          '--apply with only --expect for the trojan is refused before any change (rc %s)' % rc)
    rc, o = run(mm, ['--verify'])
    check(rc == 2 and 'KNOWN-BAD trojan loader' in o, '--verify: KNOWN_BAD genuine -> SUSPICIOUS rc 2 (rc %s)' % rc)
    # a mapping of a KNOWN_BAD copy that is NOT in a library directory (other inode, shown deleted): flagged by hash
    mm = load()
    w = fam_world(mm, 'kb-hash')
    w.write('/var/tmp/.x/libkeyutils.so.1.5', TROJ, 0o755)
    w.proc(1300, 'crond', exe='/usr/sbin/crond', cg='/system.slice/crond.service', maps=LIBC)
    dev, ino = w.mm('/var/tmp/.x/libkeyutils.so.1.5')
    with open(w.P('/proc/1300/maps'), 'a') as f:
        f.write('7f3000000000-7f3000001000 r-xp 00000000 %s %d                      %s (deleted)\n' % (dev, ino, C7))
    w.link('/var/tmp/.x/libkeyutils.so.1.5', '/proc/1300/map_files/7f3000000000-7f3000001000')
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'])
    check(any('KNOWN-BAD trojan loader' in x for x in _why(_rep(w), 1300)),
          'a deleted KNOWN_BAD copy of another inode is flagged by its sha256 (%s)' % _why(_rep(w), 1300))
    # a container namespace copy with the KNOWN_BAD hash is a hard finding, not "unknown hash"
    mm = load()
    w = make(mm, 'kb-ns')
    mm.KNOWN_BAD[TROJ_SHA] = 'synthetic test trojan'
    w.write('/srv/ct2/usr/lib64/libkeyutils.so.1.5', TROJ, 0o755)
    w.link('libkeyutils.so.1.5', '/srv/ct2/usr/lib64/libkeyutils.so.1')
    w.proc(8100, 'systemd', ppid=1, exe='/usr/lib/systemd/systemd', cg='/lxc.payload.ct2/init.scope', mnt='mnt:[4026533222]', root='/srv/ct2')
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('implant copy inside this namespace' in o and 'KNOWN-BAD trojan loader' in o, 'namespace copy with the KNOWN_BAD hash is hard')


def test_206_companion(m):
    print('--- 2.0.6 change 4: companions libkeystats/libllz564 are listed, quarantined after the replace, NOT CLEAN if left')
    for n, ok in (('libkeystats.so', 1), ('libkeystats.so.0', 1), ('libllz564', 1), ('libllz564.so', 1), ('libllz564.so.1', 1),
                  ('libkeystats.so.bak', 0), ('libllz5640', 0), ('xlibkeystats.so', 0)):
        check(bool(m.COMPANION_RE.match(n)) == bool(ok), 'COMPANION_RE %s %s' % ('matches' if ok else 'does not match', n))
    mm = load()
    w = fam_world(mm, 'cp-refused')
    rc, o = run(mm, ['--watch', '0'])
    check('libkeystats.so' in o and ' companion ' in o and 'left in place until the rest of /usr/lib64 is cured' in o and
          'PLAN move companion' not in o, 'dry run with the KNOWN_BAD refusal: companion listed, left in place, not planned')
    rc, o = run(mm, ['--verify'])
    check(rc == 2 and 'implant-family companion library on disk: /usr/lib64/libkeystats.so' in o,
          '--verify: a companion on disk is a hard finding (rc %s)' % rc)
    mm = load()
    w = fam_world(mm, 'cp-plan')
    rc, o = run(mm, ['--watch', '0'] + REP5)
    i_rep, i_cmp = o.find('PLAN install libkeyutils.so.1.5'), o.find('PLAN move companion /usr/lib64/libkeystats.so')
    check(0 <= i_rep < i_cmp and 'REFUSALS' not in o, 'dry run with --replace-genuine: install planned before the companion move')
    mm = load()
    w = fam_world(mm, 'cp-apply')
    rc, o = run(mm, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qc'] + REP5)
    print('\n'.join('    | ' + l for l in o.splitlines() if l.startswith(('   +', '== Post', 'RESULT'))))
    check(open(w.P(C7), 'rb').read() == GEN and not os.path.exists(w.P(KS_PATH)), 'official .1.5 installed, libkeystats.so gone')
    qs = os.listdir(w.P('/root/qc/quarantine'))
    ks_q = [x for x in qs if x.startswith('ino') and x.endswith('__usr__lib64__libkeystats.so')]
    kst = os.lstat(w.P('/root/qc/quarantine/' + ks_q[0])) if len(ks_q) == 1 else None      # mode 000: stat only
    check(kst is not None and (kst.st_mode & 0o7777) == 0 and kst.st_size == len(KS),
          'libkeystats.so renamed into the quarantine, mode 000 (%s)' % qs)
    check(any('replaced-genuine' in x for x in qs), 'the trojan inode is kept as replaced-genuine')
    ev = w.P('/root/qc/files/usr__lib64__libkeystats.so.bin')
    check(os.path.exists(ev) and open(ev, 'rb').read() == KS, 'companion bytes copied as evidence first')
    lines = [l for l in o.splitlines() if l.startswith('   + ')]
    i1 = [i for i, l in enumerate(lines) if 'op=replace_genuine' in l]
    i2 = [i for i, l in enumerate(lines) if 'op=quarantine' in l and 'libkeystats' in l and 'companion=True' in l]
    check(i1 and i2 and i1[0] < i2[0], 'apply order: replace_genuine before the companion quarantine')
    check('Post-fix file check: CLEAN' in o, 'post-fix file check CLEAN once the companion is quarantined')
    undo = [x for x in os.listdir(w.P('/root/qc')) if x.startswith('UNDO-')]
    check(undo and 'implant-family companion /usr/lib64/libkeystats.so' in open(w.P('/root/qc/' + undo[0])).read(),
          'UNDO notes name the companion (never move it back)')
    # companion is the only finding (official genuine, verified): quarantined on its own
    mm = load()
    w = fam_world(mm, 'cp-only', gen=GEN, extra=(('libllz564', LLZ),), helper_maps=LIBC)
    rc, o = run(mm, ['--watch', '0'])
    check('PLAN move companion' not in o and 'left in place' in o,
          'only finding but the genuine is verified only by the host rpmdb (weak): companion left in place')
    rc, o = run(mm, ['--watch', '0'] + EXP5)
    check('PLAN move companion /usr/lib64/libllz564' in o and 'REFUSALS' not in o, 'only finding: the companion is planned alone')
    rc, o = run(mm, ['--verify'] + EXP5)
    check(rc == 2 and 'implant-family companion library on disk: /usr/lib64/libllz564' in o, '--verify hard finding for libllz564')
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qo'] + EXP5)
    check('Post-fix file check: CLEAN' in o and not os.path.exists(w.P('/usr/lib64/libllz564')) and
          any(x.endswith('__libllz564') for x in os.listdir(w.P('/root/qo/quarantine'))), 'libllz564 quarantined alone; CLEAN')
    rc, o = run(mm, ['--verify'] + EXP5)
    check('implant-family companion library on disk' not in o, 'no companion finding after the quarantine')
    check(mm.files_clean([dict(implants=[], refuse=[], actions=[], companions=['libkeystats.so'], genuine=None)]) is False,
          'files_clean: a companion left in a directory is NOT CLEAN')
    # an unverified genuine (unknown hash, not KNOWN_BAD) next to a companion: the companion is NOT moved on its own
    mm = load()
    other = v1.build_elf('libkeyutils.so.1', v1.GENUINE_EXPORTS + ['keyctl_other'])
    w = fam_world(mm, 'cp-unver', gen=other)
    w.rpm[C7] = ('keyutils-libs-1.5.8-3.el7.x86_64', GEN_SHA)          # package digest differs from the file
    rc, o = run(mm, ['--watch', '0'])
    check('PLAN move companion' not in o and 'left in place' in o, 'unverified genuine: dry run leaves the companion in place')
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qu'])
    check(os.path.exists(w.P(KS_PATH)) and 'NOT CLEAN' in o, '--apply does not move it either; post-fix NOT CLEAN')


def test_206_maps_companion(m):
    print('--- 2.0.6 change 5: classify_maps flags libkeystats/libllz564 in plain mode; an @UDEV owner mapping it is a helper')
    m.C = m.Ctx()
    maps = ''.join('7f%02x00000000-7f%02x00001000 r-xp 00000000 fd:01 %d                      %s\n' % (i, i, 500 + i, p)
                   for i, p in enumerate(['/usr/lib64/libkeystats.so', '/usr/lib64/libllz564 (deleted)',
                                          '/root/ebury-live-cure-20261130T120000Z/quarantine/ino5__usr__lib64__libkeystats.so',
                                          '/usr/lib64/EBURY-QUARANTINED-libllz564.20261130T120000Z', '/usr/lib64/libz.so.1',
                                          '/usr/lib64/libkeystats.so.bak']))
    fl, _k = m.classify_maps(1, maps, set())
    whys = dict((x['path'], x['why']) for x in fl)
    check(len(fl) == 4 and set(whys.values()) == set(['implant-family library libkeystats/libllz564']) and
          '/usr/lib64/libz.so.1' not in whys, 'plain mode: 4 companion mappings flagged (live, deleted, 2 quarantine names) %s' % sorted(whys))
    mm = load()
    w = fam_world(mm, 'mp-udev', gen=GEN, helper_maps=LIBC + [KS_PATH], sshd_maps=LIBC + [C7])
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP5)
    c = _kp(_rep(w), 751)
    check(c.get('cls') == 'helper' and c.get('auto') and c.get('stop') and c.get('signal') == mm.SIGKILL,
          '@UDEV owner that maps only libkeystats: helper / AUTO / SIGSTOP+SIGKILL, not dud (%s)' % dict(
              (k, c.get(k)) for k in ('cls', 'auto', 'stop', 'signal')))
    check(any('implant-family library' in x for x in _why(_rep(w), 751)), 'the helper row shows the companion reason')
    rc, o = run(mm, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qm'] + EXP5)
    st = [s for p, s in w.sigs if p == 751]
    check(st == [mm.SIGSTOP, mm.SIGKILL], 'kill run: 751 stopped, captured, then SIGKILLed (%s)' % st)
    mem = w.P('/root/qm/prekill/procs/751-rsyslogd/mem')
    check(os.path.isdir(mem) and len(os.listdir(mem)) >= 2, 'helper memory captured before the kill')
    mfd = w.P('/root/qm/map_files')
    mf = [x for x in os.listdir(mfd) if 'libkeystats' in x] if os.path.isdir(mfd) else []
    check(len(mf) == 1 and open(os.path.join(mfd, mf[0]), 'rb').read() == KS,
          "the helper's libkeystats mapping is saved from /proc/PID/map_files before the change (%s)" % mf)


def _keys(seed, n):
    """n synthetic ed25519 keys: (base64 blobs, SHA256 fingerprints). No real key or fleet prefix is used anywhere."""
    import base64
    rnd = random.Random(seed)
    keys, fps = [], []
    for _i in range(n):
        blob = b'\0\0\0\x0bssh-ed25519\0\0\0 ' + bytes(rnd.getrandbits(8) for _ in range(32))
        keys.append(base64.b64encode(blob).decode())
        fps.append('SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('='))
    return keys, fps


def test_206_keys(m):
    print('--- 2.0.6 change 6 (2.0.8: injected through --key-iocs): review and stolen fingerprint prefixes')
    keys, fps = _keys(206, 3)
    mm = load()
    w = make(mm, 'keys')
    w.write('/root/site/kio', '%s review TEST review key\n%s stolen TEST stolen key\n%s stolen TEST stolen key with from\n'
            % (fps[0][:14], fps[1][:14], fps[2][:14]), 0o600)
    w.write('/root/.ssh/authorized_keys', 'ssh-ed25519 %s a@b\nssh-ed25519 %s c@d\nfrom="10.0.0.1" ssh-ed25519 %s e@f\n'
            % (keys[0], keys[1], keys[2]))
    rc, o = run(mm, ['--watch', '0', '--key-iocs', '/root/site/kio', '--report', '/root/r.json'] + EXP)
    ak = _rep(w)['state']['authorized_keys']
    check(any('TEST review key' in x for x in ak['review']) and not any('TEST review key' in h['what'] for h in ak['operator_key_hits']),
          "a 'review' prefix is a review item (soft), never a hard key hit")
    check(any('TEST stolen key (site' in h['what'] and h['kind'] == 'stolen' for h in ak['operator_key_hits']),
          "a 'stolen' prefix without from= is still a hard hit")
    check(any('TEST stolen key with from (site key-iocs) is present (restricted by from=)' in x for x in ak['review']) and
          not any('with from' in h['what'] for h in ak['operator_key_hits']),
          "a 'stolen' prefix on a from= restricted line is a review item")


def test_206_pkg_cmdline(m):
    print('--- 2.0.6 change 7: upcp/updatenow with a rewritten $0 or under sh -c is a running package manager')
    for name, pid, comm, cmd in (('up-master', 6001, 'cPanel Update (', ['cPanel Update (upcp) - Master']),
                                 ('up-cron', 6002, 'sh', ['sh', '-c', '(fix-cpanel-perl; upcp --cron)']),
                                 ('up-now', 6003, 'updatenow.stati', ['/usr/local/cpanel/scripts/updatenow', '--upcp'])):
        mm = load()
        w = make(mm, name)
        w.proc(pid, comm, exe='/usr/local/cpanel/3rdparty/perl/536/bin/perl', cg='/system.slice/crond.service', cmd=cmd)
        rc, o = run(mm, ['--watch', '0'] + EXP)
        check(rc == 2 and 'package manager or ldconfig running (cpanel-update)' in o and 'RESULT: REFUSED' in o,
              '%r (comm %r) -> cpanel-update, dry run REFUSED (rc %s)' % (' '.join(cmd), comm, rc))
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qp'] + EXP)
    check(rc == 2 and not os.path.exists(w.P('/root/qp')) and
          os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2', '--apply refused, nothing changed')
    mm = load()
    w = make(mm, 'up-neg')
    w.proc(6004, 'unattended-upgr', exe='/usr/bin/python3.12', cg='/system.slice/unattended-upgrades.service',
           cmd=['/usr/bin/python3', '/usr/share/unattended-upgrades/unattended-upgrade-shutdown', '--wait-for-signal'])
    w.write('/proc/4000/cmdline', b'python3\0ebury_live_cure_v2.py\0--qdir\0/root/before-upcp-and-updatenow\0')
    rc, o = run(mm, ['--watch', '0'] + EXP)
    mm.C.me = 4000
    check('package manager' not in o and mm.running_pkg_managers() == [],
          "unattended-upgrade-shutdown and the tool's own cmdline (pid 4000, 'upcp' in an argument) do not count")


def test_206_user_transient(m):
    print('--- 2.0.6 change 8: per-user unit dirs /run/user/<uid>/systemd/{transient,user,user.control}; only uid 0 is hard')
    mm = load()
    w = make(mm, 'utr')
    w.write('/run/user/0/systemd/transient/run-r1a.service', '[Service]\nEnvironment="LD_PRELOAD=libkeyutils.so.1"\nExecStart=/bin/sleep 1d\n')
    w.write('/run/user/1000/systemd/transient/run-r2b.service', '[Service]\nEnvironment=LD_AUDIT=libkeyutils.so.1\n')
    w.write('/run/user/abc/systemd/transient/run-r3c.service', '[Service]\nEnvironment="LD_PRELOAD=libkeyutils.so.1"\n')
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('!! PERSISTENCE systemd unit /run/user/0/systemd/transient/run-r1a.service sets LD_PRELOAD' in o,
          'LD_PRELOAD in a per-user transient unit of uid 0 is a hard persistence finding')
    check('!! PERSISTENCE systemd unit /run/user/1000/' not in o and
          'review: user unit /run/user/1000/systemd/transient/run-r2b.service (uid 1000, user-owned: value not resolved) '
          'sets LD_PRELOAD/LD_AUDIT=libkeyutils.so.1' in o,
          'review fix: the same in uid 1000 (a user-owned dir) is a review item, never hard')
    check('/run/user/abc/' not in o, 'non-numeric /run/user entries are not scanned')
    rc, o = run(mm, ['--verify', '--report', '/root/r.json'] + EXP)
    rep = _rep(w)
    check(rc == 2 and any('/run/user/0/systemd/transient/run-r1a.service' in x for x in rep['hard']), '--verify: uid 0 is hard')
    check(not any('/run/user/1000/' in x for x in rep['hard']) and any('/run/user/1000/' in x[1] for x in rep['soft']),
          '--verify: uid 1000 is a soft (baselinable) item only')


def test_206_review_user_el7(m):
    print('--- 2.0.6 review: systemd 219 (EL7) writes "systemd-run --user" units to /run/user/<uid>/systemd/user + .d drop-ins')
    mm = load()
    w = make(mm, 'u219')
    w.write('/run/user/0/systemd/user/run-4711.service', '# Transient stub\n')
    w.write('/run/user/0/systemd/user/run-4711.service.d/50-Environment.conf', '[Service]\nEnvironment="LD_PRELOAD=libkeyutils.so.1"\n')
    w.write('/run/user/0/systemd/user.control/run-9.service.d/50-Environment.conf', '[Service]\nEnvironment=LD_AUDIT=libkeyutils.so.1\n')
    w.write('/run/user/1000/systemd/user/run-77.service.d/50-Environment.conf', '[Service]\nEnvironment="LD_PRELOAD=libkeyutils.so.1"\n')
    rc, o = run(mm, ['--verify', '--report', '/root/r.json'] + EXP)
    hard = _rep(w)['hard']
    check(any('/run/user/0/systemd/user/run-4711.service.d/50-Environment.conf' in x for x in hard),
          'uid 0, systemd 219 layout (stub + .service.d/50-Environment.conf): hard persistence finding')
    check(any('/run/user/0/systemd/user.control/run-9.service.d/50-Environment.conf' in x for x in hard),
          'uid 0 user.control drop-in: hard persistence finding')
    check('review: user unit /run/user/1000/systemd/user/run-77.service.d/50-Environment.conf (uid 1000' in o and
          not any('/run/user/1000/' in x for x in hard), 'uid 1000, systemd 219 layout: review item only')


def test_206_review_untrusted_reads(m):
    print('--- 2.0.6 review: root never opens a FIFO, a device or a symlink named by a user (user units, authorized_keys)')
    import base64
    mm = load()
    w = make(mm, 'untr')
    w.write('/dev/watchdog', b'not a real device')
    w.write('/run/user/1000/systemd/transient/run-u1.service', '[Service]\nEnvironment=LD_PRELOAD=/run/user/1000/p\n')
    os.mkfifo(w.P('/run/user/1000/p'))
    w.write('/run/user/1000/systemd/transient/run-u2.service', '[Service]\nEnvironment="LD_PRELOAD=/dev/watchdog"\n')
    w.write('/run/user/1000/systemd/transient/run-u3.service', '[Service]\nEnvironment="LD_PRELOAD=../../dev/watchdog"\n')
    w.write('/run/user/1000/systemd/transient/sshd.service.d/x.conf', '[Service]\nExecStartPre=/bin/true\n')
    os.mkfifo(w.P('/run/user/1000/systemd/transient/run-f.service'))
    w.link('/dev/watchdog', '/run/user/1000/systemd/transient/run-l.service')
    w.link('/dev/watchdog', '/home/u1/.ssh/authorized_keys')
    os.makedirs(w.P('/home/u2/.ssh'))
    os.mkfifo(w.P('/home/u2/.ssh/authorized_keys'))
    blob = b'\0\0\0\x0bssh-ed25519\0\0\0 ' + bytes(random.Random(5).getrandbits(8) for _ in range(32))
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    w.write('/root/site/kio', '%s stolen TEST stolen key in a user file\n' % fp[:14], 0o600)      # 2.0.8: a site IOC
    w.write('/home/u3/.ssh/authorized_keys', 'ssh-ed25519 %s u3@x\n' % base64.b64encode(blob).decode())
    never = ('/run/user/1000/p',)                       # named by a user: never requested at all (nor any .../watchdog)
    user_owned = never + ('/home/u1/.ssh/authorized_keys', '/home/u2/.ssh/authorized_keys',
                          '/run/user/1000/systemd/transient/run-f.service', '/run/user/1000/systemd/transient/run-l.service')
    touched = []
    o_read, o_reg = mm.r_read, mm.r_read_reg

    def guard(fn, name, bad):
        def f(p, *a, **k):
            if p in bad or p.endswith('/watchdog'):
                touched.append((name, p))
                return None                        # never really open it (a FIFO would hang this test), even if asked
            return fn(p, *a, **k)
        return f
    # a blocking, symlink-following r_read must not touch any user-owned path; r_read_reg may (O_NONBLOCK|O_NOFOLLOW+fstat)
    mm.r_read, mm.r_read_reg = guard(o_read, 'r_read', user_owned), guard(o_reg, 'r_read_reg', never)
    rc, o = run(mm, ['--verify', '--key-iocs', '/root/site/kio', '--report', '/root/r.json'] + EXP)
    rep = _rep(w)
    check(not touched, 'nothing in a user-owned path is opened: no FIFO (hang), no /dev/watchdog (host reset) %s' % touched)
    check(not any('/run/user/1000/' in x for x in rep['hard']) and
          all(('/run/user/1000/systemd/transient/run-u%d.service (uid 1000' % i) in o for i in (1, 2, 3)),
          'user units naming a FIFO, /dev/watchdog or ../../dev/watchdog: review items, value not resolved')
    check('/run/user/1000/systemd/transient/run-u1.service' in w.reg_reads and
          '/run/user/1000/systemd/transient/run-l.service' not in w.reg_reads,
          'user unit files are read with r_read_reg (O_NONBLOCK|O_NOFOLLOW + fstat); a symlinked unit is not read')
    check('ssh unit drop-in /run/user/1000/' not in o, "a user's own sshd.service.d is not an ssh unit drop-in item")
    ak = rep['state']['authorized_keys']
    check(any('/home/u1/.ssh/authorized_keys is not a regular file (symlink to /dev/watchdog)' in x for x in ak['review']) and
          any('/home/u2/.ssh/authorized_keys is not a regular file (mode 10' in x for x in ak['review']),
          'a symlinked or FIFO user authorized_keys is a review item, not read')
    check(any(h['file'] == '/home/u3/.ssh/authorized_keys' and 'TEST stolen' in h['what'] for h in ak['operator_key_hits']),
          'a regular user authorized_keys is still read (stolen key hit)')
    check('/home/u3/.ssh/authorized_keys' in w.reg_reads, 'user authorized_keys files go through r_read_reg')


def test_206_review_ns_companion(m):
    print('--- 2.0.6 review: a companion mapped in another mount namespace is a known inode, not an unscanned copy')
    mm = load()
    w = fam_world(mm, 'nsc')
    w.proc(2361, 'qemu-kvm', exe='/usr/libexec/qemu-kvm', cg='/machine.slice/machine-qemu\\x2d2\\x2dkvm-vm01.scope',
           mnt='mnt:[4026532999]', maps=LIBC + [C7, KS_PATH])
    w.write('/ct/usr/lib64/libkeystats.so', KS + b'other', 0o755)          # a different copy inside a container root
    w.proc(2362, 'qemu-kvm', exe='/usr/libexec/qemu-kvm', cg='/machine.slice/y.scope', mnt='mnt:[4026533001]', root='/ct',
           maps=LIBC)
    dev, ino = w.mm('/ct/usr/lib64/libkeystats.so')
    with open(w.P('/proc/2362/maps'), 'a') as f:
        f.write('7f3000000000-7f3000001000 r-xp 00000000 %s %d                      %s\n' % (dev, ino, KS_PATH))
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + REP5)
    nsu = [(x['pid'], x['path_in_ns']) for x in _rep(w)['state']['ns_unknown']]
    check(nsu == [(2362, KS_PATH)], 'dry run: the scanned companion and KNOWN_BAD inodes of pid 2361 are not listed; '
                                    "the container's own copy (pid 2362) still is %s" % nsu)
    shutil.rmtree(w.P('/proc/2362'))                     # that container VM exits: the rest is about pid 2361
    orig = mm.apply_plan

    def kernel_view(plan):                               # what /proc/2361/maps shows after the cure: rename vs replace
        r = orig(plan)
        q = [x for x in os.listdir(w.P('/root/qn/quarantine')) if x.endswith('__usr__lib64__libkeystats.so')]
        mp = w.P('/proc/2361/maps')
        lines = []
        for l in open(mp).read().splitlines():
            if l.endswith(KS_PATH) and q:
                l = l[:-len(KS_PATH)] + '/root/qn/quarantine/' + q[0]
            elif l.endswith(C7):
                l += ' (deleted)'
            lines.append(l)
        open(mp, 'w').write('\n'.join(lines) + '\n')
        return r
    mm.apply_plan = kernel_view
    rc, o = run(mm, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qn'] + REP5)
    mm.apply_plan = orig
    check('Post-fix file check: CLEAN' in o and 'NOT in any scanned root' not in o and
          'implant reachable inside other mount namespaces' not in o,
          'apply: the companion renamed into our quarantine (still mapped by qemu) is not an unscanned copy')
    rc, o = run(mm, ['--verify', '--qdir', '/root/qn', '--report', '/root/v.json'] + REP5)
    rep = _rep(w, '/root/v.json')
    check(not rep['state']['ns_unknown'] and 'implant reachable inside other mount namespaces' not in rep['hard'],
          '--verify: no ns finding for the quarantined companion %s' % rep['hard'])
    check(any(k.startswith('map:2361:') and 'implant-family library' in t for k, t in rep['soft']),
          '--verify: qemu 2361 is still a MAPPED soft line with the companion reason (until the VM is cycled)')
    # the same quarantine found through the default /root/ebury-live-cure-* glob, the way gen-finish runs it (no --qdir)
    os.rename(w.P('/root/qn'), w.P('/root/ebury-live-cure-20261130T220000Z'))
    lines = open(w.P('/proc/2361/maps')).read().replace('/root/qn/', '/root/ebury-live-cure-20261130T220000Z/')
    open(w.P('/proc/2361/maps'), 'w').write(lines)
    rc, o = run(mm, ['--verify', '--report', '/root/v2.json'] + REP5)
    check(not _rep(w, '/root/v2.json')['state']['ns_unknown'], '--verify without --qdir: the default quarantine glob finds it too')


def test_206_missing_link(m):
    print('--- 2.0.6 change 9: SONAME link libkeyutils.so.1 missing next to a genuine library')
    mm = load()
    w = fam_world(mm, 'ml-host', gen=GEN, extra=(), link=False, helper_maps=LIBC, sshd_maps=LIBC + [C7])
    rc, o = run(mm, ['--watch', '0'] + EXP5)
    check(rc == 2 and 'SONAME link libkeyutils.so.1 missing in /usr/lib64' in o and 'RESULT: REFUSED' in o,
          'host dir with a genuine and no libkeyutils.so.1 entry: refused (rc %s)' % rc)
    rc, o = run(mm, ['--verify'] + EXP5)
    check(rc == 2 and 'SONAME link libkeyutils.so.1 missing in /usr/lib64' in o, '--verify: hard finding (rc %s)' % rc)
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qn'] + EXP5)
    check(rc == 2 and not os.path.exists(w.P('/root/qn')), '--apply refused before any change')
    mm = load()
    w = fam_world(mm, 'ml-nogen', gen=GEN, extra=(), helper_maps=LIBC)
    w.link('/usr/lib64/libkeyutils.so.1', '/usr/local/lib/libkeyutils.so')          # a dir with no genuine file
    rc, o = run(mm, ['--watch', '0'] + EXP5)
    check('SONAME link libkeyutils.so.1 missing' not in o, 'a directory without a genuine file does not fire')
    mm = load()
    w = make(mm, 'ml-skel')
    os.remove(w.P('/usr/share/cagefs-skeleton/lib64/libkeyutils.so.1'))
    rc, o = run(mm, ['--watch', '0'] + EXP)
    check('SONAME link libkeyutils.so.1 missing' not in o, 'CageFS skeleton that never had the link in this run: not fired')
    mm = load()
    w = make(mm, 'ml-skel2')
    orig = mm.apply_plan

    def drop(plan):                                  # something removes the skeleton link right after the cure
        r = orig(plan)
        os.remove(w.P('/usr/share/cagefs-skeleton/lib64/libkeyutils.so.1'))
        return r
    mm.apply_plan = drop
    rc, o = run(mm, ['--apply', '--watch', '0', '--qdir', '/root/qs2'] + EXP)
    check('Post-fix file check: NOT CLEAN' in o and '!! SONAME link libkeyutils.so.1 missing in /usr/share/cagefs-skeleton/lib64' in o,
          'skeleton link seen earlier in this run and gone after the apply: NOT CLEAN with the finding')


# ------------------------------------------------------------ 2.0.8 (02.12.2026): site key IOCs, --key-iocs, --since
KIO = '/root/ebury-cure/key-iocs'          # the drivers write it next to the tool (push_site_files)


def _ak(w, path='/root/r.json'):
    return _rep(w, path)['state']['authorized_keys']


def test_208_builtin(m):
    print('--- 2.0.8: built-in key IOCs are attacker-planted keys only; date parsing')
    kinds = set(k for _p, k, _w in tuple(m.KEY_FP_PREFIXES) + tuple(m.KEY_BODY_IOCS))
    check(kinds == set(['attacker']), 'every built-in fingerprint/body IOC is an attacker key (kinds %s)' % sorted(kinds))
    check('SHA256:YQmy1hKF' in [p for p, _k, _w in m.KEY_FP_PREFIXES] and 'AAAAIP13pPAm' in [p for p, _k, _w in m.KEY_BODY_IOCS]
          and len(m.OPERATOR_KEY_FPS) == 2, 'the attacker IOCs stay built in (nerat key + body, the two Ebury operator keys)')
    check(not hasattr(m, 'FIRST_WAVE_EPOCH') and m.VERSION.startswith('2.0.9 '), 'no hard-coded first-wave date; VERSION 2.0.9')
    check(m.date_epoch('2020-01-01') == 1577836800 and m.date_epoch('1970-01-01') == 0 and
          m.date_epoch('2024-02-29') == 1709164800 and m.date_epoch('2000-02-29') == 951782400,
          'date_epoch: 2020-01-01 is 1577836800; leap days')
    bad = ('2026-02-29', '1900-02-29', '2026-13-01', '2026-00-10', '2026-04-31', '1969-12-31', '20-01-01', '2020-1-1',
           '2020-01-01x', '', None)
    check(all(m.date_epoch(x) is None for x in bad), 'date_epoch refuses invalid dates %s' % [x for x in bad if m.date_epoch(x) is not None])
    check(m.past_date_epoch('2999-01-01') is None and m.past_date_epoch('2020-01-01') == 1577836800,
          'past_date_epoch refuses a future date')
    spec = [(x, m.body_prefix_specific(x)) for x in ('AAAAIP13pPAm', 'AAAAC3NzaC1lZDI1NTE5AAAAIabcdef', 'AAAAC3NzaC1lZDI1NTE5',
                                                     'AAAAC3NzaC1lZDI1NTE5AAAAIabc', 'AAAAB3NzaC1yc2EAAAADAQAB')]
    check([v for _x, v in spec] == [True, True, False, False, False],
          'body_prefix_specific: the nerat body and 6+ characters past a header pass; inside or just past a header fail %s' % spec)
    # 03.12.2026 review: the bare header of a key kind the old 11-entry list lacked passed as 'specific' and would have
    # matched every such key (a hard 'stolen' finding for every 1024-bit or PuTTYgen RSA key on the fleet)
    hdr_only = ('AAAAB3NzaC1yc2EAAAADAQABAAAAgQ', 'AAAAB3NzaC1yc2EAAAADAQABAAAEAQ', 'AAAAB3NzaC1yc2EAAAADAQABAAAIAQ',
                'AAAAB3NzaC1yc2EAAAABJQAAAQEA', 'AAAAB3NzaC1yc2EAAAABIwAAAIEA', 'AAAAB3NzaC1kc3MAAAEBA')
    check(not [x for x in hdr_only if m.body_prefix_specific(x)],
          'body_prefix_specific refuses the bare RSA-1024/8192/16384, PuTTYgen e=37, e=35 and DSA-2048 headers %s'
          % [x for x in hdr_only if m.body_prefix_specific(x)])
    pk = m.parse_key_iocs(b'AAAAB3NzaC1yc2EAAAADAQABAAAAgQ stolen old 1024 admin key\n', 'test')
    check(not pk['body'] and len(pk['warnings']) == 1, 'parse_key_iocs: an RSA-1024 header is a warning, not a body IOC %r' % (pk,))
    import struct

    def _s(x):
        return struct.pack('>I', len(x)) + x

    def _mp(nb, top=True):
        b = bytearray(rnd.getrandbits(8) for _ in range(nb))
        if top:
            b[0] |= 0x80
        b = bytes(b)
        return _s(b'\0' + b) if b[0] & 0x80 else _s(b)
    rnd = random.Random(2083)
    kinds = {'rsa 3000 bits (size not listed)': lambda: _s(b'ssh-rsa') + _s(b'\x01\x00\x01') + _mp(375),
             'rsa e=17': lambda: _s(b'ssh-rsa') + _s(b'\x11') + _mp(256),
             'rsa 2047 bits (no pad)': lambda: _s(b'ssh-rsa') + _s(b'\x01\x00\x01') + _mp(256, top=False),
             'dsa 3072': lambda: _s(b'ssh-dss') + _mp(384) + _mp(32) + _mp(384) + _mp(384),
             'ecdsa p384': lambda: _s(b'ecdsa-sha2-nistp384') + _s(b'nistp384') + _s(b'\x04' + bytes(rnd.getrandbits(8) for _ in range(96))),
             'ed25519 certificate': lambda: _s(b'ssh-ed25519-cert-v01@openssh.com') + _s(bytes(rnd.getrandbits(8) for _ in range(32))) + _mp(32)}
    bad = []
    for k, f in sorted(kinds.items()):
        keys = [base64.b64encode(f()).decode() for _ in range(40)]
        cp = os.path.commonprefix(keys)
        hc = m.blob_header_chars(keys[0])
        if m.body_prefix_specific(cp) or m.body_prefix_specific(keys[0][:hc + 5]) or not m.body_prefix_specific(keys[0][:len(cp) + 6]):
            bad.append((k, cp, hc))
    check(not bad, 'body_prefix_specific: the shared start of 40 keys of a kind the list lacks is refused, 6 more characters '
          'of one key pass %s' % bad)
    check(all(m.blob_header_chars(h + 'A' * 8) == len(h) for h in m.KEY_BODY_HEADERS),
          'every KEY_BODY_HEADERS entry is exactly the shared start blob_header_chars computes')
    sh = re.search(r'\nKEY_BODY_HEADERS="([^"]*)"', open(os.path.join(os.path.dirname(TOOL), 'ebury-common.sh')).read())
    check(sh is not None and sorted(sh.group(1).split()) == sorted(m.KEY_BODY_HEADERS),
          'ebury-common.sh KEY_BODY_HEADERS is the same list as the tool (body_prefix_ok = body_prefix_specific)')


def test_208_key_iocs_file(m):
    print('--- 2.0.8: --key-iocs FILE: kinds, key-body prefixes, comments, malformed lines (warning, ignored)')
    keys, fps = _keys(208, 5)
    body3 = keys[3][20:34]                          # 'AAAAI...' right after the ed25519 type header
    lines = ['# site key IOCs (synthetic test values)', '',
             '%s stolen TEST stolen' % fps[0][:14],
             '  %s review' % fps[1][:12],                                  # no label
             '%s attacker TEST attacker with from' % fps[2][:16],
             '%s stolen TEST body stolen' % body3,
             'SHA256:Ab stolen too short',
             'SHA256:abcd bogus unknown kind',
             'SHA256:abcd',
             'sha256:abcd stolen lowercase tag',
             'AAAAshort stolen short body',
             'SHA256:ab$d stolen bad character',
             'since 2026-02-30',
             'since soon',
             'AAAAC3NzaC1lZDI1NTE5 stolen inside the ed25519 header',
             'AAAAC3NzaC1lZDI1NTE5AAAAIabc stolen only 3 characters past the header']
    mm = load()
    mm.tool_dir = lambda: '/root/ebury-cure'
    w = make(mm, 'kio')
    w.write('/root/site/kio', '\n'.join(lines) + '\n', 0o600)
    w.write('/root/.ssh/authorized_keys', 'ssh-ed25519 %s a@b\nssh-ed25519 %s c@d\nfrom="10.0.0.1" ssh-ed25519 %s e@f\n'
            'from="10.0.0.2" ssh-ed25519 %s g@h\nssh-ed25519 %s i@j\n' % tuple(keys))
    rc, o = run(mm, ['--verify', '--key-iocs', '/root/site/kio', '--report', '/root/r.json'] + EXP)
    rep = _rep(w)
    ak = rep['state']['authorized_keys']
    hits = dict((h['what'], h) for h in ak['operator_key_hits'])
    check(hits.get('TEST stolen (site key-iocs)', {}).get('kind') == 'stolen', 'stolen prefix without from=: hard hit')
    check(any('unlabelled review key (site key-iocs) (%s' % fps[1][:12] in x for x in ak['review']) and
          not any('review' in h for h in hits), 'review prefix without a label: review item "unlabelled review key"')
    check(hits.get('TEST attacker with from (site key-iocs)', {}).get('from_restricted') is True,
          'attacker prefix: hard hit even on a from= line')
    check(any('TEST body stolen (site key-iocs) is present (restricted by from=)' in x for x in ak['review']) and
          'TEST body stolen (site key-iocs)' not in hits, 'key-body prefix, kind stolen, from= line: review item')
    check(len(hits) == 2 and not any(fps[4][:12] in x for x in ak['review']), 'the unlisted key gives nothing')
    check(len(ak['warnings']) == 10 and all(' ignored' in x for x in ak['warnings']) and
          ['line %d ignored' % n in ' '.join(ak['warnings']) for n in range(7, 17)] == [True] * 10 and
          sum('inside a key-type header' in x for x in ak['warnings']) == 2,
          'the 10 malformed lines (7-16, two too-generic key bodies) are warnings and ignored (%d)' % len(ak['warnings']))
    check('    warning: /root/site/kio line 7 ignored' in o and
          'info: site key IOCs from /root/site/kio: 3 fingerprint prefix(es), 1 key-body prefix(es); 10 line(s) ignored' in o,
          'warnings and the summary are printed')
    check('info: first infection date not set' in o and not any('modified' in x for x in ak['review']),
          'no valid since line: the first-infection check is skipped, with an info line')
    check(rc == 2 and any('stolen key in /root/.ssh/authorized_keys: TEST stolen (site key-iocs)' == x for x in rep['hard']) and
          any('TEST body stolen' in t for _k, t in rep['soft']) and rep['key_iocs']['file'] == '/root/site/kio',
          '--verify: the stolen hit is hard, the review items soft; the report records the file')
    rc, o = run(mm, ['--verify', '--report', '/root/r2.json'] + EXP)
    ak = _ak(w, '/root/r2.json')
    check(not any('site key-iocs' in h['what'] for h in ak['operator_key_hits']) and not any('site key-iocs' in x for x in ak['review'])
          and 'info: no site key IOCs (/root/ebury-cure/key-iocs absent): only the built-in attacker keys are matched' in o,
          'without the file none of these keys is flagged (they are not built in); an info line says so')


def test_208_default_file_since(m):
    print('--- 2.0.8: key-iocs next to the tool, its since line, --since override')
    keys, fps = _keys(2081, 1)
    june = 1780272000                                # 2026-06-01 00:00 UTC
    mm = load()
    mm.tool_dir = lambda: '/root/ebury-cure'
    w = make(mm, 'kio-def')
    w.write(KIO, 'since 2020-01-01\n%s stolen TEST default-file key\n' % fps[0][:14], 0o600)
    w.write('/root/.ssh/authorized_keys', 'ssh-ed25519 %s a@b\n' % keys[0])
    os.utime(w.P('/root/.ssh/authorized_keys'), (june, june))
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    ak = _ak(w)
    check(any(h['what'] == 'TEST default-file key (site key-iocs)' for h in ak['operator_key_hits']),
          'the key-iocs file next to the tool is read without --key-iocs')
    check('review: /root/.ssh/authorized_keys modified 2026-06-01 00:00:00Z (after the first infection 2020-01-01)' in o and
          'info: first infection 2020-01-01 (from /root/ebury-cure/key-iocs)' in o,
          'its since line: a root authorized_keys modified after that date is a review item')
    rc, o = run(mm, ['--watch', '0', '--since', '2026-07-01', '--report', '/root/r.json'] + EXP)
    check(not any('modified' in x for x in _ak(w)['review']) and 'info: first infection 2026-07-01 (from --since)' in o,
          '--since overrides the file (a later date: not modified since)')
    rc, o = run(mm, ['--verify', '--since', '2026-04-01', '--report', '/root/r.json'] + EXP)
    check(any('after the first infection 2026-04-01' in t for _k, t in _rep(w)['soft']),
          '--verify: the modified-since item is soft (baselinable), dated by --since')
    w.write(KIO, 'since 2026-06-15\nsince 2020-01-01\n', 0o600)
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    ak = _ak(w)
    check(any('after the first infection 2020-01-01' in x for x in ak['review']) and
          any('2 different "since" lines; the earliest (2020-01-01) is used' in x for x in ak['warnings']),
          'several since lines: the earliest is used, with a warning')
    os.remove(w.P(KIO))
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    ak = _ak(w)
    check(not any('modified' in x for x in ak['review']) and not ak['operator_key_hits'] and
          any('first infection date not set' in x and 'is skipped' in x for x in ak['info']),
          'no file, no --since: the check is skipped and the report says so (info)')
    rc, o = run(mm, ['--watch', '0', '--since', '2026-04-01', '--report', '/root/r.json'] + EXP)
    check(any('after the first infection 2026-04-01' in x for x in _ak(w)['review']), '--since alone, without any key IOC file')


def test_208_refusals(m):
    print('--- 2.0.8: an unusable key IOC file refuses the run; bad --since / --key-iocs are argument errors')
    for name, setup, want in (
            ('kio-missing', None, 'key IOC file /root/nope not found'),
            ('kio-link', lambda w: (w.write('/root/elsewhere', 'since 2020-01-01\n'), w.link('/root/elsewhere', KIO)),
             'key IOC file %s is not a regular file (symlink)' % KIO),
            ('kio-dir', lambda w: os.makedirs(w.P(KIO)), 'key IOC file %s is not a regular file (mode 40' % KIO),
            ('kio-gw', lambda w: w.write(KIO, 'since 2020-01-01\n', 0o664),
             'key IOC file %s must be owned by root and writable only by root (uid 0, mode 664)' % KIO)):
        mm = load()
        mm.tool_dir = lambda: '/root/ebury-cure'
        w = make(mm, name)
        if setup:
            setup(w)
        extra = ['--key-iocs', '/root/nope'] if setup is None else []
        rc, o = run(mm, ['--verify', '--report', '/root/r.json'] + extra + EXP)
        check(rc == 2 and ('RESULT: REFUSED (%s' % want) in o and 'nothing was scanned or changed' in o and
              not os.path.exists(w.P('/root/r.json')), '%s: REFUSED before the scan (rc %s)' % (name, rc))
    mm = load()
    mm.tool_dir = lambda: '/root/ebury-cure'
    w = make(mm, 'kio-uid')
    w.write(KIO, 'since 2020-01-01\n', 0o600)
    o_lstat = mm.r_lstat

    def lstat_(p):
        st = o_lstat(p)
        if st is not None and p == KIO:
            st = dict(st, uid=1000)
        return st
    mm.r_lstat = lstat_
    rc, o = run(mm, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/qk'] + EXP)
    check(rc == 2 and 'must be owned by root and writable only by root (uid 1000' in o and not os.path.exists(w.P('/root/qk')) and
          os.readlink(w.P('/usr/lib64/libkeyutils.so.1')) == 'libkeyutils.so.1.10.2',
          'a key-iocs owned by another user: --apply refused, nothing changed')
    bad_args = (['--since', '2026-02-30'], ['--since', 'yesterday'], ['--since', '2999-01-01'], ['--since', ''],
                ['--since', '01.01.2020'], ['--key-iocs', ''], ['--key-iocs', '  '])
    res = []
    for a in bad_args:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                mm.parse_args(a)
            res.append((a, 'accepted'))
        except SystemExit as e:
            if e.code != 2:
                res.append((a, e.code))
    check(not res, 'invalid --since / empty --key-iocs are argument errors (exit 2) %s' % res)
    a = mm.parse_args(['--since', ' 2020-01-01 ', '--key-iocs', 'rel/kio'])
    check(a.since == '2020-01-01' and a.since_epoch == 1577836800 and a.key_iocs == os.path.abspath('rel/kio'),
          '--since is stripped and parsed; a relative --key-iocs is made absolute')


def test_208_stdin(m):
    print('--- 2.0.8: the tool piped over stdin (no __file__): no crash, no default key-iocs, --key-iocs still works')
    import subprocess, types
    src = open(TOOL).read()
    mm = types.ModuleType('elc_stdin')
    exec(compile(src, '<stdin>', 'exec'), mm.__dict__)
    check('__file__' not in mm.__dict__ and mm.tool_dir() is None, 'no __file__: tool_dir() is None (no NameError)')
    mm.__file__ = '<stdin>'
    check(mm.tool_dir() is None, "__file__ '<stdin>': tool_dir() is None")
    del mm.__file__
    keys, fps = _keys(2082, 1)
    w = make(mm, 'stdin')
    w.write(KIO, '%s stolen TEST next to nothing\n' % fps[0][:14], 0o600)
    w.write('/root/site/kio', '%s stolen TEST stdin key\n' % fps[0][:14], 0o600)
    w.write('/root/.ssh/authorized_keys', 'ssh-ed25519 %s a@b\n' % keys[0])
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    ak = _ak(w)
    check('RESULT:' in o and not ak['operator_key_hits'] and
          "info: no site key IOCs: the tool's own path is unknown (piped over stdin?); pass --key-iocs FILE" in o,
          'piped: the run completes, no key-iocs is guessed, an info line says so')
    rc, o = run(mm, ['--watch', '0', '--key-iocs', '/root/site/kio', '--report', '/root/r.json'] + EXP)
    check(any(h['what'] == 'TEST stdin key (site key-iocs)' for h in _ak(w)['operator_key_hits']), 'piped: --key-iocs FILE works')
    if sys.platform.startswith('linux'):
        print('skip: the real stdin run is only made off Linux (it must not scan this machine)')
    else:
        p = subprocess.Popen([sys.executable, '-I', '-', '--verify'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
        so = p.communicate(src.encode())[0].decode('utf-8', 'replace')
        check(p.returncode == 4 and 'RESULT: SKIPPED' in so and 'Traceback' not in so,
              'python3 -I - < tool: imports from stdin and exits SKIPPED off Linux (rc %s)' % p.returncode)



# ------------------------------------------------------------ 2.0.9 (16.12.2026): Ebury 1.8.5, comment lines
LIBC9, IMP9 = '/usr/lib64/libc.so.6', '/usr/lib64/libkeyutils.so.1.10.2'


def test_209_ebury_185(m):
    print('--- 2.0.9: Ebury 1.8.5 (67480 B, helper socket @tmp-l0UBpc2Emb, helper names blockdev/insmod)')
    e = dict(name='libkeyutils.so.1.7', mode=0o100755, size=67480,
             elf=dict(ok=True, hooked=[], soname='libkeyutils.so.1', error=None))
    m.classify_entry(e, dict(hwcap=False, rel='/usr/lib64'))
    check(e['class'] == 'implant' and 'size 67480 B = known implant generation' in e['reasons'],
          'a genuine-named, hook-less 67480 B file is classed implant by its size')
    check('@tmp-l0UBpc2Emb' in m.IOC_SOCK_KNOWN and bool(m.IOC_SOCK_RE.match('@tmp-l0UBpc2Emb')),
          '@tmp-l0UBpc2Emb is a known helper socket')
    check(set(('blockdev', 'insmod', 'kmod')) <= m.MASQUERADE, 'the 1.8.5 helper names are look-alike names')
    mm = load()
    w = make(mm, 's185')
    # the 1.8.5 layout: the hidden setuid .2 file of the 1.8.4a build, 67480 B (rewritten in place: same inode)
    w.write(IMP9, v1.build_elf('libkeyutils.so.1', v1.IMPLANT_EXPORTS, pad_to=67480), 0o4755)
    w.write('/proc/net/unix', open(w.P('/proc/net/unix')).read().replace('@tmp-AXavD9MZ6M', '@tmp-l0UBpc2Emb'))
    # the helper as seen after the re-infections: comm systemd-udevd, exe udevadm, in the root login's session scope
    shutil.rmtree(w.P('/proc/751'))
    w.proc(751, 'systemd-udevd', exe='/usr/bin/udevadm', cg='/user.slice/user-0.slice/session-9.scope', maps=[LIBC9, IMP9],
           fds={'3': 'socket:[777]'})
    # a look-alike: insmod (exe kmod) with the implant, ppid 1, in the same session, no socket
    w.proc(1850, 'insmod', exe='/usr/bin/kmod', cg='/user.slice/user-0.slice/session-9.scope', maps=[LIBC9, IMP9])
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    rep = _rep(w)
    c, la = _kp(rep, 751), _kp(rep, 1850)
    check('size 67480 B = known implant generation' in o and 'PLAN move %s ' % IMP9 in o,
          'dry run: the 67480 B .2 file is an implant (size reason) and is planned for quarantine')
    check('[unknown-socket]' not in o and c.get('cls') == 'helper' and c.get('auto') and c.get('signal') == mm.SIGKILL,
          'the owner of @tmp-l0UBpc2Emb that maps the implant is an AUTO helper, not unknown-socket (%s)' % dict(
              (k, c.get(k)) for k in ('cls', 'auto', 'signal')))
    check(la.get('cls') == 'look-alike' and not la.get('auto'),
          'insmod running as kmod with the implant, ppid 1, in a root session: a manual look-alike (%s)' % dict(
              (k, la.get(k)) for k in ('cls', 'auto')))
    rc, o = run(mm, ['--apply', '--kill-helpers', '--watch', '0', '--qdir', '/root/q185'] + EXP)
    st = [s_ for p, s_ in w.sigs if p == 751]
    check(st == [mm.SIGSTOP, mm.SIGKILL] and not [1 for p, _s in w.sigs if p == 1850],
          'kill run: helper 751 stopped then SIGKILLed without a token; the look-alike 1850 untouched (%s)' % st)


def _old_preload_values(text):
    # the 2.0.8 parser, kept here only to show that the fixture reproduces the false value
    vals = []
    for mt in re.finditer(r'\bLD_(?:PRELOAD|AUDIT)\s*=\s*"?([^"\n]*)', text):
        vals += [x for x in re.split(r'[\s:]+', mt.group(1)) if x]
    return vals


# modelled on the commented example near the end of MariaDB's stock mariadb.service (shortened, reworded)
MARIA_UNIT = ('[Unit]\nDescription=MariaDB database server (test copy)\n\n[Service]\nType=notify\n'
              'ExecStart=/usr/sbin/mariadbd $MYSQLD_OPTS\n\n'
              '# Provide the location of the shared library (in LD_LIBRARY_PATH) and library name (in LD_PRELOAD).\n'
              '# Environment="LD_LIBRARY_PATH=/path1 /path2" "LD_PRELOAD=\n#\n'
              '# Flush caches. previously [mysqld_safe] flush-caches=1\n# ExecStartPre=sync\n')


def test_209_unit_comments(m):
    print('--- 2.0.9: LD_PRELOAD / LD_AUDIT in a whole-line comment is not a setting (stock mariadb.service)')
    pv = lambda t, q=True: m.preload_values(m.uncomment(t, q))
    check(_old_preload_values(MARIA_UNIT) == ['#'], 'the fixture reproduces 2.0.8: the next comment line was the value')
    check(pv(MARIA_UNIT, False) == [] and not re.search(r'\bLD_(PRELOAD|AUDIT)\b', m.uncomment(MARIA_UNIT, False)),
          'commented MariaDB example: no LD_ name left, no value')
    check(pv('Environment=LD_PRELOAD=/usr/lib64/libkeyutils.so.1\n# LD_AUDIT=/x.so\n  ; LD_AUDIT=/y.so\n', False) ==
          ['/usr/lib64/libkeyutils.so.1'], "a real Environment= line is still read; '#' and ';' comment lines are not")
    check(m.preload_values('LD_PRELOAD=\n/tmp/x.so\n') == [] and m.preload_values('LD_AUDIT =  \t/a.so:/b.so\n') ==
          ['/a.so', '/b.so'], 'a value never continues on the next line; blanks around = still allowed')
    check(pv('Environment=FOO=1 \\\n# LD_PRELOAD=/x.so\n', False) == ['/x.so'],
          'a comment line that continues a setting (systemd 219 appends it) still counts')
    check(pv('Environment="LD_PRELOAD=\\\n/x.so"\n', False) == ['/x.so'], 'a value continued with a backslash is joined')
    check(pv('# a note \\\nEnvironment=LD_PRELOAD=/x.so\n', False) == ['/x.so'],
          'a comment line that ends in a backslash does not swallow the next setting')
    check(pv('X="\n#" ; export LD_PRELOAD=/x.so\n') == ['/x.so'] and pv('X="a"\n# export LD_PRELOAD=/x.so\n') == [],
          'shell files: a comment line inside an open quote counts, after a closed one it does not')
    check(pv("umask 022  # don't change\n# export LD_PRELOAD=/x.so\n") == [] and
          pv('X="a #b\n# LD_PRELOAD=/x.so"\n') == ['/x.so'],
          "shell files: an apostrophe in a trailing comment opens no quote; a '#' inside a quote is not a comment")
    mm = load()
    w = make(mm, 'maria')
    w.write('/usr/lib/systemd/system/mariadb.service', MARIA_UNIT)
    w.write('/etc/systemd/system/evil.service', '[Service]\nEnvironment=LD_PRELOAD=/usr/lib64/libkeyutils.so.1\n')
    w.write('/etc/environment', 'LANG=C\n# LD_PRELOAD=/opt/old/libjemalloc.so\n')
    w.write('/etc/profile.d/old-malloc.sh', '# export LD_PRELOAD=/opt/old/libjemalloc.so\n')
    rc, o = run(mm, ['--watch', '0', '--report', '/root/r.json'] + EXP)
    rep = _rep(w)
    check('mariadb.service sets LD_' not in o and '/etc/environment sets' not in o and 'old-malloc.sh sets' not in o,
          'dry run: the commented MariaDB unit, /etc/environment and profile.d lines are silent')
    check('!! PERSISTENCE systemd unit /etc/systemd/system/evil.service sets LD_PRELOAD/LD_AUDIT=/usr/lib64/libkeyutils.so.1' in o
          and any('evil.service' in x for x in rep['hard']) and not any('mariadb' in x for x in rep['hard']),
          'a real LD_PRELOAD unit is still a hard finding, the MariaDB unit is not')


def _guard(t, mm):
    try:
        t(mm)
    except Exception as e:                           # a crash counts as a failure, the other tests still run
        import traceback
        traceback.print_exc()
        check(False, '%s crashed: %r' % (t.__name__, e))


if __name__ == '__main__':
    os.makedirs(T, exist_ok=True)
    m = load()
    test_hash(m)
    v1.test_elf(m)
    v1.test_trampoline(m)
    for t in (test_flow, test_more, test_purepython_mode, test_ssh_residents, test_init_helper, test_ns_root_path):
        m = load()
        t(m)
    for t in (test_206_sizes, test_206_known_bad, test_206_companion, test_206_maps_companion, test_206_keys,
              test_206_pkg_cmdline, test_206_user_transient, test_206_missing_link, test_206_review_user_el7,
              test_206_review_untrusted_reads, test_206_review_ns_companion, test_208_builtin, test_208_key_iocs_file,
              test_208_default_file_since, test_208_refusals, test_208_stdin, test_209_ebury_185,
              test_209_unit_comments):
        _guard(t, load())
    print('FAILED: %d' % check.failed if check.failed else 'ALL PASSED')
    shutil.rmtree(T)
    sys.exit(1 if check.failed else 0)              # 2.0.8: a failing run also fails the exit status
