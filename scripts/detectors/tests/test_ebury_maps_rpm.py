# Offline tests for ebury_maps.py's rpm upgrade-remnant rule (01.12.2026). Contacts nothing, needs no Linux:
# the pure functions are lifted out of the detector with ast and run against mocks (the end-to-end path through the
# main loop, holders across processes and allow-maps is in test_ebury_maps_world.py).
#   python3 -I test_ebury_maps_rpm.py [path/to/ebury_maps.py]
# The harness needs Python >= 3.8. The detectors must also run under python2.7 (CentOS 7): before a deploy, run all five
# read-only on one EL7 host or a centos:7 container ('python -E -s ebury_maps.py'), see test_py27_compat.py.
import ast, os, re, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'ebury_maps.py')
WANT_F = {'elf_dyn', 'elf_soname', 'elf_info', 'norm', 'mf', 'rpm_remnant', 'ts', 'upgrade_remnant', 'vdir'}
WANT_V = {'RPM_TMP', 'NEVER', 'IOC_BYTES', 'TID_SLACK', 'SYS', 'TMP', 'SENSITIVE', 'BIG'}
tree = ast.parse(open(SRC).read())
keep = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in WANT_F) or
        (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in WANT_V for t in n.targets))]
assert {n.name for n in keep if isinstance(n, ast.FunctionDef)} == WANT_F, 'functions missing from the detector'
CODE = compile(ast.Module(body=keep, type_ignores=[]), SRC, 'exec')
NS = {'re': re, 'os': os, 'struct': struct, 'time': time}
exec(CODE, NS)
NS2 = {'re': re, 'os': os, 'struct': struct, 'time': time}   # real upgrade_remnant
exec(CODE, NS2)

def elf(soname=None, needed=(b'libc.so.6',), extra=b'', prog=False, et=3):
    # minimal 64-bit LE ELF: PT_LOAD (va == file offset), PT_DYNAMIC, optional PT_INTERP (program), DT_SONAME/DT_NEEDED
    strtab = b'\0'; offs = {}
    for s in ([soname] if soname else []) + list(needed):
        offs[s] = len(strtab); strtab += s + b'\0'
    interp = b'/lib64/ld-linux-x86-64.so.2\0'
    n_ph = 3 if prog else 2
    dyn_off = 64 + 56 * n_ph
    dyn = [(1, offs[s]) for s in needed] + ([(14, offs[soname])] if soname else [])
    str_off = dyn_off + 16 * (len(dyn) + 2)
    dyn += [(5, str_off), (0, 0)]
    dynb = b''.join(struct.pack('<qQ', t, v) for t, v in dyn)
    int_off = str_off + len(strtab)
    end = int_off + len(interp) + len(extra)
    hdr = b'\x7fELF\x02\x01\x01' + b'\0' * 9 + struct.pack('<HHIQQQIHHHHHH', et, 62, 1, 0, 64, 0, 0, 64, 56, n_ph, 64, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 0, 0, 0, end, end, 4096) + \
         struct.pack('<IIQQQQQQ', 2, 6, dyn_off, dyn_off, dyn_off, len(dynb), len(dynb), 8)
    if prog: ph += struct.pack('<IIQQQQQQ', 3, 4, int_off, int_off, int_off, len(interp), len(interp), 1)
    b = hdr + ph + dynb
    return b + b'\0' * (str_off - len(b)) + strtab + interp + extra
PROG = elf(prog=True)
STATIC_PIE = elf(needed=())          # ET_DYN + PT_DYNAMIC, no PT_INTERP, no SONAME, no DT_NEEDED
STATIC_EXEC = elf(needed=(), et=2)   # gcc -static: ET_EXEC

TID = 0x6ac3b9c6                       # 2026-10-05 14:52:54Z, a CentOS 7 transaction id
BEFORE = TID - 86400 * 400             # holder started in 2025
OWNED = {'/usr/bin/bash', '/usr/lib/systemd/systemd-journald', '/usr/lib64/libc-2.17.so', '/usr/lib64/libkrb5.so.3.3',
         '/usr/sbin/rsyslogd', '/usr/lib64/libkeyutils.so.1.5', '/usr/bin/login', '/usr/sbin/sshd', '/usr/lib64/security/pam_unix.so',
         '/usr/lib64/libcrypt-2.17.so', '/usr/libexec/openssh/sftp-server', '/usr/lib64/python2.7/lib-dynload/_io.so', '/usr/bin/sudo'}
STATE = {}
def reset(**kw):
    STATE.clear()
    STATE.update(dict(owned=set(OWNED), tids={p: [TID] for p in OWNED}, start=BEFORE, data=PROG, reads=[], exe={},
                      cur=None, legacy=False))
    if 'cur' not in kw and STATE['data'] is not None and STATE['data'] is not PROG: STATE['cur'] = STATE['data']
    STATE.update(kw); NS['owned'] = STATE['owned']
NS['rpm_install_tids'] = lambda p: STATE['tids'].get(p, [])
NS['pid_start'] = lambda pid: STATE['start'] if not isinstance(STATE['start'], dict) else STATE['start'].get(pid)
def _rb(p, lim=0):
    if not p.startswith('/proc/'):   # the current packaged file (SONAME comparison)
        return STATE['cur'] if STATE['cur'] is not None else STATE['data']
    STATE['reads'].append(p); return STATE['data']
NS['rread_b'] = _rb
NS['exe_is'] = lambda pid, dev, ino: STATE['exe'].get(pid, False)
NS['upgrade_remnant'] = lambda path, pid, rng, dev=None, ino=None: STATE['legacy']
H = [('2954', 'bash', '00400000-004dd000')]

fails = 0
def check(name, ok_expected, path, holders=H, why=None):
    global fails
    for pid, c, r in holders: STATE['exe'].setdefault(pid, STATE.get('runs', True))   # default: a program holder runs it
    ok, msg = NS['rpm_remnant'](path, holders)
    good = (ok == ok_expected) and (why is None or why in msg)
    print('%s  %-64s -> %s: %s' % ('PASS' if good else 'FAIL', name, ok, msg[:120]))
    if not good: fails += 1

print('--- programs')
reset(); check('bash remnant, tid matches, holder from 2025', True, '/usr/bin/bash;6ac3b9c6', why='(program)')
if STATE['reads'] != ['/proc/2954/map_files/400000-4dd000']: print('FAIL  map_files name not normalised: %s' % STATE['reads']); fails += 1
reset(data=elf(et=2)); check('non-PIE ET_EXEC without PT_INTERP is a program too', True, '/usr/bin/bash;6ac3b9c6', why='(program)')
reset(); check('journald remnant', True, '/usr/lib/systemd/systemd-journald;6ac3b9c6')
reset(); check('merged /usr alias /bin/bash -> /usr/bin/bash', True, '/bin/bash;6ac3b9c6')
reset(tids={'/usr/bin/bash': [TID + 5000]}); check('earlier transaction, superseded later', True, '/usr/bin/bash;6ac3b9c6', why='superseded later')
reset(tids={'/usr/bin/bash': [TID - 5000]}); check('suffix newer than the current install', False, '/usr/bin/bash;6ac3b9c6', why='newer than')
reset(tids={}); check('program: rpm gives no INSTALLTID', False, '/usr/bin/bash;6ac3b9c6', why='no INSTALLTID')
reset(); check('unpackaged program path with a plausible suffix', False, '/usr/bin/evil;6ac3b9c6', why='not packaged')
reset(); STATE['exe'] = {'2954': False}
check('program injected into a process that runs something else', False, '/usr/bin/bash;6ac3b9c6', why='runs it as its program')
reset(); check('login is never excused by the rule', False, '/usr/bin/login;6ac3b9c6', why='credential-handling')
reset(); check('sshd', False, '/usr/sbin/sshd;6ac3b9c6', why='credential-handling')
reset(); check('sudo', False, '/usr/bin/sudo;6ac3b9c6', why='credential-handling')
reset(); check('sftp-server under /openssh/', False, '/usr/libexec/openssh/sftp-server;6ac3b9c6', why='credential-handling')
reset(start=TID + 86400); check('every holder started after the transaction', False, '/usr/bin/bash;6ac3b9c6', why='after the transaction')
reset(start={'2954': TID + 86400, '1': BEFORE})
check('one old holder among later forks is enough', True, '/usr/bin/bash;6ac3b9c6', holders=H + [('1', 'x', '00400000-004dd000')])
reset(start={'2954': TID + 86400, '1': BEFORE}); STATE['exe'] = {'2954': True, '1': False}
check('runner is new, the old holder only maps it (review)', False, '/usr/bin/bash;6ac3b9c6', holders=H + [('1', 'x', '7f0000000000-7f0000100000')], why='started before the transaction')
reset(); check('suffix ;ffffffff (a transaction in 2106)', False, '/usr/bin/bash;ffffffff', why='future')
reset(data=STATIC_PIE, cur=PROG); check('static-pie trojan sshd looks like a library (review: high)', False, '/usr/sbin/sshd;6ac3b9c6', why='credential-handling')
reset(data=STATIC_PIE, cur=PROG); STATE['exe'] = {'2954': False}
check('static-pie at a packaged program path, nobody runs it', False, '/usr/bin/bash;6ac3b9c6', why='runs it as its program')
reset(data=STATIC_PIE, cur=PROG); check('static-pie bash run by an old holder (program rules)', True, '/usr/bin/bash;6ac3b9c6', why='(program)')
reset(start=TID + 3600); check('holder started inside the slack window', True, '/usr/bin/bash;6ac3b9c6')
reset(start=None); check('start time unknown', False, '/usr/bin/bash;6ac3b9c6', why='start time unknown')
reset(data=None); check('deleted file unreadable', False, '/usr/bin/bash;6ac3b9c6', why='unreadable')
reset(data=b'#!/bin/sh\necho hi\n'); check('not an ELF', False, '/usr/bin/bash;6ac3b9c6', why='parsable ELF')
reset(data=elf(prog=True, extra=b'xx@tmp-AXavD9MZ6M\0')); check('program carrying the @tmp- socket name', False, '/usr/bin/bash;6ac3b9c6', why='Ebury marker')
reset(data=elf(prog=True, extra=b'/usr/lib64/libkeystats.so\0')); check('program that loads libkeystats', False, '/usr/bin/bash;6ac3b9c6', why='Ebury marker')
reset(data=elf(prog=True, needed=(b'libkeyutils.so.1',))); check('program linking libkeyutils directly (conservative)', False, '/usr/bin/bash;6ac3b9c6', why='Ebury marker')
print('--- libraries')
STATE['runs'] = False
reset(runs=False, data=elf(soname=b'libc.so.6'), cur=elf(soname=b'libc.so.6')); check('glibc remnant, SONAME equals the packaged file', True, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='(library)')
reset(runs=False, data=elf(soname=b'libc.so.6', prog=True), cur=elf(soname=b'libc.so.6', prog=True)); STATE['exe'] = {'2954': False}
check('glibc libc has PT_INTERP and a SONAME: still a library', True, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='(library)')
reset(data=STATIC_PIE, cur=STATIC_PIE); STATE['runs'] = False
check('static-pie under a library path: no SONAME, no DT_NEEDED', False, '/usr/lib64/python2.7/lib-dynload/_io.so;6ac3b9c6', why='does not match')
reset(runs=False, data=elf(), cur=elf()); check('python extension module (no SONAME, no PT_INTERP)', True, '/usr/lib64/python2.7/lib-dynload/_io.so;6ac3b9c6', why='(library)')
reset(runs=False, data=elf(soname=b'libkrb5.so.3', needed=(b'libkeyutils.so.1',)), cur=elf(soname=b'libkrb5.so.3'))
check('krb5 that NEEDs libkeyutils (pre-01.12 behaviour kept)', True, '/usr/lib64/libkrb5.so.3.3;6ac3b9c6')
reset(runs=False, data=elf(soname=b'libcrypt.so.1'), cur=elf(soname=b'libcrypt.so.1')); check('libcrypt (libraries keep the earlier rule)', True, '/usr/lib64/libcrypt-2.17.so;6ac3b9c6')
reset(runs=False, data=elf(), cur=elf()); check('PAM module (library)', True, '/usr/lib64/security/pam_unix.so;6ac3b9c6')
reset(runs=False, data=elf(soname=b'libevil.so.1'), cur=elf(soname=b'libc.so.6')); check('SONAME differs and no packaged sibling', False, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='does not match')
reset(runs=False, data=elf(soname=b'libevil.so.1'), cur=elf(soname=b'libc.so.6'), legacy=True); check('SONAME differs but the earlier sibling rule accepts it', True, '/usr/lib64/libc-2.17.so;6ac3b9c6')
reset(runs=False, data=elf(soname=b'libfoo.so.1'), legacy=True, tids={}); check('unpackaged name, packaged sibling (earlier rule)', True, '/usr/lib64/libfoo.so.1.2;6ac3b9c6')
reset(runs=False, data=elf(soname=b'libfoo.so.1'), legacy=False, tids={}); check('unpackaged name, no sibling', False, '/usr/lib64/libfoo.so.1.2;6ac3b9c6', why='does not match')
reset(runs=False, data=elf(soname=b'libkeyutils.so.1')); check('library SONAME libkeyutils under a packaged name', False, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='implant-family SONAME')
reset(runs=False, data=elf(soname=b'libc.so.6', extra=b'@UDEV-4kAmkRW3\0'), cur=elf(soname=b'libc.so.6')); check('library carrying @UDEV-', False, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='Ebury marker')
reset(runs=False, data=elf(soname=b'libc.so.6'), cur=elf(soname=b'libc.so.6'), start=TID + 86400); check('library: every holder started after the transaction', False, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='after the transaction')
reset(runs=False, data=elf(soname=b'libc.so.6'), cur=elf(soname=b'libc.so.6'), tids={'/usr/lib64/libc-2.17.so': [TID - 1]}); check('library: suffix newer than the install', False, '/usr/lib64/libc-2.17.so;6ac3b9c6', why='newer than')
print('--- names and paths')
reset(); check('libkeyutils name is never excused', False, '/usr/lib64/libkeyutils.so.1.5;6ac3b9c6', why='implant-family')
reset(); check('libkeystats name is never excused', False, '/usr/lib64/libkeystats.so;6ac3b9c6', why='implant-family')
reset(); check('/tmp path', False, '/tmp/bash;6ac3b9c6', why='system path')
reset(); check('outside the system dirs', False, '/opt/x/bash;6ac3b9c6', why='system path')
reset(); check('no rpm suffix', False, '/usr/bin/bash', why='no rpm suffix')
reset(); check('suffix with 7 hex digits', False, '/usr/bin/bash;6ac3b9c', why='no rpm suffix')
reset(); check('uppercase hex suffix', False, '/usr/bin/bash;6AC3B9C6', why='no rpm suffix')
reset(tids={'/usr/bin/bash': [111, TID]}); check('multilib: tid among several owners', True, '/usr/bin/bash;6ac3b9c6')
print('--- upgrade_remnant (unsuffixed deleted mappings, real function)')
U = dict(data=None, exe=False)
NS2['ownedbase'] = {'/usr/lib64': {'libz.so', 'libssl.so'}}; NS2['ownedpat'] = {'/usr/lib64': set()}
NS2['rread_b'] = lambda p, lim=0: U['data']
NS2['exe_is'] = lambda pid, dev, ino: U['exe']
def ucheck(name, expect, path, data, exe=False):
    global fails
    U['data'] = data; U['exe'] = exe
    got = NS2['upgrade_remnant'](path, '9', '00400000-00500000', '08:03', '123')
    good = got == expect
    print('%s  %-64s -> %s' % ('PASS' if good else 'FAIL', name, got))
    if not good: fails += 1
ucheck('libssl.so.3.5.8 old version (SONAME)', True, '/usr/lib64/libssl.so.3.5.8', elf(soname=b'libssl.so.3'))
ucheck('static ET_EXEC implant named libz.so.1.2.6 (review)', False, '/usr/lib64/libz.so.1.2.6', STATIC_EXEC)
ucheck('static-pie implant named libz.so.1.2.6', False, '/usr/lib64/libz.so.1.2.6', STATIC_PIE)
ucheck('PIE program named libz.so.1.2.6', False, '/usr/lib64/libz.so.1.2.6', PROG)
ucheck('library-looking inode that its holder runs as exe', False, '/usr/lib64/libz.so.1.2.6', elf(soname=b'libz.so.1'), exe=True)
ucheck('SONAME-less module that links libc', True, '/usr/lib64/libz.so.1.2.6', elf())
ucheck('libkeyutils SONAME under a sibling name', False, '/usr/lib64/libz.so.1.2.6', elf(soname=b'libkeyutils.so.1'))
ucheck('no packaged sibling', False, '/usr/lib64/libevil.so.1', elf(soname=b'libevil.so.1'))
print('mf:', NS['mf']('7', '7f0000000000-7f0000001000'), NS['mf']('7', 'zz-1'))
print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
