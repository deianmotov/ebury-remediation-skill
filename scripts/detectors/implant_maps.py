# READ-ONLY. Raw-syscall read of /proc/*/maps for EVERY process (all mount namespaces, containers, qemu, CageFS):
# prints processes that map an Ebury-family implant. Prints 'RESULT: clean' or 'RESULT: MAPPED n'.
import ctypes, os, platform, re, sys
NR = {'x86_64': dict(openat=257, read=0, close=3, getdents64=217),
      'aarch64': dict(openat=56, read=63, close=57, getdents64=61)}.get(platform.machine())
if not NR: print('RESULT: SKIPPED arch'); sys.exit(0)
libc = ctypes.CDLL(None, use_errno=True); sc = libc.syscall; sc.restype = ctypes.c_long
def rread(p):
    fd = sc(NR['openat'], -100, p.encode(), os.O_RDONLY, 0)
    if fd < 0: return None
    out = []; buf = ctypes.create_string_buffer(65536)
    while True:
        n = sc(NR['read'], fd, buf, 65536)
        if n <= 0: break
        out.append(buf.raw[:n])
    sc(NR['close'], fd); return b''.join(out).decode('latin-1')
def rlist(p):
    fd = sc(NR['openat'], -100, p.encode(), os.O_RDONLY | os.O_DIRECTORY, 0)
    if fd < 0: return []
    names = []; buf = ctypes.create_string_buffer(65536)
    while True:
        n = sc(NR['getdents64'], fd, buf, 65536)
        if n <= 0: break
        off = 0
        while off < n:
            reclen = ctypes.c_ushort.from_buffer_copy(buf.raw[off + 16:off + 18]).value
            name = buf.raw[off + 19:off + reclen].split(b'\0', 1)[0].decode('latin-1')
            names.append(name); off += reclen
    sc(NR['close'], fd); return names
pat = re.compile(r'libkeyutils\.so\.1\.[0-9]+\.2( \(deleted\))?$|libllz564|libkeystats|/quarantine/|ebury', re.I)   # EBURY-QUARANTINED-* fallback names too
hits = []; total = 0
for pid in rlist('/proc'):
    if not pid.isdigit(): continue
    m = rread('/proc/%s/maps' % pid)
    if m is None: continue
    total += 1
    libs = set()
    for l in m.splitlines():
        f = l.split(None, 5)
        if len(f) == 6 and pat.search(f[5]): libs.add(f[5].strip())
    if libs:
        st = rread('/proc/%s/stat' % pid) or ''
        comm = st[st.find('(') + 1:st.rfind(')')] if '(' in st else '?'
        cg = (rread('/proc/%s/cgroup' % pid) or '').strip().splitlines()
        cg = cg[-1].split(':', 2)[-1] if cg else '?'
        hits.append('MAPPED pid=%s comm=%s cgroup=%s libs=%s' % (pid, comm, cg[-60:], ','.join(sorted(libs))))
for h in hits[:40]: print(h)
print('RESULT: %s (%d processes read)' % (('MAPPED %d' % len(hits)) if hits else 'clean', total))
