# Prints Ebury IOC abstract unix sockets (raw syscalls; libc hooks cannot hide them). Prints nothing when clean.
import ctypes, os, platform, re, sys
NR = {'x86_64': (257, 0, 3), 'aarch64': (56, 63, 57)}.get(platform.machine())
if not NR: sys.exit(0)
libc = ctypes.CDLL(None, use_errno=True); sc = libc.syscall; sc.restype = ctypes.c_long
fd = sc(NR[0], -100, b'/proc/net/unix', os.O_RDONLY, 0)
if fd < 0: print('cannot open /proc/net/unix'); sys.exit(0)
data = b''; buf = ctypes.create_string_buffer(65536)
while True:
    n = sc(NR[1], fd, buf, 65536)
    if n <= 0: break
    data += buf.raw[:n]
sc(NR[2], fd)
pat = re.compile(r'^@(event|tmp)-[A-Za-z0-9]{10}$|^@UDEV-[A-Za-z0-9]{6,12}$')   # @UDEV-: libkeystats helper (30.11.2026)
hits = sorted(set(f[-1] for f in (l.split() for l in data.decode('latin1').splitlines()[1:]) if len(f) >= 8 and pat.match(f[-1])))
if hits: print(' '.join(hits))
