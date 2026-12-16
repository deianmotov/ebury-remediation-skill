#!/usr/bin/env python3
# decblob.py -- decrypt the encrypted config blob of an Ebury libkeyutils implant (static, bytes only).
# RUN ONLY ON THE ISOLATED EVIDENCE HOST (no outbound traffic), never on a fleet host. The sample is read as bytes;
# it is never executed, loaded or imported.
#
# The implant's constructor decrypts a config blob (the names of the functions it resolves at run time) with a 32-bit
# LCG, one dword at a time:  x = (x * MULT + ADD) mod 2^32 ; dword ^= x   (MULT 0x41c64e6d, ADD 0x3039).
# Known builds (file offset, length, seed):
#   1.8.4a (64600 bytes)  0xdfa0  0x151c  0xcf4ffdb1
#   1.8.3  (63368 bytes)  0xdb40  0x14ac  0xf8d89d2a
# A sample of another size, or one whose blob does not decrypt to readable libc/libcrypto names with these values, is
# an UNKNOWN build: analyse it (DecompileAll.java, elfparse.py) before calling a host cleaned.
#
#   decblob.py SAMPLE OUT_DIR [--preset 1.8.4a|1.8.3 | --offset 0x.. --length 0x.. --seed 0x..] [--mult 0x..] [--add 0x..]
# Writes OUT_DIR/<sample>.blob-<offset>.bin (never overwrites) and prints the readable strings with their offsets.
# Without --preset/--offset it tries both known presets and reports which one decrypts to readable names.
from __future__ import print_function
import argparse, os, re, struct, sys

PRESETS = {'1.8.4a': (0xdfa0, 0x151c, 0xcf4ffdb1), '1.8.3': (0xdb40, 0x14ac, 0xf8d89d2a)}
MULT, ADD = 0x41c64e6d, 0x3039
KNOWN = (b'mprotect', b'fork', b'execve', b'readlink', b'getenv', b'waitpid')   # names the known builds resolve

def decrypt(data, off, n, seed, mult=MULT, add=ADD):
    if off < 0 or n <= 0 or off + n > len(data):
        raise ValueError('blob 0x%x+0x%x is outside the file (0x%x bytes)' % (off, n, len(data)))
    x = seed & 0xffffffff
    res = bytearray()
    full = n - n % 4
    for i in range(0, full, 4):
        x = (x * mult + add) & 0xffffffff
        res += struct.pack('<I', struct.unpack_from('<I', data, off + i)[0] ^ x)
    if n % 4:                                   # a tail shorter than a dword: XOR with the low bytes of the next x
        x = (x * mult + add) & 0xffffffff
        k = struct.pack('<I', x)
        res += bytearray(bytearray(data[off + full:off + n])[j] ^ bytearray(k)[j] for j in range(n % 4))
    return bytes(res)

def score(blob):
    return sum(1 for k in KNOWN if k in blob)

def main():
    ap = argparse.ArgumentParser(description='Decrypt an Ebury config blob (static; evidence host only).')
    ap.add_argument('sample'); ap.add_argument('out_dir')
    ap.add_argument('--preset', choices=sorted(PRESETS))
    ap.add_argument('--offset'); ap.add_argument('--length'); ap.add_argument('--seed')
    ap.add_argument('--mult', default=hex(MULT)); ap.add_argument('--add', default=hex(ADD))
    a = ap.parse_args()
    with open(a.sample, 'rb') as f:
        data = f.read()
    mult, add = int(a.mult, 16), int(a.add, 16)
    if a.offset or a.length or a.seed:
        if not (a.offset and a.length and a.seed):
            ap.error('--offset, --length and --seed go together')
        cands = [('custom', (int(a.offset, 16), int(a.length, 16), int(a.seed, 16)))]
    elif a.preset:
        cands = [(a.preset, PRESETS[a.preset])]
    else:
        cands = sorted(PRESETS.items())
    print('%s: %d bytes' % (a.sample, len(data)))
    best = None
    for name, (off, n, seed) in cands:
        try:
            blob = decrypt(data, off, n, seed, mult, add)
        except ValueError as e:
            print('  %-7s %s' % (name, e)); continue
        s = score(blob)
        print('  %-7s offset 0x%x length 0x%x seed 0x%08x: %d/%d known names' % (name, off, n, seed, s, len(KNOWN)))
        if best is None or s > best[0]:
            best = (s, name, off, blob)
    if best is None:
        print('RESULT: no blob decrypted (offsets outside the file): UNKNOWN build'); return 2
    s, name, off, blob = best
    if not os.path.isdir(a.out_dir):
        os.makedirs(a.out_dir, 0o700)
    out = os.path.join(a.out_dir, '%s.blob-0x%x.bin' % (os.path.basename(a.sample), off))
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # never overwrite earlier results
    with os.fdopen(fd, 'wb') as f:
        f.write(blob)
    for m in re.finditer(b'[\x20-\x7e]{3,}', blob):
        print('%#06x %s' % (m.start(), m.group().decode('ascii')))
    print('written: %s' % out)
    if name == 'custom':
        print('RESULT: custom parameters: %d/%d known names in the output' % (s, len(KNOWN)))
    else:
        print('RESULT: %s' % ('matches the %s layout' % name if s >= 3 else
                              'UNKNOWN build (the known seeds/offsets do not decrypt it): analyse before calling the host cleaned'))
    return 0

if __name__ == '__main__':
    sys.exit(main())
