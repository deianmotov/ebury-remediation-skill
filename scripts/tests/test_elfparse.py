# Offline test of scripts/analysis/elfparse.py (03.12.2026) on synthetic ELF64 files built here (a few hundred bytes of
# headers and tables, no code, nothing is executed). Covers objects without DT_HASH/DT_GNU_HASH (no symbol count) and
# without DT_SYMTAB: relocations and init/fini arrays must still be listed, never an IndexError/KeyError.
#   python3 scripts/tests/test_elfparse.py
import json, os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
EP = os.path.join(HERE, '..', 'analysis', 'elfparse.py')
sys.path.insert(0, os.path.dirname(EP))
import elfparse

STR, SYM, HASH, RELA, JMP, INIT, DYN, SIZE = 0x100, 0x140, 0x1c0, 0x200, 0x300, 0x380, 0x400, 0x500

def build(path, tags, rela=(), jmprel=(), init=(0, 0), with_hash=False):
    b = bytearray(SIZE)
    b[0:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    struct.pack_into('<HHIQQQIHHHHHH', b, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    struct.pack_into('<IIQQQQQQ', b, 64, 1, 5, 0, 0, 0, SIZE, SIZE, 0x1000)            # PT_LOAD: the whole file at va 0
    struct.pack_into('<IIQQQQQQ', b, 120, 2, 6, DYN, DYN, DYN, 0x100, 0x100, 8)        # PT_DYNAMIC
    s = b'\0foo\0bar\0libc.so.6\0'
    b[STR:STR + len(s)] = s
    struct.pack_into('<IBBHQQ', b, SYM + 24, 1, 0x12, 0, 1, 0x10, 0)                   # foo, GLOBAL FUNC
    struct.pack_into('<IBBHQQ', b, SYM + 48, 5, 0x12, 0, 1, 0x20, 0)                   # bar
    if with_hash:
        struct.pack_into('<IIII', b, HASH, 1, 3, 0, 0)                                 # nbucket 1, nchain 3
    for i, (off, info, add) in enumerate(rela):
        struct.pack_into('<QQq', b, RELA + 24 * i, off, info, add)
    for i, (off, info, add) in enumerate(jmprel):
        struct.pack_into('<QQq', b, JMP + 24 * i, off, info, add)
    struct.pack_into('<QQ', b, INIT, *init)
    d = list(tags) + [(0, 0)]
    for i, (t, v) in enumerate(d):
        struct.pack_into('<qQ', b, DYN + 16 * i, t, v)
    open(path, 'wb').write(bytes(b))

fails = 0
def check(ok, name):
    global fails
    print('%s  %s' % ('PASS' if ok else 'FAIL', name))
    if not ok:
        fails += 1

def run_modes(path):
    res = {}
    for mode in ('all', 'json'):
        p = subprocess.Popen([sys.executable, '-I', EP, path, mode], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        res[mode] = (p.returncode if p.wait() is not None else None, p.stdout.read().decode('utf-8', 'replace'))
        p.stdout.close()
    return res

W = tempfile.mkdtemp(prefix='elfparse-test-')
try:
    JS = (INIT, (1 << 32) | 7, 0)          # JUMP_SLOT against symbol 1
    RELATIVE = (INIT, 8, 0x1234)            # R_X86_64_RELATIVE for init_array[0]
    # A: DT_SYMTAB and DT_JMPREL, no hash table: the symbol count is unknown
    a = os.path.join(W, 'nohash.so')
    build(a, [(5, STR), (10, 20), (6, SYM), (11, 24), (23, JMP), (2, 24), (20, 7), (7, RELA), (8, 24), (9, 24),
              (25, INIT), (27, 16)], rela=[RELATIVE], jmprel=[JS])
    e = elfparse.Elf(a)
    try:
        r = e.relocs(); ok = True
    except Exception as x:
        r = []; ok = False; print('      %r' % x)
    check(ok, 'no hash table: relocs() does not raise')
    check([x['sym'] for x in r if x['table'] == 'JMPREL'] == ['sym#1'], 'no hash table: the JUMP_SLOT symbol shows as sym#1')
    check(e.init_array() == {'init_array': [0x1234, 0]}, 'no hash table: init_array from the RELATIVE relocation')
    m = run_modes(a)
    check(m['all'][0] == 0 and 'Traceback' not in m['all'][1] and 'sym=sym#1' in m['all'][1], 'no hash table: "all" mode runs')
    check(m['json'][0] == 0 and json.loads(m['json'][1])['init']['init_array'][0] == 0x1234, 'no hash table: "json" mode runs')
    # B: init array and RELA, no DT_SYMTAB at all
    b = os.path.join(W, 'nosymtab.so')
    build(b, [(5, STR), (10, 20), (7, RELA), (8, 24), (9, 24), (25, INIT), (27, 16)], rela=[RELATIVE])
    e = elfparse.Elf(b)
    try:
        ia = e.init_array(); ok = True
    except Exception as x:
        ia = {}; ok = False; print('      %r' % x)
    check(ok and ia == {'init_array': [0x1234, 0]}, 'no DT_SYMTAB: init_array() does not raise and resolves the slot')
    m = run_modes(b)
    check(m['all'][0] == 0 and 'no dynamic symbol table' in m['all'][1] and 'Traceback' not in m['all'][1], 'no DT_SYMTAB: "all" mode runs')
    check(m['json'][0] == 0 and json.loads(m['json'][1])['relocs'][0]['type'] == 'R_X86_64_RELATIVE', 'no DT_SYMTAB: "json" lists the relocation')
    # C: control with DT_HASH: real symbol names
    c = os.path.join(W, 'hash.so')
    build(c, [(5, STR), (10, 20), (6, SYM), (11, 24), (4, HASH), (23, JMP), (2, 24), (20, 7)], jmprel=[JS], with_hash=True)
    e = elfparse.Elf(c)
    check([x['name'] for x in e.symbols()] == ['', 'foo', 'bar'], 'with DT_HASH: three symbols')
    check([x['sym'] for x in e.relocs()] == ['foo'], 'with DT_HASH: the JUMP_SLOT symbol is named')
finally:
    for f in os.listdir(W):
        os.unlink(os.path.join(W, f))
    os.rmdir(W)
print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
