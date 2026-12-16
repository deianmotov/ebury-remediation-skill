#!/usr/bin/env python3
# elfparse.py -- minimal read-only ELF64 (x86_64, little-endian) parser for static analysis of an implant sample.
# RUN ONLY ON THE ISOLATED EVIDENCE HOST (no outbound traffic), never on a fleet host. The sample is read as bytes;
# it is never executed, loaded (no dlopen, no ldd) or imported.
#   elfparse.py SAMPLE [all|json] [OUT_DIR]
# Prints program headers, NEEDED/SONAME, version definitions/needs, init/fini arrays, dynamic symbols (exports show
# which libc functions the implant interposes) and relocations with symbols. With OUT_DIR the report is written to
# OUT_DIR/<sample>.elf.txt (or .json) instead of stdout, and an existing report is never overwritten.
from __future__ import print_function
import sys, struct, json, os

def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]
def i64(b, o): return struct.unpack_from('<q', b, o)[0]

DT = {0:'NULL',1:'NEEDED',2:'PLTRELSZ',3:'PLTGOT',4:'HASH',5:'STRTAB',6:'SYMTAB',7:'RELA',8:'RELASZ',9:'RELAENT',
      10:'STRSZ',11:'SYMENT',12:'INIT',13:'FINI',14:'SONAME',15:'RPATH',20:'PLTREL',23:'JMPREL',25:'INIT_ARRAY',
      26:'FINI_ARRAY',27:'INIT_ARRAYSZ',28:'FINI_ARRAYSZ',30:'FLAGS',0x6ffffef5:'GNU_HASH',0x6ffffff0:'VERSYM',
      0x6ffffffc:'VERDEF',0x6ffffffd:'VERDEFNUM',0x6ffffffe:'VERNEED',0x6fffffff:'VERNEEDNUM',0x6ffffff9:'RELACOUNT',
      0x6ffffffb:'FLAGS_1',1879048176:'VERSYM'}
RT = {1:'R_X86_64_64',6:'R_X86_64_GLOB_DAT',7:'R_X86_64_JUMP_SLOT',8:'R_X86_64_RELATIVE',16:'DTPMOD64',17:'DTPOFF64',18:'TPOFF64',
      2:'R_X86_64_PC32',10:'R_X86_64_32',37:'IRELATIVE'}
STT = {0:'NOTYPE',1:'OBJECT',2:'FUNC',3:'SECTION',4:'FILE',6:'TLS',10:'IFUNC'}
STB = {0:'LOCAL',1:'GLOBAL',2:'WEAK',10:'UNIQUE'}

class Elf:
    def __init__(self, path):
        self.b = open(path, 'rb').read()
        b = self.b
        if b[:4] != b'\x7fELF' or bytearray(b[4:5]) != bytearray(b'\x02') or bytearray(b[5:6]) != bytearray(b'\x01'):
            raise ValueError('%s: not a little-endian ELF64 file' % path)
        self.e_type = u16(b, 16); self.e_machine = u16(b, 18); self.entry = u64(b, 24)
        phoff = u64(b, 32); self.shoff = u64(b, 40); phentsize = u16(b, 54); phnum = u16(b, 56)
        self.shnum = u16(b, 60)
        self.ph = []
        for i in range(phnum):
            o = phoff + i*phentsize
            p_type, p_flags = struct.unpack_from('<II', b, o)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from('<6Q', b, o+8)
            self.ph.append(dict(type=p_type, flags=p_flags, offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz))
        self.dyn = []
        self.d = {}
        for p in self.ph:
            if p['type'] == 2:
                o = p['offset']
                while True:
                    tag, val = struct.unpack_from('<qQ', b, o); o += 16
                    if tag == 0: break
                    self.dyn.append((tag, val))
                    self.d.setdefault(tag, val)
            if p['type'] == 3:
                self.interp = b[p['offset']:p['offset']+p['filesz']].rstrip(b'\0').decode()
        if not hasattr(self, 'interp'): self.interp = None

    def v2o(self, va):
        for p in self.ph:
            if p['type'] == 1 and p['vaddr'] <= va < p['vaddr'] + p['filesz']:
                return va - p['vaddr'] + p['offset']
        return None

    def cstr(self, off):
        e = self.b.index(b'\0', off)
        return self.b[off:e].decode('latin-1')

    def dstr(self, idx):
        return self.cstr(self.v2o(self.d[5]) + idx)

    def needed(self):
        return [self.dstr(v) for t, v in self.dyn if t == 1]

    def soname(self):
        return self.dstr(self.d[14]) if 14 in self.d else None

    def nsyms(self):
        if 4 in self.d:
            return u32(self.b, self.v2o(self.d[4]) + 4)
        if 0x6ffffef5 not in self.d:
            return 0                                  # neither DT_HASH nor DT_GNU_HASH: no symbol count
        # GNU hash path
        o = self.v2o(self.d[0x6ffffef5])
        nbuckets, symoffset, bloom_size, bloom_shift = struct.unpack_from('<IIII', self.b, o)
        buckets = o + 16 + bloom_size*8
        chains = buckets + nbuckets*4
        mx = 0
        for i in range(nbuckets):
            mx = max(mx, u32(self.b, buckets + 4*i))
        if mx == 0: return symoffset
        while not (u32(self.b, chains + 4*(mx - symoffset)) & 1): mx += 1
        return mx + 1

    def versions(self):
        vd = {}
        if 0x6ffffffc in self.d:
            o = self.v2o(self.d[0x6ffffffc])
            for _ in range(self.d.get(0x6ffffffd, 0)):
                vd_version, vd_flags, vd_ndx, vd_cnt, vd_hash, vd_aux, vd_next = struct.unpack_from('<HHHHIII', self.b, o)
                a = o + vd_aux
                vda_name = u32(self.b, a)
                vd[vd_ndx] = self.dstr(vda_name) + ('(BASE)' if vd_flags & 1 else '')
                if not vd_next: break
                o += vd_next
        vn = {}
        if 0x6ffffffe in self.d:
            o = self.v2o(self.d[0x6ffffffe])
            for _ in range(self.d.get(0x6fffffff, 0)):
                vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from('<HHIII', self.b, o)
                a = o + vn_aux
                fname = self.dstr(vn_file)
                for _ in range(vn_cnt):
                    vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack_from('<IHHII', self.b, a)
                    vn[vna_other] = '%s@%s' % (self.dstr(vna_name), fname)
                    if not vna_next: break
                    a += vna_next
                if not vn_next: break
                o += vn_next
        return vd, vn

    def symbols(self):
        n = self.nsyms()
        so = self.v2o(self.d[6])
        vs = self.v2o(self.d[0x6ffffff0]) if 0x6ffffff0 in self.d else None
        vd, vn = self.versions()
        out = []
        for i in range(n):
            o = so + 24*i
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', self.b, o)
            name = self.dstr(st_name)
            ver = None
            if vs is not None:
                v = u16(self.b, vs + 2*i) & 0x7fff
                ver = vd.get(v) or vn.get(v) or (None if v in (0, 1) else str(v))
            out.append(dict(idx=i, name=name, value=st_value, size=st_size, type=STT.get(st_info & 15, st_info & 15),
                            bind=STB.get(st_info >> 4, st_info >> 4), shndx=st_shndx, ver=ver))
        return out

    def relocs(self):
        # 03.12.2026: without DT_SYMTAB, or without DT_HASH/DT_GNU_HASH (no symbol count), a symbol index is shown as
        # 'sym#N' instead of raising IndexError/KeyError; a table without its size tag or outside the file is skipped
        syms = self.symbols() if 6 in self.d else []
        out = []
        for tab, sz in ((7, 8), (23, 2)):
            if tab not in self.d: continue
            o = self.v2o(self.d[tab]); size = self.d.get(sz, 0)
            if o is None: continue
            for k in range(min(size, len(self.b) - o) // 24):
                r_offset, r_info, r_addend = struct.unpack_from('<QQq', self.b, o + 24*k)
                t = r_info & 0xffffffff; s = r_info >> 32
                sym = (syms[s]['name'] if s < len(syms) else 'sym#%d' % s) if s else None
                out.append(dict(off=r_offset, type=RT.get(t, t), sym=sym, addend=r_addend,
                                table='RELA' if tab == 7 else 'JMPREL'))
        return out

    def init_array(self):
        res = {}
        rel = None                                    # RELATIVE relocations, computed once (03.12.2026)
        for tag, sztag, nm in ((25, 27, 'init_array'), (26, 28, 'fini_array')):
            if tag in self.d:
                if rel is None:
                    rel = dict((r['off'], r['addend']) for r in self.relocs() if r['type'] == 'R_X86_64_RELATIVE')
                va = self.d[tag]; n = self.d.get(sztag, 0) // 8
                vals = []
                for i in range(n):
                    slot = va + 8*i
                    # value comes from RELATIVE reloc if present, else from the file (None: slot not in the file)
                    v = rel.get(slot)
                    if v is None:
                        so = self.v2o(slot)
                        v = u64(self.b, so) if so is not None and so + 8 <= len(self.b) else None
                    vals.append(v)
                res[nm] = vals
        return res

if __name__ == '__main__':
    if len(sys.argv) < 2 or (len(sys.argv) > 2 and sys.argv[2] not in ('all', 'json')):
        sys.exit('usage: elfparse.py SAMPLE [all|json] [OUT_DIR]')
    e = Elf(sys.argv[1])
    mode = sys.argv[2] if len(sys.argv) > 2 else 'all'
    if len(sys.argv) > 3:
        if not os.path.isdir(sys.argv[3]):
            os.makedirs(sys.argv[3], 0o700)
        _out = os.path.join(sys.argv[3], '%s.elf.%s' % (os.path.basename(sys.argv[1]), 'json' if mode == 'json' else 'txt'))
        sys.stdout = os.fdopen(os.open(_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w')   # never overwrite
        sys.stderr.write('writing %s\n' % _out)
    if mode == 'json':
        print(json.dumps(dict(type=e.e_type, entry=e.entry, interp=e.interp, needed=e.needed() if 5 in e.d else [],
                              soname=e.soname() if 5 in e.d else None,
                              symbols=e.symbols() if 6 in e.d else [], relocs=e.relocs(), init=e.init_array()), indent=1))
        sys.exit()
    print('e_type', e.e_type, 'machine', e.e_machine, 'entry', hex(e.entry), 'shoff', e.shoff, 'shnum', e.shnum, 'interp', e.interp)
    for p in e.ph:
        print('PH type=%#x flags=%d off=%#x va=%#x filesz=%#x memsz=%#x' % (p['type'], p['flags'], p['offset'], p['vaddr'], p['filesz'], p['memsz']))
    if 5 not in e.d:
        print('no dynamic string table'); sys.exit()
    print('NEEDED', e.needed(), 'SONAME', e.soname())
    vd, vn = e.versions()
    print('VERDEF', vd); print('VERNEED', vn)
    print('INIT/FINI arrays', dict((k, [hex(x) if x is not None else None for x in v]) for k, v in e.init_array().items()),
          'DT_INIT', hex(e.d.get(12, 0)), 'DT_FINI', hex(e.d.get(13, 0)))
    if 6 not in e.d:
        print('no dynamic symbol table'); sys.exit()
    print('--- dynamic symbols ---')
    for s in e.symbols():
        print('%3d %-7s %-6s shndx=%-5s val=%#08x size=%-5d %-28s %s' % (s['idx'], s['type'], s['bind'], s['shndx'], s['value'], s['size'], s['name'], s['ver']))
    print('--- relocations with symbols ---')
    for r in e.relocs():
        if r['sym'] or r['type'] != 'R_X86_64_RELATIVE':
            print('%-6s %-20s off=%#x sym=%s addend=%d' % (r['table'], r['type'], r['off'], r['sym'], r['addend']))
