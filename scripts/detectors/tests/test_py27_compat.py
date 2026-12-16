# Offline python2.7 checks for the five detectors (02.12.2026). The daily check falls back to 'python -E -s' on CentOS 7,
# and nothing here can run python2.7, so this file approximates it:
#   1. a lint of the detectors' syntax tree for python3-only constructs (f-strings, keyword-only args, print(..., end=),
#      subprocess.run, FileNotFoundError, bytes.hex(), communicate(timeout=), non-ASCII source without a coding line ...)
#      and for a 'surrogateescape' decode that is not guarded (python 2.7 raises LookupError on the first non-UTF-8 name);
#   2. ebury_maps' rread/rlist/rlink run against a fake kernel whose bytes behave like python 2.7's (no surrogateescape):
#      a non-UTF-8 directory entry or link target must give latin-1 text, not a LookupError that ends the run unreported;
#   3. ebury_check2/ebury_deep keep raw names as bytes under python 2.7 (both listings then compare as bytes).
# This does not replace a real run: before a deploy, run all five detectors read-only under python2.7 on one EL7 host or
# in a centos:7 container ('python -E -s ebury_maps.py' ...). Contacts nothing, needs Python >= 3.8.
#   python3 -I test_py27_compat.py [detectors dir]
import ast, ctypes, os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
DDIR = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..')
DETECTORS = ['ebury_check2.py', 'ebury_deep.py', 'ebury_maps.py', 'implant_maps.py', 'sockets.py']
PY3_NAMES = {'FileNotFoundError', 'PermissionError', 'ProcessLookupError', 'FileExistsError', 'IsADirectoryError',
             'NotADirectoryError', 'InterruptedError', 'ChildProcessError', 'ConnectionError', 'BrokenPipeError',
             'TimeoutError', 'BlockingIOError', 'RecursionError', 'ModuleNotFoundError', 'ascii', 'nonlocal'}
PY3_ATTRS = {'hex', 'fromhex', 'from_bytes', 'to_bytes', 'isascii', 'casefold', 'scandir', 'fsencode', 'fsdecode',
             'maketrans', 'monotonic', 'perf_counter', 'get_terminal_size', 'DEVNULL', 'TimeoutExpired', 'CompletedProcess'}
PY3_KW = {'exist_ok', 'flush', 'timeout', 'capture_output', 'text', 'start_new_session'}
fails = 0
def bad(name, msg):
    global fails
    fails += 1; print('FAIL  %s: %s' % (name, msg))

def lint(name, src, raw):
    tree = ast.parse(src)
    probs = []
    if any(c > 127 for c in raw) and b'coding' not in b'\n'.join(raw.split(b'\n')[:2]):
        probs.append('non-ASCII bytes without a coding line (python 2 refuses the file)')
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n): parents[c] = n
    def where(n): return 'line %s' % getattr(n, 'lineno', '?')
    for n in ast.walk(tree):
        t = type(n).__name__
        if t in ('JoinedStr', 'NamedExpr', 'Nonlocal', 'AsyncFunctionDef', 'Await', 'AsyncFor', 'AsyncWith', 'YieldFrom', 'AnnAssign', 'MatchValue', 'Match'):
            probs.append('%s %s' % (t, where(n)))
        if isinstance(n, (ast.FunctionDef, ast.Lambda)):
            a = n.args
            if a.kwonlyargs or getattr(a, 'posonlyargs', []) or any(x.annotation for x in a.args) or (isinstance(n, ast.FunctionDef) and n.returns):
                probs.append('keyword-only/positional-only args or annotations %s' % where(n))
        if isinstance(n, ast.Raise) and n.cause is not None: probs.append('raise ... from %s' % where(n))
        if isinstance(n, (ast.Assign, ast.For)):
            for tg in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if any(isinstance(x, ast.Starred) for x in ast.walk(tg)): probs.append('starred assignment %s' % where(n))
        if isinstance(n, ast.Name) and n.id in PY3_NAMES: probs.append('python3-only name %s %s' % (n.id, where(n)))
        if isinstance(n, ast.Attribute) and n.attr in PY3_ATTRS: probs.append('python3-only attribute .%s %s' % (n.attr, where(n)))
        if isinstance(n, ast.Attribute) and n.attr == 'run' and isinstance(n.value, ast.Name) and n.value.id == 'subprocess':
            probs.append('subprocess.run %s' % where(n))
        if isinstance(n, ast.Call):
            kws = [k.arg for k in n.keywords]
            if isinstance(n.func, ast.Name) and n.func.id == 'print' and (len(n.args) > 1 or kws):
                probs.append('print() with several arguments or keywords (python 2 prints a tuple / syntax error) %s' % where(n))
            if isinstance(n.func, ast.Name) and n.func.id == 'open' and kws:
                probs.append('open() with keywords %s' % where(n))
            if any(k in PY3_KW for k in kws if k): probs.append('python3-only keyword %s %s' % ([k for k in kws if k in PY3_KW], where(n)))
            if isinstance(n.func, ast.Name) and n.func.id in ('max', 'min') and 'default' in kws: probs.append('max/min(default=) %s' % where(n))
            if any(k is None for k in kws) and isinstance(n.func, ast.Name) and n.func.id == 'print': probs.append('print(**kw) %s' % where(n))
            if isinstance(n.func, ast.Attribute) and n.func.attr == 'decode' and any(
                    isinstance(x, ast.Constant) and x.value == 'surrogateescape' for x in n.args):
                # guarded = inside a try that catches LookupError, or in a function that tests PY2 / 'str is bytes'
                ok = False; p = n
                while p in parents:
                    p = parents[p]
                    if isinstance(p, ast.Try) and any(h.type is not None and 'LookupError' in ast.dump(h.type) for h in p.handlers):
                        ok = True; break
                    if isinstance(p, ast.FunctionDef):
                        d = ast.dump(p)
                        ok = "id='PY2'" in d or ("Is()" in d and "id='bytes'" in d)
                        break
                if not ok: probs.append("decode(..., 'surrogateescape') without a python 2.7 guard %s" % where(n))
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.BitAnd, ast.BitOr, ast.Sub, ast.BitXor)):
            for side in (n.left, n.right):
                if isinstance(side, ast.Call) and isinstance(side.func, ast.Attribute) and side.func.attr in ('keys', 'items', 'values'):
                    probs.append('set operation on dict.%s() (a list on python 2) %s' % (side.func.attr, where(n)))
    for p in probs: bad(name, p)
    print('%s  lint %-20s %d problem(s)' % ('PASS' if not probs else 'FAIL', name, len(probs)))

print('--- lint for python3-only constructs')
for d in DETECTORS:
    raw = open(os.path.join(DDIR, d), 'rb').read()
    lint(d, raw.decode('utf-8', 'replace'), raw)
# the lint itself must catch what it claims to
for snippet, why in [("x = f'{a}'", 'f-string'), ("print('a', 'b')", 'print tuple'), ("def f(a, *, b): pass", 'kw-only'),
                     ("subprocess.run(['x'])", 'subprocess.run'), ("def f(b):\n    return b.decode('utf-8', 'surrogateescape')", 'unguarded'),
                     ("x = b.hex()", 'bytes.hex'), ("p.communicate(timeout=5)", 'timeout'), ("s = d.keys() & e", 'dict view')]:
    before = fails
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        lint('selftest', snippet, snippet.encode())
    caught = fails > before; fails = before
    print('%s  lint self-test catches %s' % ('PASS' if caught else 'FAIL', why))
    if not caught: fails += 1

print('--- ebury_maps rread/rlist/rlink under python 2.7 byte semantics')
class Py2Bytes(bytes):
    # python 2.7 str: slicing and split keep the type; decode(..., 'surrogateescape') raises LookupError, but only when the
    # bytes are not valid UTF-8 (the handler is looked up on the first error)
    def __getitem__(self, k):
        r = bytes.__getitem__(self, k)
        return Py2Bytes(r) if isinstance(k, slice) else r
    def split(self, *a): return [Py2Bytes(x) for x in bytes.split(self, *a)]
    def decode(self, enc='utf-8', errors='strict'):
        if errors == 'surrogateescape':
            try:
                return bytes.decode(self, enc)
            except UnicodeDecodeError:
                raise LookupError("unknown error handler name 'surrogateescape'")
        return bytes.decode(self, enc, errors)
class Buf(object):
    def __init__(self, n): self.ba = bytearray(n)
    @property
    def raw(self): return Py2Bytes(bytes(self.ba))
    def __len__(self): return len(self.ba)
class K(object):
    # one directory /d with a non-UTF-8 entry, one link /l with a non-UTF-8 target, one file /f
    def __init__(self): self.fds = {}; self.done = set()
    def __call__(self, nr, *a):
        if nr == 257:
            fd = 10 + len(self.fds); self.fds[fd] = a[1]; return fd if a[1] in (b'/d', b'/f') else -2
        if nr == 217:
            if a[0] in self.done: return 0
            self.done.add(a[0]); blob = b''
            for nm in (b'.', b'..', b'ok', b'caf\xe9'):
                rl = (19 + len(nm) + 1 + 7) & ~7
                blob += struct.pack('<QqHB', 5, 0, rl, 8) + nm + b'\0' * (rl - 19 - len(nm))
            a[1].ba[:len(blob)] = blob; return len(blob)
        if nr == 267:
            if a[1] != b'/l': return -22
            t = b'/usr/lib64/lib\xff.so'; a[2].ba[:len(t)] = t; return len(t)
        if nr == 0:
            if a[0] in self.done: return 0
            self.done.add(a[0]); d = b'caf\xe9\n'; a[1].ba[:len(d)] = d; return len(d)
        if nr == 3: return 0
        raise AssertionError(nr)
class FakeCt(object):
    def create_string_buffer(self, n): return Buf(n)
    c_long = ctypes.c_long
src = os.path.join(DDIR, 'ebury_maps.py')
tree = ast.parse(open(src).read())
want = {'dec', 'enc', 'rread', 'rlist', 'rlink'}
keep = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in want]
if {n.name for n in keep} != want:
    bad('ebury_maps', 'functions missing: %s' % (want - {n.name for n in keep}))
else:
    NS = dict(sc=K(), NR=dict(openat=257, read=0, close=3, getdents64=217, readlinkat=267), ctypes=FakeCt(), os=os, struct=struct)
    exec(compile(ast.Module(body=keep, type_ignores=[]), src, 'exec'), NS)
    rd = [n for n in keep if n.name == 'rread'][0]
    if not any(isinstance(c, ast.Call) and getattr(c.func, 'id', '') == 'dec' for c in ast.walk(rd)):
        bad('ebury_maps', 'rread() does not decode through dec()')
    for what, fn, arg, expect in [('rlist', 'rlist', '/d', ['ok', 'caf\xe9']), ('rlink', 'rlink', '/l', '/usr/lib64/lib\xff.so'),
                                  ('dec (used by rread)', 'dec', Py2Bytes(b'caf\xe9\n'), 'caf\xe9\n'), ('dec of UTF-8', 'dec', Py2Bytes(b'ok'), 'ok')]:
        try:
            got = NS[fn](arg)
        except Exception as e:
            got = 'EXCEPTION %s' % type(e).__name__
        print('%s  %s with a non-UTF-8 name under python 2.7 semantics -> %r' % ('PASS' if got == expect else 'FAIL', what, got))
        if got != expect: fails += 1

print('--- ebury_check2 / ebury_deep: raw names stay bytes under python 2.7')
for d in ('ebury_check2.py', 'ebury_deep.py'):
    src = os.path.join(DDIR, d)
    fn = [n for n in ast.parse(open(src).read()).body if isinstance(n, ast.FunctionDef) and n.name == 'dec']
    if not fn:
        bad(d, 'no dec() helper'); continue
    for py2, raw, expect in [(True, b'caf\xe9', b'caf\xe9'), (False, b'caf\xe9', 'caf\udce9'), (False, b'ok', 'ok')]:
        NS = {'PY2': py2}
        exec(compile(ast.Module(body=fn, type_ignores=[]), src, 'exec'), NS)
        got = NS['dec'](raw)
        ok = got == expect and type(got) is type(expect)
        print('%s  %s dec(%r) with PY2=%s -> %r' % ('PASS' if ok else 'FAIL', d, raw, py2, got))
        if not ok: fails += 1

print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
