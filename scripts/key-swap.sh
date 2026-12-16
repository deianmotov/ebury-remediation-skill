#!/bin/bash
# key-swap.sh NAME USER HOST PORT NEW_PUBKEYS STOLEN_PUBKEYS  -- replace stolen SSH public keys without locking yourself out.
# DRY RUN by default (lists every authorized_keys file, its keys, where the stolen keys are). APPLY=1 changes the host:
#   1. back up every authorized_keys file found to /root/ebury-cure/key-swap-<ts>/ (MANIFEST + sha256),
#   2. append the NEW keys (one or more authorized_keys lines; options such as from="..." for automation keys are kept)
#      to the login user's primary AuthorizedKeysFile,
#   3. prove a FRESH login with NEW_KEY on a separate connection (no multiplexing); if it fails nothing is removed,
#   4. remove every line whose key blob equals a STOLEN blob (whole-token match, never by fingerprint or comment) from
#      every user's files: AuthorizedKeysFile from sshd_config (+Include, Match blocks), authorized_keys and
#      authorized_keys2, and /etc/pve/priv/authorized_keys. Symlinks are resolved (Proxmox /root/.ssh/authorized_keys ->
#      /etc/pve/priv/authorized_keys) and files are rewritten IN PLACE (same inode, owner, mode; never sed -i),
#   5. prove the NEW key again and that the stolen key is now REFUSED when its private key is available (STOLEN_KEY, or
#      automatically when LOGIN_KEY is itself one of the stolen keys). That login runs with ssh -v: 'Server accepts key'
#      (the server still authorizes the key, the client could not sign) is a failure, not a refusal; a key that was not
#      offered or that the client could not use is inconclusive, and so is a refusal of a key that cannot sign without
#      ssh config (passphrase, not in the agent of SSH_AUTH_SOCK): ssh-add it for a conclusive test.
#   Proof logins read no ssh config (-F /dev/null: only the key under test is offered); host name and known-hosts
#   settings come from 'ssh -G', anything else (ProxyJump, old-server options) goes in SSH_EXTRA. SSH_EXTRA comes before
#   the 'ssh -G' values, so its host-key options (StrictHostKeyChecking=accept-new, UserKnownHostsFile=...) apply to the
#   proofs as they do to the change session.
#   The change session (an ssh ControlMaster) is closed after a full pass, and after a failure BEFORE the removal
#   (nothing was removed). After a failure AFTER the removal it stays OPEN (ControlPersist=30m: it closes itself after
#   30 min without a client) and the RESULT line prints the full restore command, which reuses that session: do not
#   close it first, LOGIN_KEY may be one of the keys just removed.
#   RESULT lines: OK | OK (negative test NOT run) | OK (negative test inconclusive: ...) | DONE (CT_NO_LOGIN=1, no login
#   proof) | DRY-RUN | STOP: ... (nothing removed) | !! ... (after the removal: session kept, restore command printed; or
#   the stolen key still logs in or is still accepted) | restored | restore FAILED.
# STOLEN_PUBKEYS must hold full public keys (blobs), not fingerprints: removal and RevokedKeys need the blob.
# Env: APPLY=1  NEW_KEY=<private key of a NEW line> (required for APPLY)  LOGIN_KEY=<key for the change session>
#      (default SSH_KEY)  STOLEN_KEY=<stolen private key, for the negative test>  SSH_EXTRA="<ssh options>" (OpenSSH 5.x:
#      "-o PubkeyAcceptedKeyTypes=+ssh-rsa -o HostKeyAlgorithms=+ssh-rsa"; it has no ed25519, so keep an RSA new key)
#   REVOKE=1  also list the stolen keys in /etc/ssh/revoked_keys (root 0644, written BEFORE the directive: sshd refuses
#      every public key when RevokedKeys names an unreadable file) and set RevokedKeys through
#      /etc/ssh/sshd_config.d/05-ebury-revoked-keys.conf; sshd -t, effective value check (sshd -T), reload, fresh-login
#      proof; any failure rolls back. For hosts where software rewrites authorized_keys (a vendor's docker helper,
#      cloud-init, provider rebuild keys, Proxmox cluster sync). Refused when RevokedKeys is already set elsewhere (maybe
#      a KRL) or sshd_config has no Include of sshd_config.d (EL7): do those by hand.
#   CT=<lxc name> CT_IP=<its address> CT_UTS=<its lxc.uts.name>  container mode: USER@HOST:PORT is the NODE; the
#      container's files are edited from the node through /proc/<init pid>/root after an identity check (lxc-info pid,
#      CT_IP among lxc-info -i, lxc.uts.name from the LXC config; /etc/hostname is NOT used: it can be a template
#      leftover). No container binary is executed and no symlink inside the container is followed. Proof logins go to
#      CT_USER@CT_IP:CT_PORT (default root, 22), through the node with CT_JUMP=1; CT_NO_LOGIN=1 skips the proofs when the
#      container has no sshd you can reach (the node keeps access). REVOKE is refused in container mode.
#   RESTORE=/root/ebury-cure/key-swap-<ts>[-ct-<name>] APPLY=1  writes the backed-up files back (same inode checks);
#      it reuses the change session a failed run kept open (same NAME and EBURY_CMDIR), else it logs in with LOGIN_KEY.
# Before running: inventory every consumer of the stolen private key (cron, automation, other hosts) and replace that
# key at the same path; a command="..." key whose command can rewrite authorized_keys is full root.
set -u
# 2.0.9: --selftest is hermetic: the operator config is not read and run logs go to a throwaway directory
if [ "${1:-}" = --selftest ]; then EBURY_CONF=/dev/null; EBURY_LOGDIR=$(mktemp -d "${TMPDIR:-/tmp}/ebury-selftest.XXXXXX") || exit 2; fi
. "$(dirname "$0")/ebury-common.sh"
# ---- local validation of the key lists (refuse empty or ambiguous input) ----
KT='^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|[a-z0-9-]+-cert-v01@openssh\.com)$'
blob_of() {   # blob_of LINE: the base64 field that follows the key type ('' when none)
  printf '%s\n' "$1" | KT="$KT" awk '{for (i = 1; i < NF; i++) if ($i ~ ENVIRON["KT"] && $(i+1) ~ /^AAAA[A-Za-z0-9+\/]+=*$/) {print $(i+1); exit}}'
}
read_keys() {   # read_keys FILE KIND: validated key lines on stdout, STOP on anything odd
  local f=$1 kind=$2 line b n=0
  [ -r "$f" ] && [ -s "$f" ] || { echo "STOP: $kind file $f is missing or empty" >&2; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | tr -d '\r')
    case "$line" in ''|'#'*) continue;; esac
    b=$(blob_of "$line")
    [ -n "$b" ] || { echo "STOP: $kind: not a public key line: $(printf '%s' "$line" | cut -c1-60)" >&2; return 1; }
    [ ${#b} -ge 60 ] || { echo "STOP: $kind: key blob too short: $b" >&2; return 1; }
    printf '%s\n' "$line" | ssh-keygen -lf /dev/stdin >/dev/null 2>&1 || { echo "STOP: $kind: ssh-keygen cannot read: $(printf '%s' "$line" | cut -c1-60)" >&2; return 1; }
    printf '%s\n' "$line"; n=$((n+1))
  done < "$f"
  [ $n -gt 0 ] || { echo "STOP: $kind file $f has no keys" >&2; return 1; }
}
# ---- remote parts ----
# Host-side engine (py2.7/3.x; the host's own python as root; in container mode it only reads/writes files through
# /proc/<pid>/root with O_NOFOLLOW at every path step).
engine_src() { cat <<'PYEOF'
import base64, errno, fnmatch, hashlib, os, re, stat, sys
PY3 = sys.version_info[0] >= 3
def out(s):
    if PY3:
        sys.stdout.buffer.write((s + '\n').encode('utf-8', 'replace'))
    else:
        sys.stdout.write(s + '\n')
    sys.stdout.flush()
def nat(b):
    return b.decode('utf-8', 'surrogateescape') if PY3 else b
def tob(s):
    return s.encode('utf-8', 'surrogateescape') if PY3 else s
O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0); O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
CT = bool(CTPID)
if CT and not (O_NOFOLLOW and O_DIRECTORY):
    out('RESULT %s fail: no O_NOFOLLOW/O_DIRECTORY' % PHASE); sys.exit(3)
CROOT = globals().get('CROOT_TEST') or ('/proc/%s/root' % CTPID if CT else '/')   # CROOT_TEST: --selftest only
MAXF = 4 << 20
KTYPE = re.compile(br'^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|'
                   br'sk-ecdsa-sha2-nistp256@openssh\.com|[a-z0-9-]+-cert-v01@openssh\.com)$')
B64 = re.compile(br'^AAAA[A-Za-z0-9+/]+={0,3}$')
def keyof(line):
    t = line.split()
    for i in range(len(t) - 1):
        if KTYPE.match(t[i]) and B64.match(t[i + 1]):
            return t[i], t[i + 1], b' '.join(t[i + 2:])
    return None
def fp(blob):
    try:
        return 'SHA256:' + nat(base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest())).rstrip('=')
    except Exception:
        return 'SHA256:?'
NEW, STOLEN = [], []
for l in base64.b64decode(PAYLOAD).split(b'\n'):
    if l[:2] == b'N ' and keyof(l[2:]): NEW.append(l[2:].strip())
    elif l[:2] == b'S ' and keyof(l[2:]): STOLEN.append(l[2:].strip())
NEWB = set(keyof(l)[1] for l in NEW); STB = set(keyof(l)[1] for l in STOLEN)
if not NEWB or not STB or (NEWB & STB) or [b for b in STB if len(b) < 60]:
    out('RESULT %s fail: empty, short or overlapping key lists' % PHASE); sys.exit(3)

class Skip(Exception):
    pass
def ct_dirfd(parts):
    # fd of a container directory, walked from the container root with O_NOFOLLOW at every step: an absolute symlink
    # inside the container would otherwise resolve against the HOST root
    d = os.open(CROOT, os.O_RDONLY | O_DIRECTORY)
    try:
        for c in parts:
            if c in ('', '.', '..'):
                raise Skip('bad path component')
            os.fchdir(d)
            n = os.open(c, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            os.close(d); d = n
    except BaseException:
        os.close(d); os.chdir('/'); raise
    os.chdir('/')
    return d
def xopen(path, flags, mode=0o600):
    if not CT:
        return os.open(path, flags, mode)
    parts = [c for c in path.split('/') if c]
    if not parts:
        raise Skip('empty path')
    d = ct_dirfd(parts[:-1])
    try:
        os.fchdir(d)
        return os.open(parts[-1], flags | O_NOFOLLOW, mode)
    finally:
        os.close(d); os.chdir('/')
def read_file(path):
    # (bytes, stat) or (None, reason)
    try:
        fd = xopen(path, os.O_RDONLY)
    except Skip as e:
        return None, str(e)
    except OSError as e:
        if e.errno == errno.ENOENT or (e.errno == errno.ENOTDIR and not CT):
            return None, 'absent'
        if CT and e.errno in (errno.ELOOP, errno.ENOTDIR):
            return None, 'symlink or non-directory in the path (not followed)'
        return None, os.strerror(e.errno)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, 'not a regular file'
        if st.st_size > MAXF:
            return None, 'larger than %d bytes' % MAXF
        chunks = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
        return b''.join(chunks), st
    finally:
        os.close(fd)
def write_all(fd, data):
    while data:
        n = os.write(fd, data); data = data[n:]
def rewrite(path, data, st0):
    # in place: same inode, owner and mode (like `cat tmp > file`), after checking it is still the file we read.
    # 03.12.2026: open() never truncates (no O_TRUNC). A file that replaced ours between the stat and the open (a
    # pmxcfs sync, software that rewrites authorized_keys) was emptied before the inode check refused it: lockout risk.
    # Now: open write-only, compare the inode with fstat, and only then truncate - in both modes.
    if not CT:
        st = os.stat(path)
        if (st.st_dev, st.st_ino) != (st0.st_dev, st0.st_ino):
            raise IOError('%s changed since it was read' % path)
    fd = xopen(path, os.O_WRONLY)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (st0.st_dev, st0.st_ino) or not stat.S_ISREG(st.st_mode):
            raise IOError('%s changed since it was read' % path)
        os.ftruncate(fd, 0)
        write_all(fd, data); os.fsync(fd)
    finally:
        os.close(fd)
def append(path, data, st0):
    fd = xopen(path, os.O_WRONLY | os.O_APPEND)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (st0.st_dev, st0.st_ino):
            raise IOError('%s changed since it was read' % path)
        write_all(fd, data); os.fsync(fd)
    finally:
        os.close(fd)

# ---- what sshd reads ----
def glob1(pat):
    if '/' not in pat:
        return []
    d, base = pat.rsplit('/', 1)
    if not [c for c in '*?[' if c in base]:
        return [pat]
    try:
        if CT:
            fd = ct_dirfd([c for c in d.split('/') if c])
            try:
                os.fchdir(fd); names = os.listdir('.')
            finally:
                os.close(fd); os.chdir('/')
        else:
            names = os.listdir(d or '/')
    except (OSError, Skip):
        return []
    return sorted(d + '/' + n for n in names if fnmatch.fnmatch(n, base))
CONF = []      # (key, value, in_match)
def conf(path, depth):
    data, st = read_file(path)
    if data is None or depth > 4:
        return
    inm = False
    for l in data.split(b'\n'):
        t = l.strip().split(None, 1)
        if not t or t[0].startswith(b'#'):
            continue
        k = t[0].lower(); v = t[1].strip() if len(t) > 1 else b''
        if k == b'match':
            inm = True; continue
        if k == b'include':
            for pat in v.split():
                pat = nat(pat)
                if not pat.startswith('/'):
                    pat = '/etc/ssh/' + pat
                for f in glob1(pat):
                    conf(f, depth + 1)
            continue
        CONF.append((k, v, inm))
conf('/etc/ssh/sshd_config', 0)
FIRST, ALLP = None, []
for k, v, inm in CONF:
    if k == b'authorizedkeysfile':
        toks = [nat(x) for x in v.split() if x.lower() != b'none']
        if FIRST is None and not inm:
            FIRST = toks
        ALLP.extend(toks)
    elif k == b'authorizedkeyscommand' and v.lower() != b'none':
        out('WARN AuthorizedKeysCommand %s: keys it returns are NOT covered here' % nat(v)[:120])
    elif k == b'trustedusercakeys' and v.lower() != b'none':
        out('WARN TrustedUserCAKeys %s: certificates signed by that CA are accepted (a stolen CA key is not covered)' % nat(v)[:120])
    elif k == b'revokedkeys':
        out('INFO RevokedKeys %s' % nat(v)[:120])
PATS = []
for p in (FIRST or ['.ssh/authorized_keys']) + ALLP + ['.ssh/authorized_keys', '.ssh/authorized_keys2']:
    if p not in PATS:
        PATS.append(p)
def users():
    res = []
    if not CT:
        import pwd
        for p in pwd.getpwall():
            res.append((p.pw_name, str(p.pw_uid), p.pw_dir or '/'))
    else:
        data, why = read_file('/etc/passwd')
        if data is None:
            out('RESULT %s fail: cannot read the container /etc/passwd: %s' % (PHASE, why)); sys.exit(3)
        for l in data.split(b'\n'):
            f = l.split(b':')
            if len(f) >= 7 and f[0] and not f[0].startswith(b'#'):
                res.append((nat(f[0]), nat(f[2]), nat(f[5]) or '/'))
    return res
def expand(pat, name, uid, home):
    s = pat.replace('%%', '\0').replace('%h', home).replace('%u', name).replace('%U', uid)
    if '%' in s:
        return None
    s = s.replace('\0', '%')
    if not s.startswith('/'):
        s = home.rstrip('/') + '/' + s
    return os.path.normpath(s)
USERS = users()
HOME = dict((n, h) for n, u, h in USERS)
UID = dict((n, u) for n, u, h in USERS)
if TUSER not in HOME:
    out('RESULT %s fail: user %s not found' % (PHASE, TUSER)); sys.exit(3)
TARGET = expand((FIRST or ['.ssh/authorized_keys'])[0], TUSER, UID[TUSER], HOME[TUSER])
if not TARGET:
    out('RESULT %s fail: cannot expand AuthorizedKeysFile for %s' % (PHASE, TUSER)); sys.exit(3)
def discover():
    files, seen, cands = [], set(), []
    for name, uid, home in USERS:
        for p in PATS:
            q = expand(p, name, uid, home)
            if q:
                cands.append((name, q))
    if not CT:
        cands.append(('root', '/etc/pve/priv/authorized_keys'))
    done = set()
    for name, q in cands:
        if q in done:
            continue
        done.add(q)
        if not CT:
            if not os.path.lexists(q):
                continue
            real = os.path.realpath(q)
        else:
            real = q
        data, st = read_file(real)
        if data is None:
            if st != 'absent':
                out('WARN %s: %s' % (q, st))
            continue
        k = (st.st_dev, st.st_ino)
        if k in seen:
            continue
        seen.add(k)
        files.append(dict(path=q, real=real, user=name, data=data, st=st))
    return files
def tokens_hit(line):
    return [t for t in line.split() if t in STB]
def show(f):
    out('FILE %s%s user=%s mode=%o lines=%d' % (f['path'], (' -> ' + f['real']) if f['real'] != f['path'] else '', f['user'],
        f['st'].st_mode & 0o7777, len([x for x in f['data'].split(b'\n') if x.strip()])))
    for i, line in enumerate(f['data'].split(b'\n')):
        if not line.strip() or line.strip().startswith(b'#'):
            continue
        k = keyof(line)
        if not k:
            out('  ?  line %d is not a key line' % (i + 1)); continue
        opts = line.split(k[0], 1)[0].strip()
        tag = ' <<< STOLEN' if k[1] in STB else (' (new)' if k[1] in NEWB else '')
        out('  KEY %s %s %s%s%s' % (fp(k[1]), nat(k[0]), nat(k[2])[:40], (' opts=' + nat(opts)[:50]) if opts else '', tag))
        if k[1] not in STB and [s for s in STB if s in line]:
            out('  !! line %d contains a stolen blob outside its key field: not removed automatically, check it' % (i + 1))
# ---- backups ----
def bk_init():
    if not os.path.isdir(BK):
        os.makedirs(BK, 0o700)
    st = os.lstat(BK)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077):
        out('RESULT %s fail: backup dir %s is not a root-only directory' % (PHASE, BK)); sys.exit(3)
    m = os.path.join(BK, 'MANIFEST')
    have = set()
    if os.path.exists(m):
        for l in open(m, 'rb').read().split(b'\n'):
            p = l.split(b'\t')
            if len(p) >= 6:
                have.add(nat(p[5]))
    return m, have
def backup(files):
    m, have = bk_init()
    n = len(have)
    for f in files:
        if f['real'] in have:
            continue
        n += 1
        name = '%03d.bak' % n
        fd = os.open(os.path.join(BK, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        write_all(fd, f['data']); os.fsync(fd); os.close(fd)
        with open(m, 'ab') as mf:
            mf.write(tob('%s\t%s\t%d\t%d\t%s\t%s\n' % (name, hashlib.sha256(f['data']).hexdigest(), f['st'].st_dev, f['st'].st_ino,
                                                      'ct' if CT else 'host', f['real'])))
        have.add(f['real'])
    out('BACKUP %s (%d file(s))' % (BK, len(have)))

out('ENGINE phase=%s mode=%s python=%s target=%s' % (PHASE, ('container pid %s' % CTPID) if CT else 'host', sys.version.split()[0], TARGET))
if PHASE == 'restore':
    m = os.path.join(BK, 'MANIFEST')
    if not os.path.exists(m):
        out('RESULT restore fail: no %s' % m); sys.exit(3)
    bad = 0
    for l in open(m, 'rb').read().split(b'\n'):
        p = l.split(b'\t')
        if len(p) < 6:
            continue
        name, sha, dev, ino, mode, path = nat(p[0]), nat(p[1]), int(p[2]), int(p[3]), nat(p[4]), nat(p[5])
        if (mode == 'ct') != CT:
            out('!! %s was backed up in %s mode: skipped' % (path, mode)); bad += 1; continue
        data = open(os.path.join(BK, name), 'rb').read()
        if hashlib.sha256(data).hexdigest() != sha:
            out('!! backup %s does not match its sha256: skipped' % name); bad += 1; continue
        cur, st = read_file(path)
        if cur is None or (st.st_dev, st.st_ino) != (dev, ino):
            out('!! %s is not the file that was backed up (%s): skipped' % (path, 'absent' if cur is None else 'other inode')); bad += 1; continue
        if cur == data:
            out('same %s' % path); continue
        try:
            rewrite(path, data, st); out('restored %s' % path)
        except (IOError, OSError, Skip) as e:
            out('!! %s: %s' % (path, e)); bad += 1
    out('RESULT restore %s' % ('ok' if not bad else 'fail: %d file(s) not restored' % bad)); sys.exit(0 if not bad else 4)

FILES = discover()
TF = [f for f in FILES if f['path'] == TARGET or f['real'] == (TARGET if CT else os.path.realpath(TARGET))]
if PHASE == 'plan':
    for f in FILES:
        show(f)
    for b in sorted(STB):
        where = [f['real'] for f in FILES if [x for x in f['data'].split(b'\n') if b in x.split()]]
        out('STOLEN %s in: %s' % (fp(b), ', '.join(where) if where else 'none'))
    tdata = TF[0]['data'] if TF else b''
    miss = [b for b in NEWB if not [x for x in tdata.split(b'\n') if b in x.split()]]
    nl = sum(len([x for x in f['data'].split(b'\n') if tokens_hit(x)]) for f in FILES)
    nf = len([f for f in FILES if [x for x in f['data'].split(b'\n') if tokens_hit(x)]])
    out('TARGET %s exists=%s new-keys-missing=%d/%d' % (TARGET, 'yes' if TF else 'no', len(miss), len(NEWB)))
    out('RESULT plan ok stolen-lines=%d files=%d new-missing=%d' % (nl, nf, len(miss)))
    sys.exit(0)

if PHASE == 'add':
    backup(FILES)
    if TF:
        f = TF[0]; data = f['data']
        add = [l for l in NEW if keyof(l)[1] not in set(t for x in data.split(b'\n') for t in x.split())]
        if add:
            pre = b'\n' if data and not data.endswith(b'\n') else b''
            append(f['real'], pre + b'\n'.join(add) + b'\n', f['st'])
        path = f['real']
    else:
        home = HOME[TUSER]
        if not TARGET.startswith(home.rstrip('/') + '/'):
            out('RESULT add fail: %s does not exist and is outside %s home: create it by hand' % (TARGET, TUSER)); sys.exit(4)
        rel = [c for c in TARGET[len(home.rstrip('/')):].split('/') if c]
        hp = [c for c in home.split('/') if c]
        if CT:
            hd = ct_dirfd(hp)
        else:
            hd = os.open(os.path.realpath(home), os.O_RDONLY | O_DIRECTORY)
        try:
            owner = os.fstat(hd)                      # the home's owner (container mode: the mapped host uid)
            d = hd
            for c in rel[:-1]:
                os.fchdir(d)
                try:
                    os.mkdir(c, 0o700); made = True
                except OSError as e:
                    if e.errno != errno.EEXIST:
                        raise
                    made = False
                n = os.open(c, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                if made:
                    os.fchown(n, owner.st_uid, owner.st_gid)
                if d != hd:
                    os.close(d)
                d = n
            os.fchdir(d)
            fd = os.open(rel[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
            os.fchown(fd, owner.st_uid, owner.st_gid)
            write_all(fd, b'\n'.join(NEW) + b'\n'); os.fsync(fd); os.close(fd)
            if d != hd:
                os.close(d)
        finally:
            os.close(hd); os.chdir('/')
        add = NEW; path = TARGET
        with open(os.path.join(BK, 'MANIFEST'), 'ab') as mf:
            mf.write(tob('# created %s\n' % TARGET))
    data, st = read_file(path)
    have = set(t for x in (data or b'').split(b'\n') for t in x.split())
    miss = [b for b in NEWB if b not in have]
    for l in add:
        out('ADDED %s %s to %s' % (fp(keyof(l)[1]), nat(keyof(l)[2])[:40], path))
    out('RESULT add %s' % ('ok' if not miss else 'fail: %d new key(s) not in %s' % (len(miss), path))); sys.exit(0 if not miss else 4)

if PHASE == 'remove':
    backup(FILES)
    bad = 0; nl = 0; nf = 0
    for f in FILES:
        lines = f['data'].split(b'\n')
        keep = [x for x in lines if not tokens_hit(x)]
        if len(keep) == len(lines):
            continue
        if f in TF and not [b for b in NEWB if [x for x in keep if b in x.split()]]:
            out('!! refused: removing the stolen lines would leave %s without any NEW key' % f['real']); bad += 1; continue
        try:
            rewrite(f['real'], b'\n'.join(keep), f['st'])
        except (IOError, OSError, Skip) as e:
            out('!! %s: %s' % (f['real'], e)); bad += 1; continue
        data, st = read_file(f['real'])
        if data is None or [x for x in data.split(b'\n') if tokens_hit(x)] or (st.st_dev, st.st_ino) != (f['st'].st_dev, f['st'].st_ino):
            out('!! %s: stolen key still present or the file was replaced' % f['real']); bad += 1; continue
        nl += len(lines) - len(keep); nf += 1
        out('REMOVED %d line(s) from %s (inode kept)' % (len(lines) - len(keep), f['real']))
        f['data'] = data
        show(f)
    left = [f['real'] for f in discover() if [x for x in f['data'].split(b'\n') if tokens_hit(x)]]
    if left:
        out('!! stolen key still in: %s' % ', '.join(left)); bad += 1
    out('RESULT remove %s lines=%d files=%d' % ('ok' if not bad else 'fail', nl, nf)); sys.exit(0 if not bad else 4)
out('RESULT %s fail: unknown phase' % PHASE); sys.exit(3)
PYEOF
}

# RevokedKeys (host mode, bash as root). Variables PHASE BK STPUB are prepended.
REVOKE_SH='set -u
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
RK=/etc/ssh/revoked_keys; DI=/etc/ssh/sshd_config.d/05-ebury-revoked-keys.conf
eff() { "$SSHD" -T 2>/dev/null | awk '"'"'$1=="revokedkeys"{print $2}'"'"' | head -1; }
reload_sshd() {
  if systemctl is-active -q ssh.service 2>/dev/null; then systemctl reload ssh.service
  elif systemctl is-active -q sshd.service 2>/dev/null; then systemctl reload sshd.service
  elif systemctl is-active -q ssh.socket 2>/dev/null; then echo "ssh.socket: sshd reads its config per connection"
  else service sshd reload 2>/dev/null || service ssh reload; fi
}
rollback() {
  if [ -f "$BK/dropin.orig" ]; then cat "$BK/dropin.orig" > "$DI"; elif [ -f "$BK/dropin.absent" ]; then rm -f "$DI"; fi
  if [ -f "$BK/revoked_keys.orig" ]; then cat "$BK/revoked_keys.orig" > "$RK"; elif [ -f "$BK/revoked_keys.absent" ]; then rm -f "$RK"; fi
  if "$SSHD" -t; then reload_sshd; echo "REVOKE-ROLLED-BACK (RevokedKeys now: $(eff))"; else echo "!! REVOKE ROLLBACK: sshd -t fails - fix it from the open session NOW"; fi
}
cur=$(eff)
inc=no; grep -Eiq "^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*\.conf" /etc/ssh/sshd_config 2>/dev/null && [ -d /etc/ssh/sshd_config.d ] && inc=yes
case "$PHASE" in
check)
  echo "RevokedKeys effective: ${cur:-<sshd -T failed>}; sshd_config.d included: $inc"
  if [ -z "$cur" ]; then echo "REVOKE-WOULD-REFUSE sshd -T failed"
  elif [ "$cur" != none ] && [ "$cur" != "$RK" ]; then echo "REVOKE-WOULD-REFUSE RevokedKeys is already $cur"
  elif [ "$cur" = none ] && [ $inc = no ]; then echo "REVOKE-WOULD-REFUSE no Include of sshd_config.d"
  else echo "REVOKE-WOULD-APPLY $RK$([ "$cur" = none ] && echo " + $DI")"; fi ;;
rollback) rollback ;;
apply)
  [ -n "$cur" ] || { echo "REVOKE-REFUSED sshd -T failed"; exit 3; }
  [ "$cur" = none ] || [ "$cur" = "$RK" ] || { echo "REVOKE-REFUSED RevokedKeys is already $cur (maybe a KRL): add the stolen keys there by hand"; exit 3; }
  [ "$cur" != none ] || [ $inc = yes ] || { echo "REVOKE-REFUSED /etc/ssh/sshd_config has no Include of sshd_config.d/*.conf: create $RK first, then put RevokedKeys $RK at the TOP of sshd_config by hand"; exit 3; }
  mkdir -p "$BK" && chmod 700 "$BK" || { echo "REVOKE-REFUSED no backup dir"; exit 3; }
  [ -e "$BK/revoked_keys.orig" ] || [ -e "$BK/revoked_keys.absent" ] || { if [ -f "$RK" ]; then cp -p "$RK" "$BK/revoked_keys.orig"; else : > "$BK/revoked_keys.absent"; fi; }
  [ -e "$BK/dropin.orig" ] || [ -e "$BK/dropin.absent" ] || { if [ -f "$DI" ]; then cp -p "$DI" "$BK/dropin.orig"; else : > "$BK/dropin.absent"; fi; }
  printf "%s" "$STPUB" | base64 -d > "$BK/stolen.pub" && [ -s "$BK/stolen.pub" ] || { echo "REVOKE-REFUSED empty stolen key list"; exit 3; }
  # 1. the file, readable, BEFORE the directive (an unreadable RevokedKeys file refuses every public key)
  [ -f "$RK" ] || { : > "$RK"; chown root:root "$RK"; }
  while IFS= read -r line; do b=$(printf "%s\n" "$line" | awk "{print \$2}"); [ -n "$b" ] || continue; grep -qF -- "$b" "$RK" || printf "%s\n" "$line" >> "$RK"; done < "$BK/stolen.pub"
  chmod 644 "$RK"
  ssh-keygen -lf "$RK" >/dev/null 2>&1 || { echo "!! $RK does not parse"; rollback; exit 4; }
  # 2. the directive
  [ "$cur" = "$RK" ] || { printf "# key-swap.sh %s: keys stolen in an Ebury incident (list: %s)\nRevokedKeys %s\n" "$(date -u +%F)" "$RK" "$RK" > "$DI"; chmod 644 "$DI"; }
  "$SSHD" -t || { echo "!! sshd -t failed"; rollback; exit 4; }
  [ "$(eff)" = "$RK" ] || { echo "!! effective RevokedKeys is $(eff), not $RK (an earlier file wins)"; rollback; exit 4; }
  reload_sshd || { echo "!! sshd reload failed"; rollback; exit 4; }
  echo "REVOKE-APPLIED $RK ($(grep -c . "$RK") key line(s))" ;;
esac'

# CT identity (bash as root on the node). Variables CTN CTIP CTUTS are prepended. Prints "IDENT-OK <pid> <uts>".
IDENT_SH='set -u
p=$(timeout 15 lxc-info -n "$CTN" -p -H 2>/dev/null | head -1)
case "$p" in ""|*[!0-9]*) echo "IDENT-FAIL $CTN is not a running LXC container (lxc-info -p)"; exit 3;; esac
timeout 15 lxc-info -n "$CTN" -i -H 2>/dev/null | grep -qxF "$CTIP" || { echo "IDENT-FAIL $CTIP is not an address of $CTN (lxc-info -i: $(timeout 15 lxc-info -n "$CTN" -i -H 2>/dev/null | tr "\n" " "))"; exit 3; }
u=$(sed -n "s/^[[:space:]]*lxc\.uts\.name[[:space:]]*=[[:space:]]*//p" "/var/lib/lxc/$CTN/config" 2>/dev/null | head -1)
[ -n "$u" ] || u=$(sed -n "s/^hostname:[[:space:]]*//p" "/etc/pve/lxc/$CTN.conf" 2>/dev/null | head -1)
[ "$u" = "$CTUTS" ] || { echo "IDENT-FAIL lxc.uts.name of $CTN is \"$u\", expected \"$CTUTS\""; exit 3; }
[ "$(stat -L -c %d:%i "/proc/$p/root/")" != "$(stat -c %d:%i /)" ] || { echo "IDENT-FAIL /proc/$p/root is the host root"; exit 3; }
echo "IDENT-OK $p $u"'

# ---- offline self-test: key-swap.sh --selftest (contacts nothing; the engine in container mode on a fake root) ----
selftest() {
  local W R R2 E o pass=0 fail=0 ino0 ino1 v0 eff rc
  command -v python3 >/dev/null 2>&1 || { echo "selftest needs python3"; return 2; }
  W=$(mktemp -d "${TMPDIR:-/tmp}/ks-selftest.XXXXXX") || return 2
  KS_W=$W; trap 'rm -rf "$KS_W"' EXIT   # three unencrypted test keys live here: never left behind (03.12.2026)
  ck() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1"; fi; }
  for k in new stolen other; do ssh-keygen -q -t ed25519 -N '' -C "$k-test" -f "$W/$k" || return 2; done
  ssh-keygen -q -t ed25519 -N 'ks-selftest-only' -C enc-test -f "$W/stolenenc" || return 2   # needs a passphrase to sign
  R=$W/root; mkdir -p "$R/etc/ssh" "$R/root/.ssh" "$R/home/u1/.ssh" "$R/home/u2" "$W/outside"
  printf 'root:x:0:0:root:/root:/bin/bash\nu1:x:1000:1000::/home/u1:/bin/sh\nu2:x:1001:1001::/home/u2:/bin/sh\n' > "$R/etc/passwd"
  printf 'Include sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\nMatch User u1\n  AuthorizedKeysFile .ssh/authorized_keys2\n' > "$R/etc/ssh/sshd_config"
  mkdir -p "$R/etc/ssh/sshd_config.d"; printf 'AuthorizedKeysCommand /usr/bin/true\n' > "$R/etc/ssh/sshd_config.d/x.conf"
  { cat "$W/other.pub"; printf 'from="10.0.0.1" '; cat "$W/stolen.pub"; } > "$R/root/.ssh/authorized_keys"
  cat "$W/stolen.pub" > "$R/home/u1/.ssh/authorized_keys2"
  cat "$W/stolen.pub" > "$W/outside/victim"
  ln -s "$W/outside/victim" "$R/home/u1/.ssh/authorized_keys"      # a container symlink: must never be followed
  v0=$(cat "$W/outside/victim")
  PAYLOAD=$( { sed 's/^/N /' "$W/new.pub"; sed 's/^/S /' "$W/stolen.pub"; } | base64 | tr -d '\n')
  E() {   # E PHASE TUSER [ROOT] [PAYLOAD]
    { echo 'from __future__ import print_function'
      printf "PAYLOAD = '%s'\nPHASE = '%s'\nCTPID = '1'\nTUSER = '%s'\nBK = '%s'\nCROOT_TEST = '%s'\n" "${4:-$PAYLOAD}" "$1" "$2" "$W/bk" "${3:-$R}"
      engine_src; } | python3 -I - 2>&1
  }
  ino0=$(ls -i "$R/root/.ssh/authorized_keys" | awk '{print $1}')
  o=$(E plan root)
  ck plan-result 'printf "%s\n" "$o" | grep -q "^RESULT plan ok stolen-lines=2 files=2 new-missing=1"'
  ck plan-symlink-warn 'printf "%s\n" "$o" | grep -q "^WARN /home/u1/.ssh/authorized_keys: symlink"'
  ck plan-akc-warn 'printf "%s\n" "$o" | grep -q "^WARN AuthorizedKeysCommand"'
  o=$(E add root)
  ck add-result 'printf "%s\n" "$o" | grep -q "^RESULT add ok"'
  ck add-present 'grep -qF "$(cut -d" " -f2 "$W/new.pub")" "$R/root/.ssh/authorized_keys"'
  ck add-backup 'grep -c . "$W/bk/MANIFEST" | grep -qx 2'
  o=$(E remove root)
  ck remove-result 'printf "%s\n" "$o" | grep -q "^RESULT remove ok lines=2 files=2"'
  ck remove-gone '! grep -qF "$(cut -d" " -f2 "$W/stolen.pub")" "$R/root/.ssh/authorized_keys" "$R/home/u1/.ssh/authorized_keys2"'
  ck remove-kept-other 'grep -qF "$(cut -d" " -f2 "$W/other.pub")" "$R/root/.ssh/authorized_keys"'
  ck remove-kept-new 'grep -qF "$(cut -d" " -f2 "$W/new.pub")" "$R/root/.ssh/authorized_keys"'
  ino1=$(ls -i "$R/root/.ssh/authorized_keys" | awk '{print $1}')
  ck remove-inode-kept '[ "$ino0" = "$ino1" ]'
  ck symlink-target-untouched '[ "$(cat "$W/outside/victim")" = "$v0" ]'
  o=$(E restore root)
  ck restore-result 'printf "%s\n" "$o" | grep -q "^RESULT restore ok"'
  ck restore-content 'grep -qF "$(cut -d" " -f2 "$W/stolen.pub")" "$R/home/u1/.ssh/authorized_keys2"'
  # never leave the login user's file without a new key
  R2=$W/root2; mkdir -p "$R2/etc/ssh" "$R2/root/.ssh"; printf 'root:x:0:0:root:/root:/bin/bash\n' > "$R2/etc/passwd"
  cat "$W/stolen.pub" > "$R2/root/.ssh/authorized_keys"
  o=$(E remove root "$R2")
  ck refuse-lockout 'printf "%s\n" "$o" | grep -q "^RESULT remove fail" && grep -qF "$(cut -d" " -f2 "$W/stolen.pub")" "$R2/root/.ssh/authorized_keys"'
  # empty stolen list is refused before anything is read
  o=$(E plan root "$R" "$(sed 's/^/N /' "$W/new.pub" | base64 | tr -d '\n')")
  ck refuse-empty-stolen 'printf "%s\n" "$o" | grep -q "^RESULT plan fail: empty"'
  # a missing file is created with the home owner's ids, 0700/0600
  o=$(E add u2)
  ck create-result 'printf "%s\n" "$o" | grep -q "^RESULT add ok"'
  ck create-modes '[ "$(ls -ld "$R/home/u2/.ssh" | cut -c1-10)" = drwx------ ] && [ "$(ls -l "$R/home/u2/.ssh/authorized_keys" | cut -c1-10)" = -rw------- ]'
  # local input checks
  : > "$W/empty"; printf 'SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n' > "$W/fponly"
  ck read-keys-empty '! read_keys "$W/empty" STOLEN >/dev/null 2>&1'
  ck read-keys-fingerprint '! read_keys "$W/fponly" STOLEN >/dev/null 2>&1'
  ck read-keys-ok '[ "$(read_keys "$W/stolen.pub" STOLEN 2>/dev/null | wc -l | tr -d " ")" = 1 ]'
  ck blob-with-options '[ "$(blob_of "from=\"1.2.3.4\",no-pty $(cat "$W/new.pub")")" = "$(cut -d" " -f2 "$W/new.pub")" ]'
  # host-mode rewrite() (03.12.2026): a file that replaced the one read is never truncated (O_TRUNC came before the
  # inode check). The window between os.stat() and open() is simulated: os.stat still returns the old file.
  engine_src | sed -n '/^def xopen/,/^def append/p' | sed '$d' > "$W/rw.py"
  cat > "$W/race.py" <<'PY'
import errno, os, stat, sys
class Skip(Exception):
    pass
NS = dict(errno=errno, os=os, stat=stat, CT=False, O_NOFOLLOW=getattr(os, 'O_NOFOLLOW', 0), MAXF=4 << 20, Skip=Skip)
exec(open(sys.argv[1]).read(), NS)
p = sys.argv[2]
open(p, 'wb').write(b'stolen line\nnew line\n')
data, st0 = NS['read_file'](p)
NS['rewrite'](p, b'new line\n', st0)
st1 = os.stat(p)
same = open(p, 'rb').read() == b'new line\n' and (st1.st_dev, st1.st_ino) == (st0.st_dev, st0.st_ino)
data, st0 = NS['read_file'](p)
os.rename(p, p + '.old'); open(p, 'wb').write(b'REPLACED BY SOMEONE ELSE\n')
class RacyOS(object):
    def __getattr__(self, n):
        return getattr(os, n)
    def stat(self, q):
        return st0
NS['os'] = RacyOS()
try:
    NS['rewrite'](p, b'new line\n', st0); r = 'written'
except (IOError, OSError):
    r = 'refused'
print('inplace=%s race=%s intact=%s' % (same, r, open(p, 'rb').read() == b'REPLACED BY SOMEONE ELSE\n'))
PY
  o=$(python3 -I "$W/race.py" "$W/rw.py" "$W/race-ak" 2>&1)
  ck rewrite-in-place '[ "${o%% *}" = inplace=True ]'
  ck rewrite-race-refused-not-truncated '[ "$o" = "inplace=True race=refused intact=True" ] || { echo "   $o"; false; }'
  # main() with a stubbed ssh (03.12.2026): a RESTORE reuses the session a failed run kept open (no new login with a
  # LOGIN_KEY that may have been removed); a failure after the removal keeps the session and prints a restore command
  # with the env it needs; proofs read no ssh config; OK without the negative test says so.
  ks_run() {   # ks_run MASTER(alive|dead) FAILPHASE  (globals set by the caller): main in a subshell, ssh log in $W/ssh.log
    ( MASTER=$1; FAILPH=$2; : > "$W/ssh.log"
      ssh() {
        local a="$*" ph
        case "$a" in
          *"-O check"*) echo check >> "$W/ssh.log"; [ "$MASTER" = alive ] && return 0; return 255 ;;
          *"-O exit"*) echo exit >> "$W/ssh.log"; MASTER=dead; return 0 ;;
          "-G "*) [ -n "$GOUT" ] && printf '%s\n' "$GOUT"; return 0 ;;
          *ControlMaster=yes*) echo new-master >> "$W/ssh.log"; MASTER=alive; return 0 ;;
          *KS-PROOF-OK*) echo "proof $a" >> "$W/ssh.log"
             case "$a" in
               *"-i $NEGKEY "*) # the stolen key: ssh prints its debug lines only with -v, the last line always
                 case " $a " in *" -v "*) printf '%s\n' "$NEGOUT" ;; esac
                 echo "root@192.0.2.7: Permission denied (publickey)."; return 255 ;;
             esac
             printf '%s\0' "$@" > "$W/proof.argv"; echo KS-PROOF-OK; return 0 ;;
          *" bash -s"*) if grep -q '^CTN='; then echo "IDENT-OK 4242"; else echo stub; fi ;;
          *) ph=$(sed -n "s/^PHASE = '\([a-z]*\)'.*/\1/p" | head -1); echo "engine $ph" >> "$W/ssh.log"
             if [ "$ph" = "$FAILPH" ]; then echo "RESULT $ph fail: stub"; else echo "RESULT $ph ok"; fi ;;
        esac
      }
      sleep() { :; }
      ssh-add() { [ -n "$AGENT_LIST" ] && printf '%s\n' "$AGENT_LIST"; }   # the operator's agent: never read here
      main kstest root 192.0.2.7 22 "$W/new.pub" "$W/stolen.pub" 2>&1 )
  }
  N=kstest; U=root; H=192.0.2.7; P=22; TUSER=root; TU=root; TH=192.0.2.7; TP=22; REVOKE=0; STOLEN_KEY=""; AUTO_NEG=""
  CT=""; CT_IP=""; CT_UTS=""; CT_USER=root; CT_PORT=22; CT_JUMP=0; CT_NO_LOGIN=0; SSH_EXTRA=""; CMDIR=$W
  NEWL=$(cat "$W/new.pub"); STL=$(cat "$W/stolen.pub"); PAYLOAD=x; STPUB=x; NEW_KEY=$W/new; LOGIN_KEY=$W/stolen
  BK=/root/ebury-cure/key-swap-20261203T101010Z; APPLY=1; RESTORE=$BK; NEGKEY=/nonexistent; NEGOUT=""; GOUT=""; AGENT_LIST=""
  o=$(ks_run alive none)
  ck restore-reuses-open-session 'printf "%s\n" "$o" | grep -q "reusing the open change session" && printf "%s\n" "$o" | grep -q "^RESULT kstest restored"'
  ck restore-no-new-login '! grep -q new-master "$W/ssh.log" && grep -qx "engine restore" "$W/ssh.log"'
  ck restore-keeps-session '! grep -qx exit "$W/ssh.log"'
  RESTORE=""; o=$(ks_run alive none)
  ck open-session-without-restore-stops 'printf "%s\n" "$o" | grep -q "^STOP: a session .* is already open" && ! grep -q "^engine" "$W/ssh.log"'
  SSH_EXTRA="-o PubkeyAcceptedKeyTypes=+ssh-rsa"; o=$(ks_run dead remove)
  ck fail-after-add-keeps-session 'printf "%s\n" "$o" | grep -q "stays OPEN" && printf "%s\n" "$o" | grep -q "30 min" && ! grep -qx exit "$W/ssh.log"'
  rc_line=$(printf '%s\n' "$o" | grep '^RESULT kstest !! FAILED during removal')
  ck fail-prints-full-restore 'case "$rc_line" in *"RESTORE=$BK APPLY=1 EBURY_CMDIR="*"LOGIN_KEY="*"$W/stolen"*"SSH_EXTRA="*PubkeyAcceptedKeyTypes*"kstest root 192.0.2.7 22"*) true;; *) false;; esac'
  ck proofs-read-no-ssh-config 'grep "^proof " "$W/ssh.log" | grep -q . && ! grep "^proof " "$W/ssh.log" | grep -v -- "-F /dev/null" | grep -q .'
  SSH_EXTRA=""; LOGIN_KEY=$W/other; o=$(ks_run dead none)
  ck ok-without-negative-test-says-so 'printf "%s\n" "$o" | grep -q "^RESULT kstest OK (negative test NOT run): "'
  # 03.12.2026 review: SSH_EXTRA's host-key options win over the 'ssh -G' values in the proofs (first -o wins)
  GOUT="hostname 192.0.2.7
stricthostkeychecking ask
userknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2"
  SSH_EXTRA="-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null"; : > "$W/proof.argv"; o=$(ks_run dead none)
  eff=$(xargs -0 ssh -G < "$W/proof.argv" 2>/dev/null | grep -E '^(stricthostkeychecking|userknownhostsfile) ' | tr '\n' ' ')
  ck proof-honours-ssh-extra-host-key-options '[ "$eff" = "stricthostkeychecking accept-new userknownhostsfile /dev/null " ] || { echo "   effective: $eff"; false; }'
  SSH_EXTRA=""; GOUT=""
  # 03.12.2026 review: the negative test runs ssh -v; 'Permission denied' after 'Server accepts key' is no refusal
  NEGKEY=$W/stolen; STOLEN_KEY=$W/stolen
  NEGOUT="debug1: Offering public key: $W/stolen ED25519 SHA256:x explicit
debug1: Server accepts key: $W/stolen ED25519 SHA256:x explicit"; o=$(ks_run dead none); rc=$?
  ck negative-accepted-key-is-not-refused 'printf "%s\n" "$o" | grep -q "still ACCEPTS the STOLEN key" && printf "%s\n" "$o" | grep -q "^RESULT kstest !! stolen key still accepted" && [ $rc = 6 ]'
  NEGOUT="debug1: Offering public key: $W/stolen ED25519 SHA256:x explicit
debug1: Authentications that can continue: publickey"; o=$(ks_run dead none)
  ck negative-refused 'printf "%s\n" "$o" | grep -q "^RESULT kstest OK: .*stolen key: refused;"'
  NEGOUT="debug1: Skipping ssh-ed25519 key $W/stolen - corresponding algorithm not in PubkeyAcceptedAlgorithms"; o=$(ks_run dead none)
  ck negative-key-not-offered-inconclusive 'printf "%s\n" "$o" | grep -q "^RESULT kstest OK (negative test inconclusive: "'
  NEGKEY=$W/stolenenc; STOLEN_KEY=$W/stolenenc
  NEGOUT="debug1: Offering public key: $W/stolenenc ED25519 SHA256:x explicit
debug1: Authentications that can continue: publickey"; o=$(ks_run dead none)
  ck negative-key-without-passphrase-or-agent-inconclusive 'printf "%s\n" "$o" | grep -q "cannot sign without ssh config" && printf "%s\n" "$o" | grep -q "^RESULT kstest OK (negative test inconclusive: "'
  AGENT_LIST="$(cat "$W/stolenenc.pub")"; o=$(ks_run dead none)
  ck negative-agent-held-key-refused 'printf "%s\n" "$o" | grep -q "^RESULT kstest OK: .*stolen key: refused;"'
  AGENT_LIST=""; NEGKEY=/nonexistent; NEGOUT=""; STOLEN_KEY=""
  CT=ct1; CT_IP=10.0.0.5; CT_UTS=ct1; BK=/root/ebury-cure/key-swap-20261203T101010Z-ct-ct1
  ck restore-cmd-carries-container 'case "$(restore_cmd a b)" in *"CT=ct1 CT_IP=10.0.0.5 CT_UTS=ct1 CT_USER=root CT_PORT=22"*" a b") true;; *) false;; esac'
  # 03.12.2026 review: CT_NO_LOGIN=1 runs no proof, so the result must not claim one
  CT_NO_LOGIN=1; TH=10.0.0.5; o=$(ks_run dead none)
  ck ct-no-login-claims-no-proof 'printf "%s\n" "$o" | grep -q "^RESULT kstest DONE (CT_NO_LOGIN=1, no login proof): .*NOT proven" && ! printf "%s\n" "$o" | grep -q "proven before and after" && ! grep -q "^proof " "$W/ssh.log"'
  CT_NO_LOGIN=0
  echo "key-swap selftest: $pass passed, $fail failed"
  [ $fail = 0 ]
}
# ---- the run: main() (called at the end of the file; --selftest calls it with a stubbed ssh) ----
pub_blob() {   # pub_blob PRIVATE_KEY: its public blob (from KEY.pub, else ssh-keygen -y without a passphrase)
  local b=""
  [ -f "$1.pub" ] && b=$(blob_of "$(head -1 "$1.pub")")
  [ -n "$b" ] || b=$(blob_of "$(ssh-keygen -y -P '' -f "$1" 2>/dev/null)")
  printf '%s' "$b"
}
inlist() { printf '%s\n' "$2" | grep -qxF -- "$1"; }
# key_usable PRIVATE_KEY: 0 when ssh can sign with it in BatchMode WITHOUT ssh config (the proof logins read none): no
# passphrase, or the agent of SSH_AUTH_SOCK holds it. UseKeychain, IdentityAgent or PKCS11Provider in ~/.ssh/config do
# not count (03.12.2026 review)
key_usable() {
  local b
  ssh-keygen -y -P '' -f "$1" >/dev/null 2>&1 </dev/null && return 0
  b=$(pub_blob "$1"); [ -n "$b" ] || return 1
  ssh-add -L 2>/dev/null </dev/null | awk '{print $2}' | grep -qxF -- "$b"
}
# restore_cmd ARGS...: the full command that restores $BK through the session this run keeps open: same NAME and
# ControlPath directory (EBURY_CMDIR), LOGIN_KEY, SSH_EXTRA, config file and container settings
restore_cmd() {
  local c a
  c="RESTORE=$BK APPLY=1 EBURY_CMDIR=$(printf %q "$CMDIR") LOGIN_KEY=$(printf %q "$LOGIN_KEY")"
  [ -n "$SSH_EXTRA" ] && c="$c SSH_EXTRA=$(printf %q "$SSH_EXTRA")"
  [ "$EBURY_CONF" = "$HOME/.config/ebury-remediation/config.sh" ] || c="$c EBURY_CONF=$(printf %q "$EBURY_CONF")"
  [ -n "$CT" ] && c="$c CT=$CT CT_IP=$CT_IP CT_UTS=$CT_UTS CT_USER=$CT_USER CT_PORT=$CT_PORT CT_JUMP=$CT_JUMP CT_NO_LOGIN=$CT_NO_LOGIN"
  c="$c $(printf %q "$0")"
  for a in "$@"; do c="$c $(printf %q "$a")"; done
  printf '%s' "$c"
}
main() {
  echo "== key-swap $N $([ "$APPLY" = 1 ] && echo APPLY || echo DRY-RUN)${RESTORE:+ RESTORE} $(date -u +%FT%TZ)  login=$U@$H:$P${CT:+  container=$CT ($CT_IP, uts $CT_UTS)}"
  echo "   new keys:    $(printf '%s\n' "$NEWL" | ssh-keygen -lf /dev/stdin 2>/dev/null | awk '{print $2}' | tr '\n' ' ')"
  echo "   stolen keys: $(printf '%s\n' "$STL" | ssh-keygen -lf /dev/stdin 2>/dev/null | awk '{print $2}' | tr '\n' ' ')"
  [ -n "$STOLEN_KEY" ] && echo "   negative test with $STOLEN_KEY$AUTO_NEG" || echo "   negative test: not possible (no stolen private key; STOLEN_KEY=...)"
  CMA=$CMDIR/ks-$N
  KA="-o IdentitiesOnly=yes -i $LOGIN_KEY -o BatchMode=yes -o ConnectTimeout=15 -o ForwardAgent=no -o ServerAliveInterval=20 $SSH_EXTRA"
  REUSED=0
  if ssh -o ControlPath="$CMA" -O check "$U@$H" >/dev/null 2>&1 </dev/null; then
    if [ -n "$RESTORE" ]; then
      # 03.12.2026: the session a failed run kept open is THE way back in when LOGIN_KEY was a stolen key it removed
      REUSED=1; echo "   reusing the open change session $CMA (no new login)"
    else
      echo "STOP: a session $CMA is already open (an earlier run kept it after a failure?): restore through it with the"
      echo "      command that run printed (RESTORE=... reuses it), or close it first: ssh -o ControlPath=$CMA -O exit $U@$H"
      return 2
    fi
  else
    [ -S "$CMA" ] && rm -f "$CMA"     # socket of a dead master: ssh would silently skip multiplexing
    ok=0; for i in 1 2 3; do ssh $KA -p "$P" -o ControlMaster=yes -o ControlPath="$CMA" -o ControlPersist=30m -fN "$U@$H" >/dev/null 2>&1 </dev/null && { ok=1; break; }; sleep 5; done
    if [ $ok != 1 ] || ! ssh -o ControlPath="$CMA" -O check "$U@$H" >/dev/null 2>&1 </dev/null; then
      echo "STOP: cannot open the change session to $U@$H:$P with $LOGIN_KEY"
      [ -n "$RESTORE" ] && echo "      (no open session to reuse: it closes after 30 min without a client. If LOGIN_KEY is a stolen key the failed run removed, log in with LOGIN_KEY=<the NEW key>)"
      return 2
    fi
  fi
  X="ssh $KA -o ControlPath=$CMA -o ControlMaster=no -p $P $U@$H"
  S=""; [ "$U" != root ] && S="sudo -n"
  close() { ssh -o ControlPath="$CMA" -O exit "$U@$H" >/dev/null 2>&1 </dev/null; }
  keep_open() {
    local dl
    dl=$(date -u -v+30M +%H:%M 2>/dev/null || date -u -d '+30 min' +%H:%M 2>/dev/null)
    echo "   the change session stays OPEN: ssh -o ControlPath=$CMA $U@$H"
    echo "   It closes itself after 30 min without a client (ControlPersist=30m${dl:+, about $dl UTC}): restore BEFORE that, and"
    echo "   do NOT close it first - the restore command below reuses it (a new login may need the key that was just removed)."
    echo "   Close it only when you are done: ssh -o ControlPath=$CMA -O exit $U@$H"
  }
  PYR='cd /; if command -v python3 >/dev/null 2>&1 && python3 -I -c 1 >/dev/null 2>&1; then P="python3 -I"; elif [ -x /usr/libexec/platform-python ] && /usr/libexec/platform-python -I -c 1 >/dev/null 2>&1; then P="/usr/libexec/platform-python -I"; else P="python -E -s"; fi; exec '"$S"' $P -'
  CTPID=""
  ident() {
    local r
    r=$({ printf 'CTN=%s\nCTIP=%s\nCTUTS=%s\n' "$CT" "$CT_IP" "$CT_UTS"; printf '%s\n' "$IDENT_SH"; } | $X "$S bash -s" 2>&1)
    echo "   identity: $r"
    case "$r" in "IDENT-OK "*) ;; *) return 1;; esac
    local p; p=$(printf '%s\n' "$r" | awk '$1=="IDENT-OK"{print $2}')
    if [ -n "$CTPID" ] && [ "$p" != "$CTPID" ]; then echo "   init pid changed ($CTPID -> $p): container restarted"; return 1; fi
    CTPID=$p
  }
  engine() {   # engine PHASE: prints the engine output, returns 0 only on "RESULT <phase> ok"
    local o
    o=$({ echo 'from __future__ import print_function'; printf "PAYLOAD = '%s'\nPHASE = '%s'\nCTPID = '%s'\nTUSER = '%s'\nBK = '%s'\n" "$PAYLOAD" "$1" "$CTPID" "$TUSER" "$BK"; engine_src; } | $X "$PYR" 2>&1)
    printf '%s\n' "$o" | sed 's/^/   /'
    printf '%s\n' "$o" | grep -q "^RESULT $1 ok"
  }
  PROXY=()
  [ -n "$CT" ] && [ "$CT_JUMP" = 1 ] && PROXY=(-o "ProxyCommand=ssh -o ControlPath=$CMA -o ControlMaster=no -p $P -W %h:%p $U@$H")
  # Proof logins read NO ssh config (-F /dev/null, 03.12.2026): ssh offers every IdentityFile of ~/.ssh/config as well as
  # -i (IdentitiesOnly filters only the agent), so a proof could pass on another key, or the negative test report
  # STILL-WORKS for a key that is not the stolen one. Host name and known-hosts settings are taken over from 'ssh -G';
  # every other option (ProxyJump, old servers: PubkeyAcceptedKeyTypes, HostKeyAlgorithms) goes in SSH_EXTRA.
  PCFG=()
  G=$(ssh -G -p "$TP" "$TU@$TH" 2>/dev/null </dev/null) || G=""
  for kv in hostname:HostName userknownhostsfile:UserKnownHostsFile globalknownhostsfile:GlobalKnownHostsFile \
            stricthostkeychecking:StrictHostKeyChecking hostkeyalias:HostKeyAlias; do
    v=$(printf '%s\n' "$G" | awk -v k="${kv%%:*}" '$1==k {$1=""; sub(/^ +/, ""); print; exit}')
    [ -n "$v" ] && PCFG+=(-o "${kv#*:}=$v")
  done
  # login_try KEY [neg]: OK | DENIED | ERR <msg>  (fresh connection, no multiplexing, only KEY offered). For ssh options
  # given twice the FIRST wins: the fixed options, then SSH_EXTRA, then the 'ssh -G' values (03.12.2026 review: PCFG came
  # first and always carries StrictHostKeyChecking/UserKnownHostsFile, so SSH_EXTRA's were dropped in the proofs).
  # neg (the negative test, ssh -v; 03.12.2026 review): 'Permission denied' is also what ssh prints when the server
  # ACCEPTED the key (PK_OK) and the client then could not sign. ACCEPTED = 'Server accepts key'; ERR when the key was
  # never offered or the client failed to use it; DENIED only when the key was offered and nothing else explains it.
  login_try() {
    local o rc v="" cf='signing failed|Load key|no such identity|agent refused|Skipping .* key'
    [ "${2:-}" = neg ] && v=-v
    o=$(ssh -F /dev/null $v -o IdentitiesOnly=yes -i "$1" -o BatchMode=yes -o ConnectTimeout=15 -o ForwardAgent=no \
          -o ControlMaster=no -o ControlPath=none -o PreferredAuthentications=publickey -o PasswordAuthentication=no \
          -o KbdInteractiveAuthentication=no $SSH_EXTRA ${PCFG[@]+"${PCFG[@]}"} ${PROXY[@]+"${PROXY[@]}"} -p "$TP" "$TU@$TH" 'echo KS-PROOF-OK' 2>&1 </dev/null); rc=$?
    if [ $rc = 0 ] && printf '%s\n' "$o" | grep -q '^KS-PROOF-OK'; then echo OK
    elif [ -n "$v" ] && printf '%s\n' "$o" | grep -q 'Server accepts key'; then echo ACCEPTED
    elif [ -n "$v" ] && printf '%s\n' "$o" | grep -qE "$cf"; then
      echo "ERR the client could not use the key: $(printf '%s\n' "$o" | grep -E "$cf" | head -1 | sed 's/^debug[0-9]*: //' | cut -c1-120)"
    elif [ -n "$v" ] && ! printf '%s\n' "$o" | grep -qE 'Offering .*public key|Trying private key'; then
      echo "ERR the key was never offered: $(printf '%s\n' "$o" | grep -v '^debug[0-9]*:' | tail -1 | cut -c1-120)"
    elif printf '%s\n' "$o" | grep -q 'Permission denied'; then echo DENIED
    else echo "ERR $(printf '%s\n' "$o" | grep -v '^debug[0-9]*:' | tail -1 | cut -c1-120)"; fi
  }
  prove_new() {   # 3 tries; prints the outcome
    local r i
    for i in 1 2 3; do r=$(login_try "$NEW_KEY"); [ "$r" = OK ] && break; sleep 5; done
    echo "   fresh login with NEW_KEY as $TU@$TH:$TP: $r"; [ "$r" = OK ]
  }
  negative() {   # the stolen key must be refused now
    [ -n "$STOLEN_KEY" ] || { echo "   negative test skipped (no stolen private key)"; NEG=not-tested; return 0; }
    [ "$CT_NO_LOGIN" = 1 ] && { echo "   negative test skipped (CT_NO_LOGIN=1)"; NEG=not-tested; return 0; }
    local r u=1; key_usable "$STOLEN_KEY" || u=0
    r=$(login_try "$STOLEN_KEY" neg)
    case "$r" in
      DENIED) if [ $u = 1 ]; then echo "   stolen key login: refused (OK)"; NEG=refused
              else echo "   negative test inconclusive: refused, but $STOLEN_KEY cannot sign without ssh config (passphrase, not in the agent of SSH_AUTH_SOCK): ssh-add it and run the test again"; NEG=inconclusive; fi
              return 0 ;;
      OK) echo "   !! the STOLEN key still logs in (another file, AuthorizedKeysCommand, a CA, or a re-written file)"; NEG=STILL-WORKS; return 1 ;;
      ACCEPTED) echo "   !! the server still ACCEPTS the STOLEN key ('Server accepts key'; no session only because this client could not sign): another file, AuthorizedKeysCommand, a CA, or a re-written file"; NEG=STILL-ACCEPTED; return 1 ;;
      *) echo "   negative test inconclusive: $r"; NEG=inconclusive; return 0 ;;
    esac
  }
  if [ -n "$CT" ]; then ident || { [ $REUSED = 1 ] || close; echo "RESULT $N STOP: container identity check failed"; return 3; }; fi

  if [ -n "$RESTORE" ]; then
    echo "== restore from $BK"
    engine restore; rc=$?
    if [ $REUSED = 1 ]; then
      echo "   the change session stays open: check a fresh login in another terminal, then close it: ssh -o ControlPath=$CMA -O exit $U@$H"
    else close; fi
    [ $rc = 0 ] && echo "RESULT $N restored" || echo "RESULT $N restore FAILED (read the lines above)"; return $rc
  fi
  echo "== plan (read-only)"
  engine plan || { close; echo "RESULT $N STOP: plan failed"; return 3; }
  if [ "$REVOKE" = 1 ]; then echo "== RevokedKeys check"; { printf 'PHASE=check\nBK=%s\nSTPUB=%s\n' "$BK" "$STPUB"; printf '%s\n' "$REVOKE_SH"; } | $X "$S bash -s" 2>&1 | sed 's/^/   /'; fi
  if [ "$APPLY" != 1 ]; then
    close; echo "RESULT $N DRY-RUN: nothing changed. APPLY=1 NEW_KEY=<private key> to swap$([ "$REVOKE" = 1 ] && echo ' (+ RevokedKeys)')"; return 0
  fi
  echo "== add the new key(s) (after a backup of every file)"
  engine add || { close; echo "RESULT $N STOP: adding the new key failed; nothing removed (backups: $BK)"; return 4; }
  if [ "$CT_NO_LOGIN" = 1 ]; then echo "   proof skipped (CT_NO_LOGIN=1): the container is reached only through the node"
  else prove_new || { close; echo "RESULT $N STOP: the NEW key does not log in; stolen keys NOT removed (the new key stays added; backups: $BK)"; return 4; }; fi
  if [ -n "$CT" ]; then ident || { close; echo "RESULT $N STOP: identity changed before the removal; nothing removed"; return 3; }; fi
  echo "== remove the stolen key(s) by blob"
  if ! engine remove; then keep_open; echo "RESULT $N !! FAILED during removal: read the lines above. Restore through the open session: $(restore_cmd "$@")"; return 5; fi
  if [ "$CT_NO_LOGIN" != 1 ]; then
    prove_new || { keep_open; echo "RESULT $N !! NEW key login FAILED after the removal: fix it from the open session, or restore through it: $(restore_cmd "$@")"; return 5; }
  fi
  NEG=not-tested; negative || { keep_open; echo "RESULT $N !! stolen key still accepted"; return 6; }
  RV=no
  if [ "$REVOKE" = 1 ]; then
    echo "== RevokedKeys"
    r=$({ printf 'PHASE=apply\nBK=%s\nSTPUB=%s\n' "$BK" "$STPUB"; printf '%s\n' "$REVOKE_SH"; } | $X "$S bash -s" 2>&1); printf '%s\n' "$r" | sed 's/^/   /'
    case "$r" in
      *REVOKE-APPLIED*)
        if prove_new; then RV=applied; negative || { keep_open; echo "RESULT $N !! stolen key still accepted after RevokedKeys"; return 6; }
        else
          echo "   rolling back RevokedKeys"
          { printf 'PHASE=rollback\nBK=%s\nSTPUB=%s\n' "$BK" "$STPUB"; printf '%s\n' "$REVOKE_SH"; } | $X "$S bash -s" 2>&1 | sed 's/^/   /'
          prove_new || { keep_open; echo "RESULT $N !! NEW key login FAILED after the RevokedKeys rollback: fix it from the open session, or restore through it: $(restore_cmd "$@")"; return 5; }
          RV=rolled-back
        fi ;;
      *REVOKE-REFUSED*) RV=refused ;;
      *) RV=rolled-back-or-failed ;;
    esac
  fi
  close
  # 03.12.2026: OK is a full pass only with the negative test done; otherwise the line says so
  case "$NEG" in refused) NN="" ;; not-tested) NN=" (negative test NOT run)" ;; *) NN=" (negative test $NEG: the stolen key is NOT proven refused)" ;; esac
  if [ "$CT_NO_LOGIN" = 1 ]; then   # 03.12.2026 review: no proof ran, so the line must not claim one
    echo "RESULT $N DONE (CT_NO_LOGIN=1, no login proof): stolen keys removed; the NEW key was NOT proven (log in to the container to check it); stolen key: $NEG; backups: $BK on the node"
    return 0
  fi
  echo "RESULT $N OK$NN: new key proven before and after the removal; stolen key: $NEG; RevokedKeys: $RV; backups: $BK on the $([ -n "$CT" ] && echo node || echo host)"
  return 0
}
if [ "${1:-}" = --selftest ]; then selftest; rc=$?; rm -rf "$EBURY_LOGDIR"; exit $rc; fi

# ---- arguments ----
N=${1:-}; U=${2:-}; H=${3:-}; P=${4:-}; NEWF=${5:-}; STF=${6:-}
[ -n "$STF" ] || { sed -n '2,/^set -u$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }
APPLY=${APPLY:-0}; REVOKE=${REVOKE:-0}; RESTORE=${RESTORE:-}
LOGIN_KEY=${LOGIN_KEY:-$SSH_KEY}; NEW_KEY=${NEW_KEY:-}; STOLEN_KEY=${STOLEN_KEY:-}; SSH_EXTRA=${SSH_EXTRA:-}
CT=${CT:-}; CT_IP=${CT_IP:-}; CT_UTS=${CT_UTS:-}; CT_USER=${CT_USER:-root}; CT_PORT=${CT_PORT:-22}; CT_JUMP=${CT_JUMP:-0}; CT_NO_LOGIN=${CT_NO_LOGIN:-0}
TS=$(date -u +%Y%m%dT%H%M%SZ)
stop() { echo "STOP: $*"; exit 2; }
case "$N" in ''|*[!A-Za-z0-9_.-]*) stop "NAME must be [A-Za-z0-9_.-]";; esac
case "$U" in ''|*[!A-Za-z0-9_.-]*) stop "bad USER";; esac
case "$P" in ''|*[!0-9]*) stop "PORT must be a number";; esac
[ -n "$H" ] || stop "no HOST"
[ -f "$LOGIN_KEY" ] || stop "LOGIN_KEY $LOGIN_KEY not found"
if [ -n "$CT" ]; then
  case "$CT" in *[!A-Za-z0-9_.-]*) stop "bad CT name";; esac
  case "$CT_IP" in ''|*[!0-9a-fA-F.:]*) stop "CT mode needs CT_IP (the container's address as lxc-info -i lists it)";; esac
  case "$CT_UTS" in ''|*[!A-Za-z0-9_.-]*) stop "CT mode needs CT_UTS (lxc.uts.name of the container)";; esac
  case "$CT_USER" in *[!A-Za-z0-9_.-]*) stop "bad CT_USER";; esac
  case "$CT_PORT" in ''|*[!0-9]*) stop "bad CT_PORT";; esac
  [ "$REVOKE" = 1 ] && stop "REVOKE=1 is refused in container mode (it would need the container's sshd): do it from a session inside the container"
  TUSER=$CT_USER; TU=$CT_USER; TH=$CT_IP; TP=$CT_PORT; BK=/root/ebury-cure/key-swap-$TS-ct-$CT
else
  TUSER=$U; TU=$U; TH=$H; TP=$P; BK=/root/ebury-cure/key-swap-$TS
fi
if [ -n "$RESTORE" ]; then
  [ "$APPLY" = 1 ] || stop "RESTORE needs APPLY=1"
  printf '%s\n' "$RESTORE" | grep -qE '^/root/ebury-cure/key-swap-[0-9]{8}T[0-9]{6}Z(-ct-[A-Za-z0-9_.-]+)?$' || stop "RESTORE must be a /root/ebury-cure/key-swap-<ts> directory"
  BK=$RESTORE
fi

NEWL=$(read_keys "$NEWF" NEW) || exit 2
STL=$(read_keys "$STF" STOLEN) || exit 2
NEWB=$(printf '%s\n' "$NEWL" | while IFS= read -r l; do blob_of "$l"; done | sort -u)
STB=$(printf '%s\n' "$STL" | while IFS= read -r l; do blob_of "$l"; done | sort -u)
[ -z "$(printf '%s\n%s\n' "$NEWB" "$STB" | sort | uniq -d)" ] || stop "a key is in both the NEW and the STOLEN list"
LB=$(pub_blob "$LOGIN_KEY")
if [ -z "$STOLEN_KEY" ] && [ -n "$LB" ] && inlist "$LB" "$STB"; then STOLEN_KEY=$LOGIN_KEY; AUTO_NEG=" (LOGIN_KEY is a stolen key)"; else AUTO_NEG=""; fi
if [ -n "$STOLEN_KEY" ]; then
  [ -f "$STOLEN_KEY" ] || stop "STOLEN_KEY $STOLEN_KEY not found"
  SB=$(pub_blob "$STOLEN_KEY"); [ -n "$SB" ] && inlist "$SB" "$STB" || stop "STOLEN_KEY's public key is not in $STF (cannot derive it, or a different key)"
fi
if [ "$APPLY" = 1 ] && [ -z "$RESTORE" ] && [ "$CT_NO_LOGIN" != 1 ]; then
  [ -n "$NEW_KEY" ] && [ -f "$NEW_KEY" ] || stop "APPLY needs NEW_KEY=<private key of one of the NEW lines> for the login proofs"
  NB=$(pub_blob "$NEW_KEY"); [ -n "$NB" ] && inlist "$NB" "$NEWB" || stop "NEW_KEY's public key is not in $NEWF (put NEW_KEY.pub beside it)"
fi
PAYLOAD=$( { printf '%s\n' "$NEWL" | sed 's/^/N /'; printf '%s\n' "$STL" | sed 's/^/S /'; } | base64 | tr -d '\n')
STPUB=$(printf '%s\n' "$STL" | while IFS= read -r l; do printf '%s\n' "$l" | KT="$KT" awk '{for (i = 1; i < NF; i++) if ($i ~ ENVIRON["KT"]) {print $i, $(i+1), "stolen"; exit}}'; done | base64 | tr -d '\n')

LOG="$L/key-swap-$N-$TS.txt"
main "$@" 2>&1 | tee "$LOG"; rc=${PIPESTATUS[0]}
echo "log: $LOG"
exit $rc
