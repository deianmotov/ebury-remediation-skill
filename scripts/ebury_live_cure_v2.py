#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ebury_live_cure_v2.py - online (no host reboot) cure for the Ebury libkeyutils implant
    hidden setuid libkeyutils.so.1.<X>.2, SONAME link libkeyutils.so.1 -> .2, helper process on
    abstract socket @tmp-AXavD9MZ6M / @tmp-l0UBpc2Emb / @event-0YsOG9WSOE / @event-lqG1FF5dwG.

Python 2.7 and 3.x, Linux x86_64, root. Start it with an isolated interpreter WITHOUT site:
    python3 -I -S ebury_live_cure_v2.py ...     (AlmaLinux 8: /usr/libexec/platform-python -I -S,
                                                 CentOS 7: python -E -s -S)
Best started from PID 1 (a one-shot unit file with a unique name in /run/systemd/system, started without
daemon-reload), never via systemd-run before the cure.

Modes
    (default)        DRY RUN: scan and plan. Writes nothing, changes nothing. Prints the full KILL PLAN with
                     PID:STARTTIME tokens, the ssh-unit residents, sessions, namespaces and persistence checks.
    --apply          free-space check -> evidence capture (every write read back; any failure stops the run before
                     the first change) -> (optional verified replacement of the genuine file) -> per directory:
                     re-check genuine (dev, ino, sha256) -> atomic re-point of libkeyutils.so.1 -> loader smoke test
                     -> rename the implant into a root-only quarantine and chmod it 000 -> re-read the link
                     (ldconfig race) -> UNDO file -> raw re-verify. ldconfig is NOT run unless --run-ldconfig.
    --kill-helpers   only once no implant file is reachable. Without --kill-only it kills ONLY the unambiguous set:
                     owners of a known Ebury socket that also map the implant, plus children that map the implant
                     or carry the helper preload string. Everything else (first-wave 'dud' owners that map nothing,
                     unknown socket names, look-alikes, ssh-unit residents) needs --kill-only PID:STARTTIME.
                     Targets are SIGSTOPped, their memory captured, then SIGKILLed (duds: SIGTERM, never stopped;
                     the registered audit daemon is never stopped and refused if 'auditctl -s' says failure 2).
                     Then watches every network namespace for a respawn (--watch, default 60 s; --trigger-sshd).
    --verify         read-only check; prints one RESULT line (clean / RESIDUAL / SUSPICIOUS / REFUSED) and exits
                     0 / 1 / 2. Hard findings, soft findings and an optional --baseline of accepted residuals.
    --whoami         is THIS process chain free of the implant (only the verified genuine inode is accepted)?
    --write-baseline FILE   record the current soft findings as accepted residuals (with an expiry date)

Guarantees
    * Every security-relevant read and write is a raw kernel syscall issued from a private 30-byte
      machine-code trampoline (endbr64; mov; syscall; ret). libc syscall() is a checked fallback only.
    * Nothing is ever deleted or overwritten: implants are renamed, replaced links/files are hard-linked
      (or renamed) into the quarantine. unlink/unlinkat are not even in the syscall table below.
    * hashlib is imported only when its OpenSSL module provably does not pull in libkeyutils (CentOS 7:
      libssl.so.10 -> krb5 -> libkeyutils) or once the host link is genuine; before that a pure-python
      SHA-256/MD5 is used, so the implant's constructor never runs inside this tool.
    * Any ambiguity -> refusal (exit 2) before the first write.
    * It never restarts anything. It prints which units, sessions, VMs and containers still map the implant.

2.0.6 (30.11.2026), the older libkeystats family (no hidden .2 file; CentOS 7 cPanel and SolusVM hosts):
    * KNOWN_BAD: a genuine-NAMED trojan (libkeyutils.so.1.5, sha256 995096...) never verifies, not even with
      --expect-sha256 or the trusted file; the dry run refuses and prints the --replace-genuine form to use. Its
      mappings are flagged by inode and by hash.
    * Companions libkeystats.so / libllz564 are listed in the library scan, flagged in every process's maps in plain
      mode (an @UDEV-/@event- owner that maps one is a 'helper', not a 'dud') and quarantined like an implant, after the
      relink/replace of their directory. One left on disk is NOT CLEAN and a hard finding.
    * Paths a user other than root controls (/home/*/.ssh/authorized_keys, /run/user/<uid> units) are read only with
      r_read_reg (O_NONBLOCK|O_NOFOLLOW + fstat: never a FIFO, a device or a symlink), and an LD_PRELOAD value from a
      user's own unit is never resolved: a review item, not hard.

2.0.8 (02.12.2026), site key IOCs:
    * Built in are only keys an attacker planted (OPERATOR_KEY_FPS, KEY_FP_PREFIXES, KEY_BODY_IOCS). A fleet's own
      stolen, leaked or unknown keys come from a key IOC file: --key-iocs FILE, else 'key-iocs' next to the tool
      (/root/ebury-cure/key-iocs) when it exists. Lines 'PREFIX KIND LABEL...' (PREFIX 'SHA256:<4+ chars>' or a key-body
      prefix 'AAAA<8+ chars>'; KIND attacker | stolen | review), '#' comments, and 'since YYYY-MM-DD' (first infection).
      A malformed line is a warning and is ignored. The file must be a regular file owned by root and writable only by
      root; one that exists but fails that, or an unreadable --key-iocs FILE, makes the run REFUSED (exit 2).
    * --since YYYY-MM-DD (overrides the file's since line) replaces the hard-coded first-wave date: root
      authorized_keys files modified since then are review items. With no date the check is skipped (an info line).

2.0.9 (16.12.2026):
    * Ebury 1.8.5 (67480 B, helper socket @tmp-l0UBpc2Emb, helper names blockdev/insmod) is a known build: an owner of
      its socket that maps the implant is an AUTO helper (2.0.8: 'unknown-socket', killable by token only).
    * LD_PRELOAD/LD_AUDIT in a whole-line comment ('#', ';') of a unit, environment or shell file is not a setting
      (MariaDB's stock mariadb.service ends a commented example with '"LD_PRELOAD='), and a value never continues on
      the next line. A comment line is still read when the line before it ends in a backslash (systemd 219 appends it
      to that setting) and, in shell and environment files, while a quote of an earlier line is open.

Exit codes: 0 clean, 1 only accepted residuals (baseline), 2 suspicious / refused / file-level infection,
3 internal error or incomplete evidence during --apply, 4 skipped (not Linux x86_64).
"""
from __future__ import print_function, division

import argparse
import base64
import binascii
import ctypes
import errno
import fnmatch
import json
import os
import re
import select
import struct
import sys
import time

# hashlib is deliberately NOT imported here (see hashing section).
VERSION = '2.0.9 (2026-12-16)'
PY3 = sys.version_info[0] >= 3

# --------------------------------------------------------------------------------------------
# str/bytes helpers (paths are handled as native str; bytes <-> str is lossless)
# --------------------------------------------------------------------------------------------
if PY3:
    integer_types = (int,)

    def enc(s):
        if isinstance(s, bytes):
            return s
        return s.encode('utf-8', 'surrogateescape')

    def txt(b):
        if isinstance(b, bytes):
            return b.decode('utf-8', 'surrogateescape')
        return b
else:  # Python 2.7
    integer_types = (int, long)  # noqa: F821

    def enc(s):
        if isinstance(s, unicode):  # noqa: F821
            return s.encode('utf-8')
        return s

    def txt(b):
        if isinstance(b, unicode):  # noqa: F821
            return b.encode('utf-8')
        return b


def jsafe(o):
    """Make an object JSON-serialisable on py2 and py3 (sets -> sorted lists, bytes -> text)."""
    if isinstance(o, dict):
        return dict((jsafe(k), jsafe(v)) for k, v in o.items())
    if isinstance(o, (list, tuple)):
        return [jsafe(x) for x in o]
    if isinstance(o, (set, frozenset)):
        return sorted([jsafe(x) for x in o], key=lambda x: repr(x))
    if PY3:
        if isinstance(o, bytes):
            return o.decode('utf-8', 'replace')
        if isinstance(o, str):
            return o.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')
        return o
    if isinstance(o, str):
        return o.decode('utf-8', 'replace')
    return o


def out(s=''):
    s = s + '\n'
    buf = getattr(sys.stdout, 'buffer', None)
    if PY3 and buf is not None:
        sys.stdout.flush()
        buf.write(s.encode('utf-8', 'surrogateescape'))
        buf.flush()
    else:
        if not PY3 and isinstance(s, unicode):  # noqa: F821
            s = s.encode('utf-8', 'replace')
        sys.stdout.write(s)
        sys.stdout.flush()


def iso(t):
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(t)) + 'Z'
    except Exception:
        return '?'


# --------------------------------------------------------------------------------------------
# Indicators
# --------------------------------------------------------------------------------------------
# The 36 libc functions the 1.8.3/1.8.4a implant interposes (exported at version BASE).
HOOKED = frozenset((
    'open open64 __open64_2 openat openat64 fopen fopen64 stat stat64 lstat lstat64 __xstat __xstat64 '
    '__lxstat __lxstat64 fstatat fstatat64 statx readdir readdir64 readlink readlinkat __readlink_chk '
    '__readlinkat_chk realpath __realpath_chk execve execv execvp execvpe execl posix_spawn posix_spawnp '
    'system popen connect').split())
# Libraries that legitimately export many of those names.
INTERPOSER_OK_SONAME = ('libc.so', 'libpthread.so', 'ld-linux', 'libasan.so', 'libtsan.so', 'liblsan.so',
                        'libhwasan.so', 'libfakeroot', 'libfakechroot', 'libsnoopy', 'libgtk3-nocsd',
                        'libnss_wrapper', 'libsocket_wrapper', 'libuid_wrapper', 'libpam_wrapper', 'libtsocks',
                        'libtorsocks', 'libproxychains', 'libdl.so', 'librt.so', 'libc_malloc_debug')
IOC_SOCK_RE = re.compile(r'^@(tmp|event)-[A-Za-z0-9]{10}$|^@UDEV-[A-Za-z0-9]{6,12}$')   # @UDEV-: libkeystats helper (30.11.2026)        # report-only; kills need --kill-only
IOC_SOCK_KNOWN = ('@tmp-AXavD9MZ6M', '@event-0YsOG9WSOE', '@event-lqG1FF5dwG', '@UDEV-4kAmkRW3',
                  '@tmp-l0UBpc2Emb')      # 2.0.9: + Ebury 1.8.5 (2.0.8 listed its helper as unknown-socket)
IMPLANT_NAME_RE = re.compile(r'^libkeyutils\.so\.1\.\d+\.\d+$')          # libkeyutils.so.1.9.2
GENUINE_NAME_RE = re.compile(r'^libkeyutils\.so\.1\.\d+$')               # libkeyutils.so.1.9
# quarantined names keep the original basename at the end (ino<N>__<dir>__libkeyutils.so.1.X.2), so that older
# detectors that look for mapped paths ending in '.2' (ebury_deep.py) still see processes that keep it mapped
QUAR_NAME_RE = re.compile(r'^ino\d+__.*libkeyutils\.so\.1\.\d+\.\d+$')
QUAR_PATH_RE = re.compile(r'(/ebury-live-cure-\d{8}T\d{6}Z/|/\.ebury-quarantine-\d{8}T\d{6}Z/|/EBURY-QUARANTINED-)')
# 2.0.6 (30.11.2026): + 63312 (deleted older generation on an Alma 8 node) and 67464 (libllz564 on CentOS 7 nodes)
# 2.0.9 (16.12.2026): + 67480 (Ebury 1.8.5: the 1.8.4a layout, helper socket @tmp-l0UBpc2Emb)
KNOWN_IMPLANT_SIZES = (64600, 63368, 63328, 57808, 63312, 67464, 67480)
# 2.0.6 (30.11.2026): the older libkeystats family has no hidden .2 file. A genuine-NAMED trojan libkeyutils.so.1.5 (forged
# rpmdb record) dlopens /usr/lib64/libkeystats.so (40224 B, built per host); on the CentOS 7 nodes 1.8.3 also ran as
# libllz564 (67464 B). Neither companion has 'keyutils' in its name. Companions are quarantined like implants.
COMPANION_RE = re.compile(r'^libkeystats\.so(\.[0-9]+)*$|^libllz564(\.so(\.[0-9]+)*)?$')
QUAR_PREFIX_RE = re.compile(r'^ino[0-9]+__.*__')                       # ino<N>__<dir>__<name> quarantine names
# sha256 -> description of trojans that carry a GENUINE libkeyutils name. Such a file never verifies (not even with
# --expect-sha256 or the trusted file), and a mapping of it is always flagged.
KNOWN_BAD = {
    '995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987':
        'trojan libkeyutils.so.1.5 (15688 B, forged rpmdb record; dlopens /usr/lib64/libkeystats.so; '
        'seen on CentOS 7 hosts)',
}
MASQUERADE = frozenset(('auditd', 'crond', 'anacron', 'arpd', 'acpid', 'rsyslogd', 'udevd', 'systemd-udevd',
                        'udevadm', 'sync', 'hostname', 'atd',
                        'blockdev', 'insmod', 'kmod'))   # 2.0.9: Ebury 1.8.5 helper names (insmod runs as kmod)
SSH_UNITS = frozenset(('ssh.service', 'sshd.service'))
SSH_COMMS = frozenset(('sshd', 'sshd-session', 'sshd-auth'))
SHELLS = frozenset(('sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'csh', 'tcsh', 'ash', 'busybox', 'fish'))
# processes whose presence in a session makes 'loginctl terminate-session' dangerous or needs the owner
LONG_LIVED_EXACT = frozenset(('screen', 'SCREEN', 'sftp-server', 'rsync', 'dd', 'borg', 'restic', 'tar', 'mysqldump',
                              'mariadb-dump', 'rclone', 'scp', 'ssh', 'ssh-agent', 'gpg-agent', 'md5sum', 'sha256sum',
                              'pg_dump', 'xtrabackup', 'mariabackup', 'cpbackup', 'pkgacct', 'claude', 'node', 'java'))
LONG_LIVED_PREFIX = ('qemu', 'tmux', 'virt-', 'guestfs', 'lxc-', 'python')


def is_long_lived(comm):
    return comm in LONG_LIVED_EXACT or comm.startswith(LONG_LIVED_PREFIX) or 'qemu' in comm


# the helper is exec'd with LD_PRELOAD="<libcrypto provider> <implant l_name> libz.so.1 libresolv.so.2"; the implant
# cuts only its own name out of the environment block, so this tail stays visible in /proc/PID/environ
HELPER_PRELOAD_MARK = b'libz.so.1 libresolv.so.2'
OPERATOR_KEY_FPS = {
    'SHA256:KlICz/B59619CpuQdGzgmmvzWBfTMUJ77EwihTYobuo': 'Ebury operator ssh-rsa key',
    'SHA256:OfLY0uF9SwOW9xVjiMXZGDfk6Atmz6CbHy4epknLm8Y': 'Ebury operator ssh-ed25519 key',
}
# Built-in key IOCs are only keys an ATTACKER planted; they do not depend on the incident. Kinds:
#   'attacker': hard finding wherever it appears; 'stolen': hard unless the line carries a from= restriction;
#   'review' (2.0.6): always a review item (soft), never a hard hit, with or without from=.
# 2.0.8 (02.12.2026): a fleet's own stolen, leaked or unknown keys are SITE IOCs, never built in. They come from the
# key-iocs file next to the tool (/root/ebury-cure/key-iocs, written by the drivers from STOLEN_KEY_FPS in the operator
# config) or from --key-iocs FILE; see load_key_iocs().
KEY_FP_PREFIXES = (
    ('SHA256:YQmy1hKF', 'attacker', 'nerat/widdow attacker key'),
)
KEY_BODY_IOCS = (('AAAAIP13pPAm', 'attacker', 'nerat/widdow attacker key body (known_ioc_nerat_ssh_key)'),)
KEY_COMMENT_IOCS = ()   # 2.0.7: the leaked key is matched by fingerprint; root keys without from= are a generic review item
KEY_KINDS = ('attacker', 'stolen', 'review')
KEY_IOCS_NAME = 'key-iocs'      # 2.0.8: 'PREFIX KIND LABEL...' lines + optional 'since YYYY-MM-DD', next to the tool
KEY_FP_PREFIX_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{4,43}$')     # at least 4 characters after 'SHA256:'
KEY_BODY_PREFIX_RE = re.compile(r'^AAAA[A-Za-z0-9+/=]{8,}$')       # 12+ base64 characters, like the built-in body IOC
# Every key blob starts with its key-type header. A body prefix that lies inside one, or adds fewer than 6 characters to
# its end, would match many keys: such a site line is malformed (the same rule as body_prefix_ok in ebury-common.sh).
# 03.12.2026 review: the list had 11 headers (RSA-1024/8192/16384, PuTTYgen's e=37 and old e=35 keys, DSA-2048 were
# missing, so their bare header passed as 'specific'). It is now built from the SSH wire format: ssh-rsa with e = 65537,
# 35, 37 and 768-16384 bits, ssh-dss 1024/2048/3072, ECDSA, Ed25519, the sk types (each: type, parameters, lengths and
# pad, cut to the base64 characters they fully fix). It catches a fragment cut anywhere in a listed header;
# blob_header_chars() catches the header of ANY key type, exponent or size when the fragment starts the blob.
KEY_BODY_HEADERS = (
    'AAAAB3NzaC1yc2EAAAADAQABAAAAgQ', 'AAAAB3NzaC1yc2EAAAADAQABAAABAQ', 'AAAAB3NzaC1yc2EAAAADAQABAAABgQ',
    'AAAAB3NzaC1yc2EAAAADAQABAAACAQ', 'AAAAB3NzaC1yc2EAAAADAQABAAAEAQ', 'AAAAB3NzaC1yc2EAAAADAQABAAAAYQ',
    'AAAAB3NzaC1yc2EAAAADAQABAAAAwQ', 'AAAAB3NzaC1yc2EAAAADAQABAAAIAQ',
    'AAAAB3NzaC1yc2EAAAABIwAAAIEA', 'AAAAB3NzaC1yc2EAAAABIwAAAQEA', 'AAAAB3NzaC1yc2EAAAABIwAAAYEA',
    'AAAAB3NzaC1yc2EAAAABIwAAAgEA', 'AAAAB3NzaC1yc2EAAAABIwAABAEA', 'AAAAB3NzaC1yc2EAAAABIwAAAGEA',
    'AAAAB3NzaC1yc2EAAAABIwAAAMEA', 'AAAAB3NzaC1yc2EAAAABIwAACAEA',
    'AAAAB3NzaC1yc2EAAAABJQAAAIEA', 'AAAAB3NzaC1yc2EAAAABJQAAAQEA', 'AAAAB3NzaC1yc2EAAAABJQAAAYEA',
    'AAAAB3NzaC1yc2EAAAABJQAAAgEA', 'AAAAB3NzaC1yc2EAAAABJQAABAEA', 'AAAAB3NzaC1yc2EAAAABJQAAAGEA',
    'AAAAB3NzaC1yc2EAAAABJQAAAMEA', 'AAAAB3NzaC1yc2EAAAABJQAACAEA',
    'AAAAB3NzaC1kc3MAAACBA', 'AAAAB3NzaC1kc3MAAAEBA', 'AAAAB3NzaC1kc3MAAAGBA',
    'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB',
    'AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhB',
    'AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFB',
    'AAAAC3NzaC1lZDI1NTE5AAAAI', 'AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAI',
    'AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBB')
NERAT_PATHS = ('/usr/lib/jvm/.cache/jre-runtime.dat', '/usr/lib/jvm/.cache/.installed', '/var/lib/apt/.state/pkgstated.dat',
               '/etc/systemd/system/java-jre-update.service', '/etc/systemd/system/apt-state-monitor.service',
               '/lib/systemd/system/java-jre-update.service', '/lib/systemd/system/apt-state-monitor.service',
               '/usr/lib/systemd/system/java-jre-update.service', '/usr/lib/systemd/system/apt-state-monitor.service')
# package managers and anything that runs ldconfig: the cure refuses while one runs, and re-checks before every directory
PKG_MANAGERS = frozenset(('apt', 'apt-get', 'aptitude', 'dpkg', 'unattended-upgr', 'unattended-upgrade',
                          'dnf', 'yum', 'rpm', 'microdnf', 'upcp', 'rpmup', 'cagefsctl', 'ldconfig', 'ldconfig.real',
                          'yum-cron', 'dnf-automatic', 'needrestart'))
# 2.0.6 (30.11.2026): cPanel's upcp rewrites $0 ('cPanel Update (upcp) - Master') and cron runs it as
# 'sh -c (fix-cpanel-perl; upcp --cron)', so comm alone misses it: these are matched anywhere in /proc/PID/cmdline
PKG_CMDLINE_MARKS = (b'upcp', b'updatenow', b'cPanel Update')

# sha256 of genuine libraries seen in the fleet: (basename, provenance, upstream).
#   upstream=True  : the hash was taken from the official package extracted OFF the fleet -> a strong anchor
#   upstream=False : fleet-consistent only (rpmdb/dpkg of infected hosts) -> corroboration, never enough for --apply
# --expect-sha256 (from a package you extracted on a clean machine) and the trusted file are strong anchors.
KNOWN_GOOD = {
    'dfe70bd63f57aa3fc805f88ffb04b9440794faacbf7cffd080fc68984d25f3fb':
        ('libkeyutils.so.1.5', 'CentOS 7 keyutils-libs-1.5.8-3.el7; matched the RPM downloaded from vault.centos.org on 2026-11-28', True),
    '2777d33d48dd4c49fc2a34602034d381dc8a867b6803813a5ad2a8bd954fa75d':
        ('libkeyutils.so.1.6', 'AlmaLinux 8 keyutils-libs; matched the rpmdb digest on one node only', False),
    '81e5c45716b8393b7c8fc7aba62b899537c21ac14f75b1410adbfe18c0230aeb':
        ('libkeyutils.so.1.10', 'EL9/CloudLinux 9 keyutils-libs-1.6.3; rpmdb digest match', False),
    'ad20d5fb89df5297073b46373c65bfbb01f33a00b4949894055d29a7fcf00900':
        ('libkeyutils.so.1.9', 'Ubuntu 22.04 libkeyutils1 1.6.1', False),
    'f48214417757f18793ed6e180cc14ee1d6f04252a518fc7270e8ca1d0b4260fe':
        ('libkeyutils.so.1.10', 'Ubuntu 24.04 libkeyutils1 1.6.3; seen on clean hosts', False),
    '3b2f8f3f07a1f8083f1084c6d61f242071fb6e6938a318dbf968b345507c7b71':
        ('libkeyutils.so.1.10', 'Debian 12 libkeyutils1 1.6.3-2; matched the dpkg md5sums inside an LXC container on a Virtualizor node (22448 B)', False),
}
TRUSTED_FILE = '/etc/ebury-check/trusted-sha256'      # '<sha256> <basename> <provenance...>' lines, written at step 11
UNEXPLAINED_FILE = '/etc/ebury-check/unexplained'     # if present: --verify is SUSPICIOUS until the operator removes it
PAM_DIRS = ('/usr/lib64/security', '/lib64/security', '/lib/x86_64-linux-gnu/security', '/usr/lib/x86_64-linux-gnu/security',
            '/lib/security', '/usr/lib/security')
SYSTEMD_DIRS = ('/etc/systemd/system', '/run/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system',
                # systemd >= 236 keeps systemd-run units here (an Alma 8 node: 3 units with LD_PRELOAD=libkeyutils.so.1 were missed)
                '/run/systemd/transient', '/etc/systemd/system.control', '/run/systemd/system.control')
# 2.0.6 (30.11.2026): 'systemd-run --user' units live per user; these dirs of every numeric /run/user/<uid> are scanned
# (raw listdir): transient/ (systemd >= 236), user/ (systemd 219 = EL7: a '# Transient stub' plus <unit>.d/50-*.conf
# drop-ins) and user.control/. Only uid 0's are trusted: the tool never opens a path named in another user's unit
USER_UNIT_FMTS = ('/run/user/%s/systemd/transient', '/run/user/%s/systemd/user', '/run/user/%s/systemd/user.control')
LOGS = (('/var/log/wtmp', 'tail', 64 << 20), ('/var/log/btmp', 'tail', 64 << 20), ('/var/log/lastlog', 'head', 16 << 20),
        ('/var/log/auth.log', 'tail', 64 << 20), ('/var/log/secure', 'tail', 64 << 20),
        ('/var/log/audit/audit.log', 'tail', 64 << 20))
SMOKE = (('/usr/bin/keyctl', ['--version']), ('/bin/keyctl', ['--version']), ('/usr/bin/curl', ['--version']),
         ('/usr/sbin/sshd', ['-t']))
LOADER_ERR_RE = re.compile(r'error while loading shared libraries|cannot open shared object|symbol lookup error|'
                           r'version `KEYUTILS|wrong ELF class|invalid ELF header')

BASE_LIBDIRS = ('/usr/lib64', '/usr/lib/x86_64-linux-gnu', '/lib64', '/lib/x86_64-linux-gnu',
                '/usr/lib', '/lib', '/usr/local/lib64', '/usr/local/lib')
HWCAP_NAMES = frozenset(('tls', 'x86_64', 'haswell', 'sse2', 'avx512_1', 'i686', 'glibc-hwcaps',
                         'x86-64-v2', 'x86-64-v3', 'x86-64-v4'))
CAGEFS_SKELETON = '/usr/share/cagefs-skeleton'

# --------------------------------------------------------------------------------------------
# Raw kernel interface
# --------------------------------------------------------------------------------------------
NR = dict(read=0, write=1, close=3, fstat=5, ioctl=16, pread64=17, dup2=33, getpid=39, execve=59, kill=62,
          fsync=74, fchmod=91, getuid=102, geteuid=107, statfs=137, getdents64=217, exit_group=231, openat=257,
          mkdirat=258, newfstatat=262, renameat=264, linkat=265, symlinkat=266, readlinkat=267,
          fchmodat=268, renameat2=316, statx=332, pidfd_send_signal=424, pidfd_open=434)
AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW = 0x100
O_RDONLY, O_WRONLY = 0, 1
O_CREAT, O_EXCL, O_TRUNC = 0o100, 0o200, 0o1000
O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC, O_NOATIME = 0o200000, 0o400000, 0o2000000, 0o1000000
O_NONBLOCK = 0o4000
SIGTERM, SIGKILL, SIGSTOP, SIGCONT = 15, 9, 19, 18
RENAME_NOREPLACE = 1
FS_IOC_GETFLAGS = 0x80086601
FS_IMMUTABLE_FL, FS_APPEND_FL = 0x10, 0x20
S_IFMT, S_IFREG, S_IFDIR, S_IFLNK = 0o170000, 0o100000, 0o040000, 0o120000

# endbr64 ; mov rax,rdi ; mov rdi,rsi ; mov rsi,rdx ; mov rdx,rcx ; mov r10,r8 ; mov r8,r9 ;
# mov r9,[rsp+8] ; syscall ; ret       long raw(long nr, long a1, ..., long a6)
TRAMPOLINE = (b'\xf3\x0f\x1e\xfa'
              b'\x48\x89\xf8\x48\x89\xf7\x48\x89\xd6\x48\x89\xca'
              b'\x4d\x89\xc2\x4d\x89\xc8\x4c\x8b\x4c\x24\x08'
              b'\x0f\x05\xc3')


class RawError(Exception):
    def __init__(self, op, err, path=None):
        self.op, self.err, self.path = op, err, path
        Exception.__init__(self, '%s %s: [errno %d] %s' % (op, path if path is not None else '', err, os.strerror(err)))


class Kernel(object):
    """Issues syscalls through a private trampoline (preferred) or through glibc syscall()."""

    def __init__(self, allow_trampoline=True):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.fn = None
        self.mode = 'libc-syscall'
        self.notes = []
        self._page = None
        if allow_trampoline:
            try:
                self._build_trampoline()
                self.mode = 'trampoline'
            except Exception as e:
                self.fn = None
                self.notes.append('trampoline unavailable (%s); falling back to glibc syscall()' % e)

    def _build_trampoline(self):
        PROT_R, PROT_W, PROT_X = 1, 2, 4
        MAP_PRIVATE, MAP_ANON = 0x02, 0x20
        mm = self.libc.mmap
        mm.restype = ctypes.c_void_p
        mm.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        addr = mm(None, 4096, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON, -1, 0)
        if not addr or addr == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_errno(), 'mmap failed')
        ctypes.memmove(addr, TRAMPOLINE, len(TRAMPOLINE))
        mp = self.libc.mprotect
        mp.restype = ctypes.c_int
        mp.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        if mp(addr, 4096, PROT_R | PROT_X) != 0:
            raise OSError(ctypes.get_errno(), 'mprotect(PROT_EXEC) refused (SELinux deny_execmem?)')
        self._page = addr
        proto = ctypes.CFUNCTYPE(ctypes.c_long, *([ctypes.c_long] * 7))
        self.fn = proto(addr)

    @staticmethod
    def _arg(a, keep):
        if a is None:
            return 0
        if isinstance(a, bool):
            return int(a)
        if isinstance(a, integer_types):
            return a
        if isinstance(a, bytes):
            b = ctypes.create_string_buffer(a)
            keep.append(b)
            return ctypes.addressof(b)
        return ctypes.addressof(a)   # ctypes buffer / array

    def sc(self, nr, *args):
        """Returns (result, errno). errno == 0 means success."""
        keep = []
        av = [self._arg(a, keep) for a in args]
        av += [0] * (6 - len(av))
        if self.fn is not None:
            r = self.fn(nr, *av)
            if -4096 < r < 0:
                return r, -r
            return r, 0
        ctypes.set_errno(0)
        r = self.libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in av])
        if r == -1:
            return -1, ctypes.get_errno() or errno.EIO
        return r, 0

    def crosscheck(self):
        """Self-test. Returns a list of problems (empty = trustworthy)."""
        problems = []
        pid, e = self.sc(NR['getpid'])
        if e or pid != os.getpid():
            problems.append('raw getpid returned %r (errno %r), os.getpid() is %d' % (pid, e, os.getpid()))
        probes = ('/proc/%d/exe' % os.getpid(), '/proc/%d/ns/mnt' % os.getpid())

        def sample():
            res = []
            for p in probes:
                res.append(r_readlink(p))
            ents = r_listdir('/')
            res.append(sorted(n for n, _, _ in ents) if ents is not None else None)
            st = r_stat('/proc/%d' % os.getpid())
            res.append((st['dev'], st['ino']) if st else None)
            return res
        if self.fn is not None:
            a = sample()
            saved, self.fn = self.fn, None
            try:
                b = sample()
            finally:
                self.fn = saved
            if a != b:
                problems.append('trampoline and glibc syscall() disagree on read-only probes (libc syscall() is not trustworthy)')
            if a[0] is None or a[2] is None:
                problems.append('raw readlink/getdents64 self-probe failed')
        else:
            addr = ctypes.cast(self.libc.syscall, ctypes.c_void_p).value
            region = None
            maps = r_read('/proc/%d/maps' % os.getpid(), 1 << 22) or b''
            for line in txt(maps).splitlines():
                f = line.split(None, 5)
                lo, hi = [int(x, 16) for x in f[0].split('-')]
                if lo <= addr < hi:
                    region = f[5] if len(f) == 6 else '(anonymous)'
                    break
            base = (region or '').rsplit('/', 1)[-1]
            if not re.match(r'^libc([.-]|\.so)', base) or 'keyutils' in (region or ''):
                problems.append('glibc syscall() resolves to %r, not to libc' % region)
            else:
                self.notes.append('libc syscall() at 0x%x is inside %s' % (addr, region))
        return problems


K = None          # Kernel instance, set in main()
DBUF = ctypes.create_string_buffer(1 << 18)
RBUF = ctypes.create_string_buffer(1 << 16)


def _chk(op, r, path=None):
    ret, err = r
    if err:
        raise RawError(op, err, path)
    return ret


def r_open(path, flags, mode=0, noatime=False):
    if noatime:
        r = K.sc(NR['openat'], AT_FDCWD, enc(path), flags | O_CLOEXEC | O_NOATIME, mode)
        if r[1] not in (errno.EPERM, errno.EINVAL):
            return _chk('openat', r, path)
    return _chk('openat', K.sc(NR['openat'], AT_FDCWD, enc(path), flags | O_CLOEXEC, mode), path)


def r_close(fd):
    K.sc(NR['close'], fd)


def _readfd(fd, limit):
    parts, tot = [], 0
    while tot < limit:
        n, e = K.sc(NR['read'], fd, RBUF, min(len(RBUF), limit - tot))
        if e == errno.EINTR:
            continue
        if e:
            raise RawError('read', e)
        if n <= 0:
            break
        parts.append(RBUF.raw[:n])
        tot += n
    return b''.join(parts)


def r_read(path, limit=1 << 26, follow=True, noatime=True):
    """Raw open+read (O_NOATIME where allowed, so the evidence keeps its atime). Returns bytes or None."""
    try:
        fd = r_open(path, O_RDONLY | (0 if follow else O_NOFOLLOW), noatime=noatime)
    except RawError:
        return None
    try:
        return _readfd(fd, limit)
    except RawError:
        return None
    finally:
        r_close(fd)


def r_read_reg(path, limit=1 << 20, follow=False):
    """2.0.6: raw read of a path an unprivileged user controls (/home/*/.ssh, /run/user/<uid>). O_NONBLOCK: a FIFO
    cannot hang the tool; O_NOFOLLOW (default): a symlink to /dev/watchdog is never opened (an open arms it, the host
    resets); fstat on the open fd: only a regular file is read. Returns bytes or None."""
    try:
        fd = r_open(path, O_RDONLY | O_NONBLOCK | (0 if follow else O_NOFOLLOW), noatime=True)
    except RawError:
        return None
    try:
        buf = ctypes.create_string_buffer(256)
        r, e = K.sc(NR['fstat'], fd, buf)
        if e or (STRUCT_STAT.unpack_from(buf.raw, 0)[3] & S_IFMT) != S_IFREG:
            return None
        return _readfd(fd, limit)
    except RawError:
        return None
    finally:
        r_close(fd)


def r_pread(fd, size, off):
    buf = ctypes.create_string_buffer(size)
    n, e = K.sc(NR['pread64'], fd, buf, size, off)
    if e or n <= 0:
        return None
    return buf.raw[:n]


STRUCT_STAT = struct.Struct('<QQQIIIiQqqqqqqqqq')


def _stat(path, flags):
    buf = ctypes.create_string_buffer(256)
    r, e = K.sc(NR['newfstatat'], AT_FDCWD, enc(path), buf, flags)
    if e:
        return None
    v = STRUCT_STAT.unpack_from(buf.raw, 0)
    return dict(dev=v[0], ino=v[1], nlink=v[2], mode=v[3], uid=v[4], gid=v[5], size=v[8],
                atime=v[11], atime_ns=v[12], mtime=v[13], mtime_ns=v[14], ctime=v[15], ctime_ns=v[16])


def r_lstat(path):
    return _stat(path, AT_SYMLINK_NOFOLLOW)


def r_stat(path):
    return _stat(path, 0)


def r_statx_btime(path):
    """Birth time (sec, nsec) via statx(AT_SYMLINK_NOFOLLOW, STATX_BTIME), or None (kernel < 4.11, fs without btime)."""
    buf = ctypes.create_string_buffer(256)
    r, e = K.sc(NR['statx'], AT_FDCWD, enc(path), AT_SYMLINK_NOFOLLOW, 0x800, buf)
    if e:
        return None
    mask = struct.unpack_from('<I', buf.raw, 0)[0]
    if not mask & 0x800:
        return None
    sec, nsec = struct.unpack_from('<qI', buf.raw, 0x50)
    return (sec, nsec)


def r_statfs(path):
    """Free space of the filesystem holding path: dict(bavail_bytes, total_bytes) or None."""
    buf = ctypes.create_string_buffer(120)
    r, e = K.sc(NR['statfs'], enc(path), buf)
    if e:
        return None
    v = struct.unpack_from('<qqQQQQQ', buf.raw, 0)
    frsize = struct.unpack_from('<q', buf.raw, 72)[0] or v[1]
    return dict(bavail_bytes=v[4] * frsize, total_bytes=v[2] * frsize)


def r_read_part(path, cap, where='tail'):
    """Raw read of at most cap bytes from the head or the tail of a file (logs). Returns (bytes, size) or (None, None)."""
    st = r_stat(path)
    if not st or (st['mode'] & S_IFMT) != S_IFREG:
        return None, None
    try:
        fd = r_open(path, O_RDONLY, noatime=True)
    except RawError:
        return None, None
    try:
        off = max(0, st['size'] - cap) if where == 'tail' else 0
        parts, got = [], 0
        while got < min(cap, st['size'] - off):
            d = r_pread(fd, min(1 << 20, cap - got), off + got)
            if not d:
                break
            parts.append(d)
            got += len(d)
        return b''.join(parts), st['size']
    finally:
        r_close(fd)


def r_listdir(path):
    """Raw getdents64. Returns [(name, d_type, d_ino)] or None."""
    try:
        fd = r_open(path, O_RDONLY | O_DIRECTORY)
    except RawError:
        return None
    res = []
    try:
        while True:
            n, e = K.sc(NR['getdents64'], fd, DBUF, len(DBUF))
            if e == errno.EINTR:
                continue
            if e or n <= 0:
                break
            raw = DBUF.raw[:n]
            off = 0
            while off < n:
                ino, _doff, reclen = struct.unpack_from('<QqH', raw, off)
                dtype = struct.unpack_from('<B', raw, off + 18)[0]
                name = raw[off + 19:off + reclen].split(b'\0', 1)[0]
                if name not in (b'.', b'..'):
                    res.append((txt(name), dtype, ino))
                if reclen <= 0:
                    break
                off += reclen
    finally:
        r_close(fd)
    return res


def r_readlink(path):
    buf = ctypes.create_string_buffer(4097)
    n, e = K.sc(NR['readlinkat'], AT_FDCWD, enc(path), buf, 4096)
    if e or n < 0:
        return None
    return txt(buf.raw[:n])


def r_mkdir(path, mode):
    _chk('mkdirat', K.sc(NR['mkdirat'], AT_FDCWD, enc(path), mode), path)
    _chk('fchmodat', K.sc(NR['fchmodat'], AT_FDCWD, enc(path), mode), path)   # defeat umask


def r_rename_noreplace(old, new):
    r, e = K.sc(NR['renameat2'], AT_FDCWD, enc(old), AT_FDCWD, enc(new), RENAME_NOREPLACE)
    if not e:
        return 'renameat2(RENAME_NOREPLACE)'
    if e not in (errno.ENOSYS, errno.EINVAL):
        raise RawError('renameat2', e, '%s -> %s' % (old, new))
    if r_lstat(new) is not None:      # old kernel (CentOS 7): check, then plain renameat in our private dir
        raise RawError('renameat', errno.EEXIST, new)
    _chk('renameat', K.sc(NR['renameat'], AT_FDCWD, enc(old), AT_FDCWD, enc(new)), '%s -> %s' % (old, new))
    return 'renameat'


def r_rename_replace(old, new):
    """Atomic replace of 'new' (used only to swap a freshly created temp entry over a link/file)."""
    _chk('renameat', K.sc(NR['renameat'], AT_FDCWD, enc(old), AT_FDCWD, enc(new)), '%s -> %s' % (old, new))


def r_link(old, new):
    """Hard link; with flags=0 a symlink is linked itself (not followed)."""
    _chk('linkat', K.sc(NR['linkat'], AT_FDCWD, enc(old), AT_FDCWD, enc(new), 0), '%s -> %s' % (old, new))


def r_symlink(target, path):
    _chk('symlinkat', K.sc(NR['symlinkat'], enc(target), AT_FDCWD, enc(path)), path)


def r_chmod(path, mode):
    _chk('fchmodat', K.sc(NR['fchmodat'], AT_FDCWD, enc(path), mode), path)


def r_write_new(path, data, mode=0o400):
    fd = r_open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode)
    try:
        _chk('fchmod', K.sc(NR['fchmod'], fd, mode), path)
        off = 0
        while off < len(data):
            chunk = data[off:off + (1 << 20)]
            n, e = K.sc(NR['write'], fd, chunk, len(chunk))
            if e == errno.EINTR:
                continue
            if e:
                raise RawError('write', e, path)
            off += n
        _chk('fsync', K.sc(NR['fsync'], fd), path)
    finally:
        r_close(fd)


def r_fsync_path(path):
    try:
        fd = r_open(path, O_RDONLY | O_DIRECTORY)
    except RawError:
        return
    try:
        K.sc(NR['fsync'], fd)
    finally:
        r_close(fd)


def r_fsflags(path):
    """chattr flags via FS_IOC_GETFLAGS, or None."""
    try:
        fd = r_open(path, O_RDONLY | O_NOFOLLOW)
    except RawError:
        return None
    try:
        v = ctypes.c_long(0)
        r, e = K.sc(NR['ioctl'], fd, FS_IOC_GETFLAGS, v)
        return None if e else int(v.value & 0xffffffff)
    finally:
        r_close(fd)


def r_kill(pid, sig):
    return K.sc(NR['kill'], pid, sig)[1]


def r_pidfd_open(pid):
    fd, e = K.sc(NR['pidfd_open'], pid, 0)
    return None if e else fd


def r_pidfd_signal(fd, sig):
    return K.sc(NR['pidfd_send_signal'], fd, sig, 0, 0)[1]


def r_spawn(argv, env, timeout=120):
    """fork() + raw execve(): the child gets exactly 'env' (no LD_PRELOAD can be injected by a libc hook).
    Returns (exit_code, output_text)."""
    rfd, wfd = os.pipe()
    cargv = (ctypes.c_char_p * (len(argv) + 1))(*([enc(a) for a in argv] + [None]))
    cenv = (ctypes.c_char_p * (len(env) + 1))(*([enc(x) for x in env] + [None]))
    path = ctypes.create_string_buffer(enc(argv[0]))
    devnull = ctypes.create_string_buffer(b'/dev/null')
    pid = os.fork()
    if pid == 0:
        try:
            fd0, e0 = K.sc(NR['openat'], AT_FDCWD, devnull, O_RDONLY, 0)
            if not e0:
                K.sc(NR['dup2'], fd0, 0)
            K.sc(NR['dup2'], wfd, 1)
            K.sc(NR['dup2'], wfd, 2)
            K.sc(NR['execve'], path, cargv, cenv)
        finally:
            K.sc(NR['exit_group'], 127)
            os._exit(127)
    os.close(wfd)
    chunks, deadline = [], time.time() + timeout
    while True:
        left = deadline - time.time()
        if left <= 0:
            r_kill(pid, SIGTERM)
            t_end = time.time() + 10
            while time.time() < t_end:
                try:
                    wp, _st = os.waitpid(pid, os.WNOHANG)
                except OSError:
                    wp = pid
                if wp == pid:
                    os.close(rfd)
                    return -1, txt(b''.join(chunks) + b'\n[timeout, SIGTERM]')
                time.sleep(0.2)
            r_kill(pid, SIGKILL)
            chunks.append(b'\n[timeout, SIGKILL after SIGTERM]')
            break
        try:
            rl = select.select([rfd], [], [], left)[0]
        except (OSError, select.error):
            continue
        if not rl:
            continue
        data = os.read(rfd, 65536)
        if not data:
            break
        chunks.append(data)
    os.close(rfd)
    _, status = os.waitpid(pid, 0)
    rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
    return rc, txt(b''.join(chunks))


def libc_listdir(path):
    """What hooked libc shows (only meaningful when this process itself is infected)."""
    try:
        return set(txt(x) for x in os.listdir(path))
    except Exception:
        return None


def my_pid():
    return os.getpid()


def platform_ok():
    return sys.platform.startswith('linux') and os.uname()[4] in ('x86_64', 'amd64')


# --------------------------------------------------------------------------------------------
# Small helpers on top of the raw layer
# --------------------------------------------------------------------------------------------
def dev_mm(dev):
    return (((dev >> 8) & 0xfff) | ((dev >> 32) & ~0xfff), (dev & 0xff) | ((dev >> 12) & ~0xff))


def flat(path):
    return path.strip('/').replace('/', '__') or 'root'


# ---- hashing without loading the implant -------------------------------------------------------------------
# On CentOS 7, python's _hashlib links libssl.so.10, which needs krb5, which needs libkeyutils.so.1 = the implant
# before the relink. So hashlib is imported only when (a) the DT_NEEDED closure of _hashlib, read with our own ELF
# parser, contains no libkeyutils, or (b) every host libkeyutils.so.1 link resolves to the verified genuine file.
# Until then a pure-python SHA-256/MD5 is used (only small files are hashed before the relink; evidence written
# before it is verified by reading it back byte for byte, and hashed for the MANIFEST at the end).
_HASHLIB = [None]


def _icbrt(n):
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x * x * x > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _isqrt(n):
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            break
        x = y
    while x * x > n:
        x -= 1
    while (x + 1) * (x + 1) <= n:
        x += 1
    return x


def _primes(n):
    res, c = [], 2
    while len(res) < n:
        if all(c % q for q in res if q * q <= c):
            res.append(c)
        c += 1
    return res


_PR = _primes(64)
_K256 = [_icbrt(p << 96) & 0xffffffff for p in _PR]
_H256 = [_isqrt(p << 64) & 0xffffffff for p in _PR[:8]]
_MD5_S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
_MD5_K = [int(abs(__import__('math').sin(i + 1)) * 4294967296.0) & 0xffffffff for i in range(64)]


def _sha256_py(data):
    M = 0xffffffff
    d = bytearray(data)
    ml = len(d) * 8
    d += b'\x80'
    d += b'\x00' * ((56 - len(d) % 64) % 64)
    d += struct.pack('>Q', ml)
    h = list(_H256)
    K = _K256
    for off in range(0, len(d), 64):
        w = list(struct.unpack('>16I', bytes(d[off:off + 64])))
        for i in range(16, 64):
            x, y = w[i - 15], w[i - 2]
            s0 = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3)
            s1 = ((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M)
        a, b, c, e_, e, f, g, hh = h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
        for i in range(64):
            S1 = (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) & M
            t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) & M
            S0 = (((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) & M
            t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) & M
            hh, g, f, e = g, f, e, (e_ + t1) & M
            e_, c, b, a = c, b, a, (t1 + t2) & M
        h = [(v + n) & M for v, n in zip(h, (a, b, c, e_, e, f, g, hh))]
    return struct.pack('>8I', *h)


def _md5_py(data):
    M = 0xffffffff
    d = bytearray(data)
    ml = (len(d) * 8) & 0xffffffffffffffff
    d += b'\x80'
    d += b'\x00' * ((56 - len(d) % 64) % 64)
    d += struct.pack('<Q', ml)
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
    for off in range(0, len(d), 64):
        w = struct.unpack('<16I', bytes(d[off:off + 64]))
        a, b, c, dd = h
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & dd), i
            elif i < 32:
                f, g = (dd & b) | (~dd & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ dd, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~dd & M)), (7 * i) % 16
            f = (f + a + _MD5_K[i] + w[g]) & M
            a, dd, c = dd, c, b
            b = (b + (((f << _MD5_S[i]) | (f >> (32 - _MD5_S[i]))) & M)) & M
        h = [(x + y) & M for x, y in zip(h, (a, b, c, dd))]
    return struct.pack('<4I', *h)


def _hexs(b):
    return txt(binascii.hexlify(b))


def hashlib_mod():
    """The hashlib module if importing it cannot pull the implant into this process, else None."""
    if _HASHLIB[0] is None and C.hashlib_ok:
        import hashlib as _h
        _HASHLIB[0] = _h
    return _HASHLIB[0]


def digest_bytes(data, algo='sha256'):
    h = hashlib_mod()
    if h is not None:
        return h.new(algo, data).digest()
    if algo == 'sha256':
        return _sha256_py(data)
    if algo == 'md5':
        return _md5_py(data)
    raise ValueError('digest %s needs hashlib, which is not safe to import yet' % algo)


def sha256_bytes(b):
    return _hexs(digest_bytes(b, 'sha256'))


def md5_bytes(b):
    return _hexs(digest_bytes(b, 'md5'))


def find_lib(name, dirs=('/usr/lib64', '/lib64', '/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu', '/usr/lib', '/lib')):
    for d in dirs:
        st = r_stat(d + '/' + name)
        if st and (st['mode'] & S_IFMT) == S_IFREG:
            return d + '/' + name
    return None


def hashlib_pulls_keyutils():
    """True / False / None (unknown): does importing hashlib load libkeyutils (DT_NEEDED closure of _hashlib)?"""
    path = None
    try:
        if PY3:
            import importlib.util
            spec = importlib.util.find_spec('_hashlib')
            path = getattr(spec, 'origin', None) if spec else None
            if path in (None, 'built-in'):
                return False if spec else None
        else:
            import imp
            fobj, path, _desc = imp.find_module('_hashlib')
            if fobj:
                fobj.close()
    except Exception:
        return None
    if not path or not path.startswith('/'):
        return None
    seen, queue = set(), [path]
    while queue and len(seen) < 96:
        cur = queue.pop()
        if cur in seen:
            continue
        seen.add(cur)
        info = elf_info(r_read(cur, 1 << 25))
        if not info.get('ok'):
            continue
        for n in info.get('needed') or []:
            if 'keyutils' in n:
                return True
            if n.startswith(('libc.so', 'ld-linux', 'libpthread.so', 'libdl.so', 'libm.so', 'librt.so')):
                continue
            q = find_lib(n)
            if q and q not in seen:
                queue.append(q)
    return False


def is_dir(path):
    st = r_stat(path)
    return bool(st) and (st['mode'] & S_IFMT) == S_IFDIR


def resolve_path(path):
    """realpath() with raw lstat/readlink."""
    parts = [p for p in path.split('/') if p]
    cur, hops = '/', 0
    while parts:
        p = parts.pop(0)
        if p == '.':
            continue
        if p == '..':
            cur = cur.rstrip('/').rsplit('/', 1)[0] or '/'
            continue
        nxt = cur.rstrip('/') + '/' + p
        st = r_lstat(nxt)
        if st and (st['mode'] & S_IFMT) == S_IFLNK:
            hops += 1
            if hops > 40:
                return nxt
            t = r_readlink(nxt) or ''
            if t.startswith('/'):
                cur = '/'
            parts = [x for x in t.split('/') if x] + parts
            continue
        cur = nxt
    return cur


def resolve_in_root(root, rel):
    """True if every component of root+rel is a real directory (no symlink may lead out of the root)."""
    cur = root
    for comp in [c for c in rel.split('/') if c]:
        cur = cur + '/' + comp
        st = r_lstat(cur)
        if not st or (st['mode'] & S_IFMT) != S_IFDIR:
            return False
    return True


def read_stat(pid):
    b = r_read('/proc/%d/stat' % pid, 8192)
    if not b:
        return None
    s = txt(b)
    try:
        lp, rp = s.index('('), s.rindex(')')
        rest = s[rp + 2:].split()
        return dict(comm=s[lp + 1:rp], state=rest[0], ppid=int(rest[1]), pgrp=int(rest[2]), sid=int(rest[3]),
                    starttime=int(rest[19]))
    except (ValueError, IndexError):
        return None


def read_status_uid(pid):
    for line in txt(r_read('/proc/%d/status' % pid, 1 << 16) or b'').splitlines():
        if line.startswith('Uid:'):
            f = line.split()
            try:
                return int(f[1]), int(f[2])
            except (IndexError, ValueError):
                return None, None
    return None, None


def cgroup_of(pid):
    data = txt(r_read('/proc/%d/cgroup' % pid, 1 << 16) or b'')
    path = None
    for line in data.splitlines():
        parts = line.split(':', 2)
        if len(parts) != 3:
            continue
        if parts[0] == '0' and parts[1] == '':
            path = parts[2]
            break
        if parts[1] == 'name=systemd':
            path = parts[2]
    return classify_cgroup(path or '')


def classify_cgroup(path):
    segs = [s for s in path.split('/') if s]
    for s in segs:
        if s.startswith('lxc.payload.'):
            return 'container', 'lxc:' + s[len('lxc.payload.'):], path
        if s.startswith('lxc.monitor.'):
            return 'container-monitor', 'lxc:' + s[len('lxc.monitor.'):], path
    if len(segs) >= 2 and segs[0] == 'lxc':
        return 'container', 'lxc:' + segs[1], path
    for s in segs:
        if s.startswith('machine-') and s.endswith('.scope'):
            return 'vm', s, path
        if (s.startswith('docker-') or s.startswith('libpod-') or s.startswith('cri-containerd-')) and s.endswith('.scope'):
            return 'container', s, path
    if 'machine.slice' in segs:
        return 'vm', segs[-1], path
    for s in reversed(segs):
        if s.startswith('session-') and s.endswith('.scope'):
            return 'session', s, path
        if re.match(r'^user@\d+\.service$', s):
            return 'user-manager', s, path
    if segs == ['init.scope']:
        return 'init', 'init.scope', path
    for s in reversed(segs):
        if s.endswith('.service'):
            return 'service', s, path
    for s in reversed(segs):
        if s.endswith('.scope'):
            return 'scope', s, path
    return 'other', path or '?', path


def vm_name(cmdline):
    for i, a in enumerate(cmdline):
        if a == '-name' and i + 1 < len(cmdline):
            m = re.search(r'guest=([^,]+)', cmdline[i + 1])
            return m.group(1) if m else cmdline[i + 1].split(',')[0]
    return None


# --------------------------------------------------------------------------------------------
# ELF (read-only parsing from program headers; works on files without section headers)
# --------------------------------------------------------------------------------------------
def _gnu_nsyms(d, off):
    nb, symoff, bloom, _shift = struct.unpack_from('<IIII', d, off)
    if nb > 1 << 20 or bloom > 1 << 20:
        return None
    boff = off + 16 + bloom * 8
    coff = boff + nb * 4
    mx = 0
    for i in range(nb):
        mx = max(mx, struct.unpack_from('<I', d, boff + 4 * i)[0])
    if mx < symoff:
        return symoff
    idx = mx
    for _ in range(1 << 20):
        h = struct.unpack_from('<I', d, coff + 4 * (idx - symoff))[0]
        idx += 1
        if h & 1:
            break
    return idx


def elf_info(d):
    try:
        return _elf_info(d)
    except Exception as e:
        return dict(ok=False, error='parse error: %s' % e, exports=set(), hooked=[])


def _elf_info(d):
    if d is None or len(d) < 64 or d[:4] != b'\x7fELF':
        return dict(ok=False, error='not an ELF file', exports=set(), hooked=[])
    cls, data = struct.unpack_from('BB', d, 4)
    if cls != 2 or data != 1:
        return dict(ok=False, error='not ELF64 little-endian', exports=set(), hooked=[])
    e_type, e_machine = struct.unpack_from('<HH', d, 16)
    e_phoff = struct.unpack_from('<Q', d, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from('<HH', d, 54)
    e_shnum = struct.unpack_from('<H', d, 60)[0]
    loads, dyn, interp = [], None, False
    for i in range(min(e_phnum, 128)):
        o = e_phoff + i * e_phentsize
        if o + 56 > len(d):
            break
        p_type, _fl, p_off, p_vaddr, _pa, p_filesz, _ms, _al = struct.unpack_from('<IIQQQQQQ', d, o)
        if p_type == 1:
            loads.append((p_vaddr, p_off, p_filesz))
        elif p_type == 2:
            dyn = (p_off, p_filesz)
        elif p_type == 3:
            interp = True
    info = dict(ok=e_machine == 62, error=None if e_machine == 62 else 'machine %d is not x86-64' % e_machine,
                e_type=e_type, interp=interp, shnum=e_shnum, soname=None, needed=[], exports=set(),
                prelinked=False, nsyms=0, hooked=[])
    if dyn is None:
        return info

    def v2o(v):
        for va, off, sz in loads:
            if va <= v < va + sz:
                return v - va + off
        return None
    tags, needed = {}, []
    off, sz = dyn
    for i in range(min(sz // 16, 4096)):
        o = off + i * 16
        if o + 16 > len(d):
            break
        tag, val = struct.unpack_from('<qQ', d, o)
        if tag == 0:
            break
        if tag == 1:
            needed.append(val)
        else:
            tags.setdefault(tag, val)
    if 0x6ffffdf5 in tags or 0x6ffffdf8 in tags:       # DT_GNU_PRELINKED / DT_CHECKSUM
        info['prelinked'] = True
    stroff = v2o(tags[5]) if 5 in tags else None
    strsz = tags.get(10, 0)

    def cstr(idx):
        if stroff is None or idx >= strsz:
            return None
        s = stroff + idx
        e = d.find(b'\0', s, min(len(d), stroff + strsz))
        return txt(d[s:e]) if e >= 0 else None
    if 14 in tags:
        info['soname'] = cstr(tags[14])
    info['needed'] = [x for x in (cstr(n) for n in needed) if x]
    symoff = v2o(tags[6]) if 6 in tags else None
    if symoff is None or stroff is None:
        return info
    nsyms = None
    if 4 in tags and v2o(tags[4]) is not None:
        nsyms = struct.unpack_from('<I', d, v2o(tags[4]) + 4)[0]
    if nsyms is None and 0x6ffffef5 in tags and v2o(tags[0x6ffffef5]) is not None:
        nsyms = _gnu_nsyms(d, v2o(tags[0x6ffffef5]))
    if nsyms is None and stroff > symoff:
        nsyms = (stroff - symoff) // 24
    nsyms = min(nsyms or 0, 200000)
    exports = set()
    for i in range(nsyms):
        o = symoff + i * 24
        if o + 24 > len(d):
            break
        st_name, st_info, _oth, st_shndx, _val, _size = struct.unpack_from('<IBBHQQ', d, o)
        bind, typ = st_info >> 4, st_info & 0xf
        if st_shndx == 0 or bind not in (1, 2, 10) or typ not in (1, 2, 10):
            continue
        nm = cstr(st_name)
        if nm:
            exports.add(nm)
    info['exports'] = exports
    info['nsyms'] = nsyms
    info['hooked'] = sorted(HOOKED & exports)
    return info


def interposer_verdict(info):
    """'implant' / 'interposer' / 'allowed-interposer' / None for a parsed mapped library."""
    if not info.get('ok'):
        return None
    hooked = info.get('hooked') or []
    soname = info.get('soname') or ''
    if soname.startswith('libkeyutils') and hooked:
        return 'implant'
    if len(hooked) >= 6:
        if any(soname.startswith(p) for p in INTERPOSER_OK_SONAME):
            return 'allowed-interposer'
        return 'interposer'
    return None


# --------------------------------------------------------------------------------------------
# Context
# --------------------------------------------------------------------------------------------
class Ctx(object):
    def __init__(self):
        self.args = None
        self.ts = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
        self.me = None
        self.ancestors = []
        self.family = None
        self.hz = 100
        self.btime = 0
        self.mounts = []
        self.qmain = None
        self.qdirs = {}
        self.notes = []
        self.evidence = []
        self.actions = []
        self.pkg_cache = {}
        self.map_cache = {}
        self.hash_cache = {}
        self.hashlib_ok = False
        self.host_genuine = {}
        self.host_genuine_strong = {}
        self.pkg_running = []
        self.trusted = {}            # sha256 -> (name, provenance, strong)
        self.untrusted_ids = set()   # (maj, min, ino) of replaced genuine files / genuine candidates that failed
        self.ev_fail = []
        self.saved_maps = set()
        self.undo = []
        self.audit = None
        self.sshd_cfg = None
        self.qmain_parent = None
        self.map_trust = None
        self.ssh_cache = None
        self.usepam_no = False
        self.login_grace = 120
        self.known_bad_ids = {}      # 2.0.6: (maj, min, ino) -> KNOWN_BAD description, from the library scan
        self.link_seen = set()       # 2.0.6: lib dirs that held a libkeyutils.so.1 entry in an earlier scan of this run
        self.companion_ids = set()   # 2.0.6: (maj, min, ino) of companions on disk or in our quarantine (ns_views skips them)
        self.key_iocs = None         # 2.0.8: site key IOCs + first-infection date (load_key_iocs)


C = Ctx()


def host_info():
    osr = txt(r_read('/etc/os-release', 1 << 16) or b'')
    kv = {}
    for line in osr.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            kv[k.strip()] = v.strip().strip('"')
    ids = (kv.get('ID', '') + ' ' + kv.get('ID_LIKE', '')).lower()
    if re.search(r'\b(debian|ubuntu)\b', ids):
        C.family = 'dpkg'
    elif re.search(r'\b(rhel|centos|fedora|almalinux|cloudlinux|rocky|ol)\b', ids):
        C.family = 'rpm'
    for line in txt(r_read('/proc/stat', 1 << 20) or b'').splitlines():
        if line.startswith('btime'):
            C.btime = int(line.split()[1])
    try:
        C.hz = os.sysconf('SC_CLK_TCK')
    except Exception:
        C.hz = 100
    return dict(hostname=txt(r_read('/proc/sys/kernel/hostname') or b'?').strip(),
                os=kv.get('PRETTY_NAME') or txt(r_read('/etc/redhat-release') or b'?').strip(),
                family=C.family, kernel=txt(r_read('/proc/sys/kernel/osrelease') or b'?').strip(),
                uptime_days=round(float(txt(r_read('/proc/uptime') or b'0').split()[0]) / 86400, 1),
                python=sys.version.split()[0], tool=VERSION)


def start_iso(starttime):
    return iso(C.btime + starttime / float(C.hz or 100))


def ancestors_of(pid):
    chain, seen = [], set()
    while pid and pid not in seen:
        seen.add(pid)
        chain.append(pid)
        s = read_stat(pid)
        if not s or pid == 1:
            break
        pid = s['ppid']
    return chain


def unescape_mount(s):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), s)


def load_mounts():
    mounts = []
    for line in txt(r_read('/proc/%d/mountinfo' % C.me, 1 << 22) or b'').splitlines():
        f = line.split()
        if len(f) < 6:
            continue
        mounts.append(dict(id=f[0], mm=f[2], mp=unescape_mount(f[4]), opts=f[5].split(',')))
    C.mounts = mounts
    return mounts


def mount_of(path):
    rp = resolve_path(path)
    best = None
    for m in C.mounts:
        mp = m['mp']
        if mp == '/' or rp == mp or rp.startswith(mp.rstrip('/') + '/'):
            if best is None or len(mp) >= len(best['mp']):
                best = m
    return best


# --------------------------------------------------------------------------------------------
# Library directories and keyutils files
# --------------------------------------------------------------------------------------------
def parse_ldso_conf(root, path, depth=0):
    dirs = []
    if depth > 6:
        return dirs
    data = r_read(root + path, 1 << 20)
    if data is None:
        return dirs
    for line in txt(data).splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('include'):
            pat = line[len('include'):].strip()
            if not pat.startswith('/'):
                pat = path.rsplit('/', 1)[0] + '/' + pat
            d, b = pat.rsplit('/', 1)
            for n, _, _ in sorted(r_listdir(root + d) or []):
                if fnmatch.fnmatchcase(n, b):
                    dirs += parse_ldso_conf(root, d + '/' + n, depth + 1)
        elif line.startswith('hwcap'):
            continue
        else:
            for x in re.split(r'[\s,:]+', line):
                x = x.split('=', 1)[0]
                if x.startswith('/'):
                    dirs.append(x.rstrip('/') or '/')
    return dirs


def hwcap_subdirs(root, rel, depth=0):
    res = []
    if depth > 2:
        return res
    for n, dtype, _ in r_listdir(root + rel) or []:
        if n in HWCAP_NAMES or (rel.endswith('/glibc-hwcaps')):
            sub = rel.rstrip('/') + '/' + n
            if is_dir(root + sub):
                res.append(sub)
                res += hwcap_subdirs(root, sub, depth + 1)
    return res


def lib_dirs(root, seen):
    base = list(BASE_LIBDIRS) + parse_ldso_conf(root, '/etc/ld.so.conf')
    res = []
    for b in base:
        for rel in [b] + hwcap_subdirs(root, b):
            full = (root + rel) if root else rel
            if root and not resolve_in_root(root, rel):
                continue
            st = r_stat(full)
            if not st or (st['mode'] & S_IFMT) != S_IFDIR:
                continue
            key = (st['dev'], st['ino'])
            if key in seen:
                continue
            seen.add(key)
            res.append(dict(path=full, rel=rel, root=root, dev=st['dev'], ino=st['ino'], hwcap=(rel != b),
                            fromconf=b not in BASE_LIBDIRS))
    return res


def companion_base(bn):
    """2.0.6: the original basename of a library, also after our quarantine rename (ino<N>__<dir>__<name>, or the
    in-directory fallback EBURY-QUARANTINED-<name>.<ts>)."""
    bn = QUAR_PREFIX_RE.sub('', bn)
    if bn.startswith('EBURY-QUARANTINED-'):
        bn = re.sub(r'\.[0-9]{8}T[0-9]{6}Z$', '', bn[len('EBURY-QUARANTINED-'):])
    return bn


def is_companion(bn):
    """2.0.6: libkeystats.so[.N] / libllz564[.so[.N]], also under its quarantine name."""
    return bool(COMPANION_RE.match(bn) or COMPANION_RE.match(companion_base(bn)))


def known_bad_text(name, desc):
    """2.0.6: refusal/problem text for a genuine-named KNOWN_BAD file, with the exact --replace-genuine form."""
    up = [s for s, (n, _p, u) in KNOWN_GOOD.items() if n == name and u]
    return ('KNOWN-BAD trojan loader (%s): use --replace-genuine %s=<official file from the signed package>:<sha>%s'
            % (desc, name, (' (upstream-known official sha256 for %s: %s)' % (name, up[0])) if len(up) == 1 else ''))


def scan_dir(dinfo):
    ents = []
    for name, _dtype, _ino in sorted(r_listdir(dinfo['path']) or []):
        if 'keyutils' not in name and not COMPANION_RE.match(name) and not (
                name.startswith('EBURY-QUARANTINED-') and is_companion(name)):  # 2.0.6: companions are listed too
            continue
        p = dinfo['path'] + '/' + name
        st = r_lstat(p)
        if st is None:
            continue
        e = dict(name=name, path=p, dir=dinfo['path'], ino=st['ino'], dev=st['dev'], mm=dev_mm(st['dev']),
                 mode=st['mode'], size=st['size'], nlink=st['nlink'], uid=st['uid'],
                 mtime=iso(st['mtime']), ctime=iso(st['ctime']), atime=iso(st['atime']),
                 ts_ns=dict(atime='%d.%09d' % (st['atime'], st['atime_ns']), mtime='%d.%09d' % (st['mtime'], st['mtime_ns']),
                            ctime='%d.%09d' % (st['ctime'], st['ctime_ns'])))
        bt = r_statx_btime(p)
        e['btime'] = ('%d.%09d' % bt) if bt else None
        fmt = st['mode'] & S_IFMT
        if name.startswith('EBURY-QUARANTINED-') or (name.startswith('.') and '.ebury-new-' in name):
            # left by an earlier run (in-directory quarantine fallback, or an interrupted temp entry):
            # ld.so never opens these names and ldconfig skips names that do not start with 'lib'
            e['kind'] = 'symlink' if fmt == S_IFLNK else ('file' if fmt == S_IFREG else 'other-type')
            e['class'] = 'quarantined' if name.startswith('EBURY-QUARANTINED-') else 'leftover-temp'
            e['reasons'] = ['left by an earlier ebury_live_cure run; not reachable by ld.so or ldconfig']
            e['target'] = r_readlink(p) if fmt == S_IFLNK else None
            e['resolves'] = None
            ents.append(e)
            continue
        if fmt == S_IFLNK:
            e['kind'] = 'symlink'
            e['target'] = r_readlink(p)
            t = r_stat(p)
            e['resolves'] = (t['dev'], t['ino']) if t else None
        elif fmt == S_IFREG:
            e['kind'] = 'file'
            data = r_read(p, 1 << 25, follow=False)
            e['sha256'] = sha256_bytes(data) if data is not None else None
            e['md5'] = md5_bytes(data) if data is not None else None
            info = elf_info(data)
            e['elf'] = dict(ok=info.get('ok'), error=info.get('error'), soname=info.get('soname'),
                            interp=info.get('interp'), shnum=info.get('shnum'), nexports=len(info.get('exports') or ()),
                            hooked=info.get('hooked') or [], prelinked=info.get('prelinked'),
                            needed=info.get('needed') or [])
            e['fsflags'] = r_fsflags(p)
            classify_entry(e, dinfo)
        else:
            e['kind'] = 'other-type'
            e['class'] = 'unknown'
            e['reasons'] = ['not a regular file or symlink (mode %o)' % st['mode']]
        if COMPANION_RE.match(name) and e['kind'] in ('file', 'symlink'):
            # 2.0.6 (30.11.2026): implant-family companion (no 'keyutils' in the name); plan_files quarantines it
            e['class'] = 'companion'
            e['reasons'] = ['implant-family library libkeystats/libllz564 (loaded by the trojan libkeyutils or the '
                            '1.8.3 helpers)'] + (e.get('reasons') or [])
            if e['kind'] == 'file':
                C.companion_ids.add(e['mm'] + (e['ino'],))
        if e['kind'] == 'file' and e.get('sha256') in KNOWN_BAD:
            # 2.0.6 (30.11.2026): remember the inode, so that classify_maps flags its mappings by inode as well
            C.known_bad_ids[e['mm'] + (e['ino'],)] = KNOWN_BAD[e['sha256']]
            e['known_bad'] = KNOWN_BAD[e['sha256']]
            e['reasons'] = (e.get('reasons') or []) + ['KNOWN-BAD: %s' % KNOWN_BAD[e['sha256']]]
        ents.append(e)
    shown = libc_listdir(dinfo['path'])
    for e in ents:
        e['hidden_from_libc'] = bool(shown is not None and e['name'] not in shown)
    return ents


def classify_entry(e, dinfo):
    strong, weak = [], []
    if e['mode'] & 0o6000:
        strong.append('setuid/setgid (mode %o)' % (e['mode'] & 0o7777))
    if e['size'] in KNOWN_IMPLANT_SIZES:
        strong.append('size %d B = known implant generation' % e['size'])
    if e['elf']['hooked']:
        strong.append('exports %d interposed libc functions (%s ...)' % (len(e['elf']['hooked']), ', '.join(e['elf']['hooked'][:5])))
    if dinfo['hwcap']:
        strong.append('keyutils file inside hwcap/tls directory %s' % dinfo['rel'])
    if IMPLANT_NAME_RE.match(e['name']):
        weak.append('extra version component in the name (.N.M)')
    if not e['elf']['ok']:
        weak.append(e['elf'].get('error') or 'not a valid ELF')
    if strong:
        e['class'] = 'implant'
    elif GENUINE_NAME_RE.match(e['name']) and e['elf']['ok'] and e['elf']['soname'] == 'libkeyutils.so.1':
        e['class'] = 'genuine-candidate'
    elif e['name'].endswith('.a'):
        e['class'] = 'devel-archive'
    else:
        e['class'] = 'unknown'
    e['reasons'] = strong + weak


def known_quarantine_ids():
    """(maj, min, ino) of implants already moved by an earlier --apply run."""
    ids, dirs = set(), []
    if C.qmain:
        dirs.append(C.qmain + '/quarantine')
    for n, _, _ in r_listdir('/root') or []:
        if n.startswith('ebury-live-cure-') and '/root/%s/quarantine' % n not in dirs:
            dirs.append('/root/%s/quarantine' % n)
    for m in C.mounts:
        if m['mp'].startswith(('/proc', '/sys', '/dev')):
            continue
        for n, _, _ in r_listdir(m['mp']) or []:
            if n.startswith('.ebury-quarantine-'):
                dirs.append(m['mp'].rstrip('/') + '/' + n)
    for d in dirs:
        for n, _, _ in r_listdir(d) or []:
            comp = 'keyutils' not in n and ('keystats' in n or 'llz564' in n)      # 2.0.6: also one moved here by hand
            if ('keyutils' not in n and not comp) or 'old-symlink' in n:
                continue
            st = r_lstat(d + '/' + n)
            if not st or (st['mode'] & S_IFMT) != S_IFREG:
                continue
            key = dev_mm(st['dev']) + (st['ino'],)
            if comp:
                # a quarantined companion: still mapped by qemu/nginx in their own mount namespaces, where the kernel
                # shows its quarantine path (renamed, not deleted). A known inode, not an unscanned implant copy
                C.companion_ids.add(key)
            elif 'replaced-genuine' in n:
                # the library that --replace-genuine distrusted: processes that still map it are NOT clean
                C.untrusted_ids.add(key)
            else:
                ids.add(key)
    return ids


# --------------------------------------------------------------------------------------------
# Package-database evidence for the genuine library
# --------------------------------------------------------------------------------------------
def dpkg_digest(path):
    info = '/var/lib/dpkg/info'
    rels = set([path.lstrip('/')])
    rels.add(path[5:] if path.startswith('/usr/') else 'usr/' + path.lstrip('/'))
    for n, _, _ in r_listdir(info) or []:
        if not n.endswith('.md5sums') or 'keyutils' not in n:
            continue
        for line in txt(r_read(info + '/' + n, 1 << 20) or b'').splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[1].strip() in rels:
                return dict(db='dpkg', pkg=n[:-len('.md5sums')], algo='md5', digest=parts[0].lower())
    return None


RPM_ALGO = {'1': 'md5', '2': 'sha1', '8': 'sha256', '9': 'sha384', '10': 'sha512', '(none)': 'md5', '': 'md5'}
CLEAN_ENV = ['PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL=C', 'HOME=/root', 'I=1']


def rpm_digest(path):
    rpm = None
    for c in ('/usr/bin/rpm', '/bin/rpm'):
        if r_stat(c):
            rpm = c
            break
    if not rpm:
        return None
    rc, o1 = r_spawn([rpm, '-qf', '--qf', '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\t%{FILEDIGESTALGO}\n', path], CLEAN_ENV, 90)
    if rc != 0:
        return dict(db='rpm', pkg=None, error=o1.strip()[:200])
    first = o1.strip().splitlines()[0].split('\t')
    pkg, algo = first[0], RPM_ALGO.get(first[1].strip() if len(first) > 1 else '', 'md5')
    rc, o2 = r_spawn([rpm, '-qf', '--qf', '[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILELINKTOS}\n]', path], CLEAN_ENV, 90)
    alias = set([path, path[4:] if path.startswith('/usr/') else '/usr' + path])
    for line in o2.splitlines():
        f = line.split('\t')
        if len(f) >= 2 and f[0] in alias:
            return dict(db='rpm', pkg=pkg, algo=algo, digest=f[1].lower(), linkto=f[2] if len(f) > 2 else '')
    return dict(db='rpm', pkg=pkg, error='file not listed by rpm -qf')


def package_digest(path):
    if path in C.pkg_cache:
        return C.pkg_cache[path]
    r = None
    if C.family == 'dpkg':
        r = dpkg_digest(path)
    elif C.family == 'rpm':
        r = rpm_digest(path)
    C.pkg_cache[path] = r
    return r


def file_digest(data, algo):
    try:
        return _hexs(digest_bytes(data, algo))
    except ValueError:
        return None


STRONG_TRUST = ('expect', 'trusted-file', 'upstream-known')


def load_trusted():
    """sha256 -> (name, provenance, strong, kind). Strong: --expect-sha256, upstream KNOWN_GOOD, the trusted file."""
    t = {}
    for sha, (name, prov, up) in KNOWN_GOOD.items():
        t[sha] = (name, prov, bool(up), 'upstream-known' if up else 'fleet-known')
    data = r_read(C.args.trusted_file, 1 << 20) if C.args.trusted_file else None
    for line in txt(data or b'').splitlines():
        f = line.strip().split(None, 2)
        if len(f) >= 2 and re.match(r'^[0-9a-f]{64}$', f[0]):
            t[f[0]] = (f[1], 'trusted file %s: %s' % (C.args.trusted_file, f[2] if len(f) > 2 else ''), True, 'trusted-file')
    for n, h in C.args.expect.items():
        t[h] = (n, 'operator --expect-sha256', True, 'expect')
    for h in KNOWN_BAD:
        t.pop(h, None)     # 2.0.6 (30.11.2026): a KNOWN_BAD hash is never trusted, whoever lists it
    C.trusted = t
    return t


def verify_genuine(e, root, data=None, label=None):
    """Decide whether a genuine-candidate (or a replacement file) may become the SONAME link target.
    ok     = no problem and at least one source of evidence
    strong = an anchor the infected host cannot have forged (operator hash from an off-host package, upstream table
             entry, or the trusted file written at step 11). --apply requires strong."""
    name = label or e['name']
    v = dict(path=e['path'], name=name, sha256=e['sha256'], evidence=[], problems=[], ok=False, strong=False, trust=[])
    trust = v['trust']
    elf = e['elf']
    if not elf['ok']:
        v['problems'].append('not a valid x86-64 ELF')
    if elf['hooked']:
        v['problems'].append('exports interposed libc functions: %s' % ', '.join(elf['hooked'][:8]))
    if elf['soname'] != 'libkeyutils.so.1':
        v['problems'].append('SONAME is %r, expected libkeyutils.so.1' % elf['soname'])
    if e['mode'] & 0o6000:
        v['problems'].append('setuid/setgid bit set')
    if e['size'] > 200 * 1024:
        v['problems'].append('size %d B is implausible for libkeyutils' % e['size'])
    if e.get('sha256') in KNOWN_BAD:
        # 2.0.6 (30.11.2026): never verifies, not even with --expect-sha256 or the trusted file (load_trusted drops the
        # hash; the --expect override below removes only a 'differs from package' problem)
        v['problems'].append(known_bad_text(name, KNOWN_BAD[e['sha256']]))
    if elf.get('prelinked'):
        v['evidence'].append('prelinked (DT_GNU_PRELINKED): a package digest cannot match; use --replace-genuine with the official file')
    exp = C.args.expect.get(name)
    exp_ok = False
    if exp:
        if exp == e['sha256']:
            exp_ok = True
            trust.append('expect')
            v['evidence'].append('matches --expect-sha256 given by the operator (strong anchor)')
        else:
            v['problems'].append('sha256 %s != --expect-sha256 %s' % (e['sha256'], exp))
    tr = C.trusted.get(e['sha256'])
    if tr and tr[3] == 'trusted-file':
        if tr[0] == name:
            trust.append('trusted-file')
            v['evidence'].append('listed in %s (strong anchor)' % C.args.trusted_file)
        else:
            v['problems'].append('hash is listed in the trusted file as %s, but the file is named %s' % (tr[0], name))
    pkg_ok = None
    anchored = exp_ok or 'trusted-file' in trust
    skip_pkg = C.args.verify and (anchored or C.pkg_running)
    if not root and skip_pkg:
        v['evidence'].append('package database lookup skipped (%s)' % ('a strong anchor matches' if anchored else
                                                                       'a package manager is running'))
    elif not root:
        pkg = package_digest(e['path'])
        v['package'] = pkg
        if pkg and pkg.get('digest'):
            got = file_digest(data, pkg['algo']) if data is not None else (e['md5'] if pkg['algo'] == 'md5' else
                                                                          e['sha256'] if pkg['algo'] == 'sha256' else None)
            if got is None:
                d2 = r_read(e['path'], 1 << 25, follow=False)
                got = file_digest(d2, pkg['algo']) if d2 is not None else None
            if got is None:
                v['evidence'].append('package digest algorithm %s not available before the relink; not compared' % pkg['algo'])
            else:
                pkg_ok = (got == pkg['digest'])
                if pkg_ok:
                    trust.append('host-db')
                    v['evidence'].append('%s digest of %s matches (%s on this host: corroboration only)' % (pkg['algo'], pkg['pkg'], pkg['db']))
                else:
                    v['problems'].append('%s digest differs from package %s (%s): %s != %s; install the official file with '
                                         '--replace-genuine %s=FILE:SHA256' % (pkg['algo'], pkg['pkg'], pkg['db'], got, pkg['digest'], name))
        elif pkg:
            v['evidence'].append('package lookup: %s' % (pkg.get('error') or 'no digest'))
    known = KNOWN_GOOD.get(e['sha256'])
    if known:
        if known[0] == name:
            trust.append('upstream-known' if known[2] else 'fleet-known')
            v['evidence'].append('%s: %s' % ('upstream-known' if known[2] else 'fleet-known (corroboration only)', known[1]))
        else:
            v['problems'].append('hash is the known %s, but the file is named %s' % (known[0], name))
    host_same = bool(root) and C.host_genuine.get(name) == e['sha256']
    if host_same:
        trust.append('host-copy')
        v['evidence'].append('identical to the verified host copy of %s' % name)
    if exp_ok and pkg_ok is False:
        # operator override wins, but the conflict stays visible
        v['problems'] = [x for x in v['problems'] if 'differs from package' not in x]
        v['evidence'].append('NOTE: package digest disagrees; accepted only because of --expect-sha256')
    v['strong'] = any(x in STRONG_TRUST for x in trust) or (host_same and bool(C.host_genuine_strong.get(name)))
    if not v['problems']:
        if trust:
            v['ok'] = True
        else:
            v['problems'].append('no evidence (no package digest, not in the known-good table); pass --expect-sha256 '
                                 '%s=<sha256 of the official package file extracted on a clean machine>' % name)
    if v['ok'] and not v['strong']:
        v['weak'] = ('trust path is only %s (the host\'s own package DB or the fleet table, both writable by an attacker '
                     'with root); pass --expect-sha256 %s=<sha256 of the official package extracted off-host>'
                     % ('+'.join(trust) or 'none', name))
    return v


# --------------------------------------------------------------------------------------------
# Processes
# --------------------------------------------------------------------------------------------
def parse_unix_sockets(data):
    res = {}
    for line in txt(data or b'').splitlines()[1:]:
        f = line.split()
        if len(f) >= 8 and (IOC_SOCK_RE.match(f[7]) or f[7] in IOC_SOCK_KNOWN):
            res[f[6]] = f[7]
    return res


def read_unix_sockets(path, keep=None):
    data = r_read(path, 1 << 26)
    if data is None:
        return None
    if keep is not None:
        keep[path] = data
    return parse_unix_sockets(data)


def mapped_file_verdict(pid, rng, key):
    """ELF check of a mapped file through /proc/PID/map_files (works for deleted files)."""
    if key in C.map_cache:
        return C.map_cache[key]
    data = r_read('/proc/%d/map_files/%s' % (pid, rng), 1 << 25)
    v = interposer_verdict(elf_info(data)) if data else None
    C.map_cache[key] = v
    return v


def mapped_sha(pid, rng, key):
    if key in C.hash_cache:
        return C.hash_cache[key]
    data = r_read('/proc/%d/map_files/%s' % (pid, rng), 1 << 25)
    h = sha256_bytes(data) if data is not None else None
    C.hash_cache[key] = h
    return h


def classify_maps(pid, maps_txt, implant_ids, deep=False):
    flagged, keyutils, seen = [], [], set()
    for line in maps_txt.splitlines():
        f = line.split(None, 5)
        if len(f) < 6 or not f[5].startswith('/'):
            continue
        path = f[5]
        deleted = path.endswith(' (deleted)')
        p = path[:-10] if deleted else path
        try:
            mm = tuple(int(x, 16) for x in f[3].split(':'))
            ino = int(f[4])
        except ValueError:
            continue
        key = mm + (ino,)
        if key in seen:
            continue
        seen.add(key)
        bn = p.rsplit('/', 1)[-1]
        why = None
        if key in implant_ids:
            why = 'implant inode'
        elif key in C.known_bad_ids:
            why = 'KNOWN-BAD trojan loader (%s), still mapped' % C.known_bad_ids[key]       # 2.0.6 (30.11.2026)
        elif IMPLANT_NAME_RE.match(bn):
            why = 'implant file name'
        elif ('keystats' in bn or 'llz564' in bn) and is_companion(bn):
            # 2.0.6 (30.11.2026): libkeystats / libllz564 (also deleted or under its quarantine name), in plain mode too:
            # an IOC-socket owner that maps one is a 'helper' (stop + capture + kill), no longer a 'dud'
            why = 'implant-family library libkeystats/libllz564'
        elif (QUAR_PATH_RE.search(p) and 'keyutils' in bn) or QUAR_NAME_RE.search(bn):
            why = 'quarantined implant (still mapped)'
        elif 'keyutils' in bn and re.search(r'/(tls|haswell|x86_64|glibc-hwcaps)/', p):
            why = 'keyutils in a hwcap/tls directory'
        elif 'keyutils' in bn and deleted:
            v = mapped_file_verdict(pid, f[0], key)
            why = 'deleted keyutils copy that exports libc hooks' if v == 'implant' else None
        elif deep and 'x' in f[1] and not p.startswith('/proc/'):
            v = mapped_file_verdict(pid, f[0], key)
            if v in ('implant', 'interposer'):
                why = 'library interposes %s libc functions' % ('the implant' if v == 'implant' else '>=6')
        if why is None and 'keyutils' in bn:
            # every keyutils mapping must be a verified genuine inode/hash: catches the replaced (distrusted)
            # 995096 trojan library (CentOS 7) and hook-less trojans under a genuine name
            kb = None
            if bn.startswith('libkeyutils.so') or key in C.untrusted_ids:
                h0 = mapped_sha(pid, f[0], key)              # cached per inode; 2.0.6: KNOWN_BAD by hash (e.g. '(deleted)')
                kb = KNOWN_BAD.get(h0) if h0 else None
            if kb:
                why = 'KNOWN-BAD trojan loader (%s), still mapped' % kb
            elif key in C.untrusted_ids:
                why = 'distrusted genuine-named library (failed verification or replaced), still mapped'
            elif C.map_trust is not None and bn.startswith('libkeyutils.so'):
                h = mapped_sha(pid, f[0], key)
                if h is not None and h not in C.map_trust:
                    v = mapped_file_verdict(pid, f[0], key)
                    why = ('keyutils mapping exports libc hooks' if v == 'implant' else
                           'keyutils mapping sha256 %s... is not a verified genuine library' % h[:16])
        rec = dict(path=path, range=f[0], dev='%x:%x' % mm[:2], ino=ino)
        if 'keyutils' in bn:
            keyutils.append(rec)
        if why:
            r2 = dict(rec)
            r2['why'] = why
            flagged.append(r2)
    return flagged, keyutils


def read_loginuid(pid):
    try:
        return int(txt(r_read('/proc/%d/loginuid' % pid, 64) or b'').strip())
    except ValueError:
        return None


SSHD_TITLE_RE = re.compile(r'^sshd(-session|-auth)?: ')
# pre-auth OpenSSH titles: [rexeced] (re-exec'd child loading its config), [accepted] (monitor before the user name is
# known), [net] / <user> [net] (unprivileged network child), <user> [priv] (monitor once the user name is known; a
# NON-root post-auth monitor keeps this title for the whole session, so the title alone proves nothing)
PREAUTH_RE = re.compile(r'^sshd(-session|-auth)?: (\[accepted\]|\[net\]|\[rexeced\]|\S+ \[(priv|net|preauth)\])\s*$')
# the listener: OpenSSH 8.2+ 'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups', older ones the raw argv
# '/usr/sbin/sshd -D' (rexec needs an absolute path, so a listener title always starts with it)
LISTENER_TITLE_RE = re.compile(r'^(sshd: )?/\S*/sshd(\s|$)')
SSHD_EXE_DIRS = frozenset(('/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/libexec', '/usr/libexec/openssh',
                           '/usr/lib/openssh', '/usr/local/sbin', '/usr/local/libexec', '/usr/local/libexec/openssh'))
# 29.11.2026 review: LoginGraceTime comes from sshd_config, which a root attacker can edit without even reloading
# sshd ('LoginGraceTime 0' -> 3600 s, '2w' -> two weeks). It must never widen the pre-auth blind window beyond this
# cap. The slack covers sshd arming its grace alarm a little after the fork and the time the tool's scan takes.
PREAUTH_CAP_S = 600
PREAUTH_SLACK_S = 10


def proc_cmdline(pid):
    return txt(b' '.join((r_read('/proc/%d/cmdline' % pid, 4096) or b'').split(b'\0'))).strip()


def preauth_window():
    return min(C.login_grace, PREAUTH_CAP_S) + PREAUTH_SLACK_S


def sshd_family(pid, s):
    """comm AND /proc/PID/exe are an OpenSSH server binary (sshd / sshd-session / sshd-auth) in a system directory.
    comm alone is prctl(PR_SET_NAME)-forgeable and argv is writable by any process (perl $0, python). (29.11.2026)"""
    exe = (r_readlink('/proc/%d/exe' % pid) or '').replace(' (deleted)', '')
    d, _, b = exe.rpartition('/')
    own = (getattr(C.args, 'sshd_path', None) or '/usr/sbin/sshd').rpartition('/')[0]     # a custom build: --sshd-path
    return (s or {}).get('comm') in SSH_COMMS and b in SSH_COMMS and (d in SSHD_EXE_DIRS or d == own)


def still_same(pid, s):
    """pid still exists with the starttime of the process-table snapshot and is not a zombie."""
    cur = read_stat(pid)
    return bool(cur and cur['starttime'] == (s or {}).get('starttime') and cur['state'] not in ('Z', 'X'))


def preauth_leaf(pid, s, cmd):
    """A young sshd that has not forked: a pre-auth title, an argv not yet rewritten ('/usr/sbin/sshd -D -R' right
    after the re-exec), or still the unexec'd fork image of its parent (the 8.2+ '[listener]' title, or the PAM
    keyboard-interactive fork of a monitor). A post-auth leaf ('sshd: root', 'root@notty': a root -N tunnel) is NOT one."""
    return sshd_family(pid, s) and bool(PREAUTH_RE.match(cmd) or not SSHD_TITLE_RE.match(cmd) or
                                        cmd == proc_cmdline((s or {}).get('ppid') or 0))


def preauth_pair(pid, t, cmd0, kids, table):
    """The exact shape of an unauthenticated OpenSSH connection (29.11.2026 review):
      - the monitor is an sshd binary titled [accepted] / [rexeced] / <user> [priv], forked by an sshd of the same
        unit (the listener) or orphaned to PID 1 by an sshd restart;
      - at most 2 live descendants, all direct children with an sshd exe: one unprivileged [net] / sshd-auth child
        (pre-auth title, never uid 0) and, during PAM keyboard-interactive, the monitor's own fork (same title);
      - no HISTFILE in any of them.
    A non-root post-auth monitor ('alice [priv]') fails on its 'alice@notty' child; a shell under any name, python,
    perl, sftp-server or a port forward's user child makes the monitor a resident again. Children that exited since
    the process scan are ignored."""
    if not (PREAUTH_RE.match(cmd0) and sshd_family(pid, t)):
        return False
    par = table.get(t['ppid']) or {}
    if t['ppid'] != 1 and not (par.get('comm') in SSH_COMMS and par.get('unit') == t['unit']):
        return False
    live = [k for k in kids if still_same(k, table.get(k))]
    if len(live) > 2:
        return False
    nets, forks = 0, 0
    for k in live:
        kt = table.get(k) or {}
        if kt.get('ppid') != pid or not sshd_family(k, kt):
            return False
        kc = proc_cmdline(k)
        if kc == cmd0:
            forks += 1                                 # the monitor's fork (portable OpenSSH's PAM "thread")
        elif PREAUTH_RE.match(kc) and read_status_uid(k)[0] not in (0, None):
            nets += 1                                  # the [net] child runs as the privsep user (sshd, uid 74/109...)
        else:
            return False
    if nets > 1 or forks > nets:
        return False
    for k in [pid] + live:
        if b'HISTFILE=' in (r_read('/proc/%d/environ' % k, 1 << 20) or b''):
            return False
    return True


def tcp_peer_socket(pid):
    """True if pid holds a TCP socket that is not in LISTEN state (a client connection). The sshd listener only
    listens; a session orphaned by an sshd restart (KillMode=process -> ppid 1, comm still 'sshd') keeps its
    connection. /proc/PID/net/tcp{,6}: state in column 4, inode in column 10."""
    states = None
    for fdn, _, _ in r_listdir('/proc/%d/fd' % pid) or []:
        t = r_readlink('/proc/%d/fd/%s' % (pid, fdn)) or ''
        if not t.startswith('socket:['):
            continue
        if states is None:
            states = {}
            for f in ('tcp', 'tcp6'):
                data = r_read('/proc/%d/net/%s' % (pid, f), 1 << 24)
                if data is None:
                    data = r_read('/proc/net/%s' % f, 1 << 24)
                for ln in txt(data or b'').splitlines()[1:]:
                    x = ln.split()
                    if len(x) > 9:
                        states[x[9]] = x[3]
        if states.get(t[8:-1]) not in (None, '0A'):
            return True
    return False


def listener_shaped(pid, t):
    """The genuine listener: comm sshd, ppid 1, an exe named sshd, a listener title (not a re-exec'd '-R' child) and no
    client TCP connection. The listener holds an accepted socket only for the instant before it forks the child, so a
    client socket is re-checked once after 0.2 s before it counts. (29.11.2026: before this, ANY ppid-1 'sshd' was
    taken for the listener, which hid every session that outlived the R4 'systemctl restart sshd'.)"""
    if not (t['comm'] == 'sshd' and t['ppid'] == 1):
        return False
    exe = (r_readlink('/proc/%d/exe' % pid) or '').replace(' (deleted)', '')
    if exe.rpartition('/')[2] != 'sshd':
        return False                                  # (no directory check here: a custom /opt/... build is still the listener)
    title = proc_cmdline(pid)
    if not LISTENER_TITLE_RE.match(title) or '-R' in title.split():
        return False
    if tcp_peer_socket(pid):
        time.sleep(0.2)
        if tcp_peer_socket(pid):
            return False
    return True


def nul_run(envb):
    inner = envb.rstrip(b'\0')
    return max([len(m) for m in re.findall(b'\0{2,}', inner)] or [0])


def running_pkg_managers():
    res = set()
    for n, _, _ in r_listdir('/proc') or []:
        if n.isdigit() and int(n) != C.me:
            s = read_stat(int(n))
            if not s:
                continue
            cmd = r_read('/proc/%s/cmdline' % n, 4096) or b''      # raw; 2.0.6 reads it for every process
            if s['comm'] in PKG_MANAGERS:
                if s['comm'].startswith('unattended-upgr') and b'unattended-upgrade-shutdown' in cmd:
                    continue   # Ubuntu's idle shutdown hook (--wait-for-signal) is always running; it installs nothing (29.11.2026)
                res.add(s['comm'])
            elif [x for x in PKG_CMDLINE_MARKS if x in cmd]:
                res.add('cpanel-update')   # 2.0.6 (30.11.2026): upcp / updatenow with a rewritten $0 or under 'sh -c'
    return sorted(res)


def scan_processes(implant_ids, deep=False):
    me = C.me
    before = libc_listdir('/proc')
    raw = [int(n) for n, _, _ in (r_listdir('/proc') or []) if n.isdigit()]
    after = libc_listdir('/proc')
    shown = None
    if before is not None and after is not None:
        shown = set(int(x) for x in (before | after) if x.isdigit())
    table, netns_rep = {}, {}
    now = time.time()
    for pid in raw:
        s = read_stat(pid)
        if not s:
            continue
        kind, unit, _cg = cgroup_of(pid)
        s['kind'], s['unit'] = kind, unit
        s['mnt'] = r_readlink('/proc/%d/ns/mnt' % pid)
        s['net'] = r_readlink('/proc/%d/ns/net' % pid)
        s['age'] = now - (C.btime + s['starttime'] / float(C.hz or 100))
        table[pid] = s
        if s['net'] and s['net'] not in netns_rep:
            netns_rep[s['net']] = pid
    my_net = r_readlink('/proc/%d/ns/net' % me)
    unix_raw = {}
    socks = read_unix_sockets('/proc/net/unix', unix_raw) or {}
    for ns, pid in netns_rep.items():
        if ns != my_net:
            socks.update(read_unix_sockets('/proc/%d/net/unix' % pid, unix_raw) or {})
    my_mnt = r_readlink('/proc/%d/ns/mnt' % me)
    anc = set(C.ancestors)
    procs = []
    for pid in sorted(table):
        if pid == me:
            continue
        base = '/proc/%d' % pid
        s = table[pid]
        maps = txt(r_read(base + '/maps', 1 << 25) or b'')
        flagged, keyu = classify_maps(pid, maps, implant_ids, deep)
        envb = r_read(base + '/environ', 1 << 20) or b''
        ld = [txt(x) for x in envb.split(b'\0') if x.startswith((b'LD_PRELOAD=', b'LD_AUDIT=', b'LD_LIBRARY_PATH='))]
        sockets = []
        if socks:
            for fdn, _, _ in r_listdir(base + '/fd') or []:
                t = r_readlink(base + '/fd/' + fdn) or ''
                if t.startswith('socket:[') and t[8:-1] in socks:
                    sockets.append(socks[t[8:-1]])
        hidden = bool(shown is not None and pid not in shown and r_lstat(base) is not None)
        sshish = s['comm'] in SSH_COMMS or s['unit'] in SSH_UNITS
        mark = HELPER_PRELOAD_MARK in envb
        if not (flagged or ld or sockets or hidden or pid == 1 or pid in anc or sshish or mark):
            continue
        uid, euid = read_status_uid(pid)
        exe = r_readlink(base + '/exe')
        cmd = [txt(x) for x in (r_read(base + '/cmdline', 1 << 16) or b'').split(b'\0') if x]
        p = dict(pid=pid, ppid=s['ppid'], sid=s['sid'], comm=s['comm'], state=s['state'], uid=uid, euid=euid,
                 starttime=s['starttime'], start=start_iso(s['starttime']), exe=exe, cmdline=' '.join(cmd)[:300],
                 cg_kind=s['kind'], unit=s['unit'], other_mntns=(s['mnt'] != my_mnt), mnt=s['mnt'],
                 maps=flagged, keyutils_maps=keyu, ld_env=ld, env_nul_run=nul_run(envb), helper_mark=mark,
                 histfile_null=b'HISTFILE=/dev/null' in envb, ioc_sockets=sorted(set(sockets)),
                 hidden=hidden, own=(pid in anc), loginuid=read_loginuid(pid),
                 vm=vm_name(cmd) if ('qemu' in s['comm'] or 'qemu' in (exe or '')) else None)
        exe_base = (exe or '').replace(' (deleted)', '').rsplit('/', 1)[-1]
        known = [x for x in p['ioc_sockets'] if x in IOC_SOCK_KNOWN]
        other = [x for x in p['ioc_sockets'] if x not in IOC_SOCK_KNOWN]
        p['helper'], p['helper_class'] = None, None
        if known:
            p['helper_class'] = 'helper' if flagged else 'dud'
            p['helper'] = 'owns ' + ', '.join(p['ioc_sockets']) + ('' if flagged else ' but maps NO implant (first-wave dud?)')
        elif other:
            p['helper_class'] = 'unknown-socket'
            p['helper'] = 'owns a socket that only matches the IOC pattern: ' + ', '.join(other)
        elif (flagged and p['ppid'] == 1 and uid == 0 and exe_base in MASQUERADE and
              (p['unit'] in SSH_UNITS or p['cg_kind'] == 'session')):
            p['helper_class'] = 'look-alike'
            p['helper'] = 'look-alike: %s with the implant, ppid 1, in %s' % (exe_base, p['unit'])
        if s['comm'] == 'bpfilter_umh' and s['ppid'] == 2:
            p['helper'], p['helper_class'] = None, None          # kernel user-mode helper, not Ebury
        procs.append(p)
    for p in procs:                       # second look at helpers: every interposing library they map
        if p['helper'] or p['hidden']:
            extra, _ = classify_maps(p['pid'], txt(r_read('/proc/%d/maps' % p['pid'], 1 << 25) or b''), implant_ids, True)
            have = set((m['dev'], m['ino']) for m in p['maps'])
            p['maps'] += [m for m in extra if (m['dev'], m['ino']) not in have]
    return dict(procs=procs, table=table, sockets=socks, netns=len(netns_rep), netns_rep=netns_rep, unix_raw=unix_raw,
                libc_view=shown is not None)


def children_map(table):
    ch = {}
    for pid, s in table.items():
        ch.setdefault(s['ppid'], []).append(pid)
    return ch


def descendants(pid, ch):
    res, stack = set(), [pid]
    while stack:
        cur = stack.pop()
        for c in ch.get(cur, []):
            if c not in res and c != pid:
                res.add(c)
                stack.append(c)
    return res


def ssh_residents(procs, table):
    """Processes living in ssh(d).service that are not the listener, not a helper and not a pre-auth connection.
    A backdoor session (UsePAM no, ForceCommand /bin/sh) never gets a logind scope and stays here, where
    KillMode=process protects it from every sshd restart.
    29.11.2026: the pre-auth skip only accepts the exact shapes of an unauthenticated OpenSSH connection
    (preauth_leaf / preauth_pair) and only for min(LoginGraceTime, 600 s) + 10 s; a ppid-1 'sshd' is the listener
    only if it looks like one (listener_shaped), so a session orphaned by the R4 restart is reported."""
    ch = children_map(table)
    helpers = set(p['pid'] for p in procs if p['helper_class'])
    hdesc = set()
    for h in helpers:
        hdesc |= descendants(h, ch)
    res, listeners = [], {}
    window = preauth_window()
    for pid in sorted(table):
        t = table[pid]
        if t['unit'] not in SSH_UNITS or t['kind'] != 'service' or pid in helpers or pid in hdesc or pid == C.me:
            continue
        if not still_same(pid, t):
            continue                                  # exited (or PID reused) since the process scan (29.11.2026)
        if listener_shaped(pid, t):
            if t['age'] >= PREAUTH_SLACK_S:           # not the brief ExecStartPre/ExecReload 'sshd -t'
                listeners.setdefault(t['unit'], []).append(pid)
            continue                                  # the listener (master)
        kids = descendants(pid, ch)
        if t['ppid'] == 1:
            # a ppid-1 sshd that failed listener_shaped: look only at descendants in the same unit, so that a listener
            # misjudged by accident can never pull every logged-in session (session scopes) into a hard finding
            kids = set(k for k in kids if (table.get(k) or {}).get('unit') == t['unit'])
        cmd0 = proc_cmdline(pid)
        young = t['age'] < window
        if young and not kids and preauth_leaf(pid, t, cmd0):
            continue                                  # pre-auth sshd that has not forked yet
        if young and preauth_pair(pid, t, cmd0, kids, table):
            continue                                  # pre-auth privsep pair ([accepted]/<user> [priv] + [net]) (29.11.2026)
        markers, weak, shell_root = [], [], False
        if t['ppid'] == 1 and t['comm'] in SSH_COMMS:
            weak.append('ppid 1 but not the listener (%s): an ssh session that outlived an sshd restart, or a '
                        'disguised daemon' % ('holds a client TCP connection' if tcp_peer_socket(pid) else 'title "%s"' % cmd0[:60]))
        if PREAUTH_RE.match(cmd0) and not young and sshd_family(pid, t):
            weak.append('pre-auth title "%s" on a process older than %d s (sshd drops unauthenticated connections at '
                        'LoginGraceTime; only a non-root post-auth monitor keeps "<user> [priv]")' % (cmd0[:60], int(t['age'])))
        for k in [pid] + sorted(kids):
            kt = table.get(k) or {}
            envb = r_read('/proc/%d/environ' % k, 1 << 20) or b''
            kcmd = cmd0 if k == pid else proc_cmdline(k)
            if b'HISTFILE=/dev/null' in envb:
                markers.append('HISTFILE=/dev/null in pid %d' % k)
            if kt.get('comm') in SHELLS:
                uid = read_status_uid(k)[0]
                lu = read_loginuid(k)
                if uid == 0:
                    shell_root = True
                    markers.append('root shell %s pid %d (loginuid %s)' % (kt.get('comm'), k, lu))
                if lu == 4294967295:
                    weak.append('loginuid unset on pid %d (pam_loginuid never ran)' % k)
            # OpenSSH's setproctitle() reuses the argv+environ area for "sshd: ..." and pads it with NULs, so a NUL run
            # in an sshd process proves nothing; it is only meaningful in other members (e.g. a shell). (29.11.2026)
            # comm AND exe must be sshd (sshd_family): a fake 'sshd' with a forged title keeps the marker (29.11.2026 review)
            if not (SSHD_TITLE_RE.match(kcmd) and sshd_family(k, kt)):
                n = nul_run(envb)
                if n >= 16:
                    weak.append('NUL run of %d bytes in the environment of pid %d (LD_PRELOAD scrubbed by the implant)' % (n, k))
        cls = 'backdoor-candidate' if (shell_root or [m for m in markers if 'HISTFILE' in m]) else 'resident'
        if cls == 'backdoor-candidate' and C.usepam_no:
            weak.append('sshd_config has UsePAM no: normal sessions also live here, so this is only a review item')
            cls = 'resident'
        res.append(dict(pid=pid, comm=t['comm'], starttime=t['starttime'], start=start_iso(t['starttime']),
                        age_s=int(t['age']), unit=t['unit'], children=[(k, (table.get(k) or {}).get('comm')) for k in sorted(kids)][:30],
                        markers=markers, weak=weak, cls=cls, cmdline=cmd0[:200]))
    for unit, pids in sorted(listeners.items()):
        if len(pids) < 2:
            continue
        # only one listener per unit is expected; a second listener-shaped 'sshd' (ppid 1, no client connection) may
        # be a disguised bind-shell daemon. Reported without descendants: the real listener's tree holds every session.
        for pid in pids:
            t = table[pid]
            res.append(dict(pid=pid, comm=t['comm'], starttime=t['starttime'], start=start_iso(t['starttime']),
                            age_s=int(t['age']), unit=unit, children=[], markers=[], cls='resident',
                            weak=['one of %d listener-shaped sshd processes in %s (pids %s); only one is expected'
                                  % (len(pids), unit, ','.join(str(x) for x in pids))], cmdline=proc_cmdline(pid)[:200]))
    return res


def resolve_in_ns(root, path):
    """Resolve path inside another root (e.g. /proc/PID/root): absolute symlink targets stay inside that root."""
    parts = [p for p in path.split('/') if p]
    cur, hops = '', 0
    while parts:
        p = parts.pop(0)
        if p == '.':
            continue
        if p == '..':
            cur = cur.rsplit('/', 1)[0]
            continue
        nxt = cur + '/' + p
        st = r_lstat(root + nxt)
        if st and (st['mode'] & S_IFMT) == S_IFLNK:
            hops += 1
            if hops > 40:
                return root + nxt
            t = r_readlink(root + nxt) or ''
            if t.startswith('/'):
                cur = ''
            parts = [x for x in t.split('/') if x] + parts
            continue
        cur = nxt
    return root + (cur or '/')


def ns_libcheck(procs, table):
    """Every other mount namespace (containers, CageFS, PrivateTmp): what do its own library directories hold?
    One representative per namespace; directories identical to an already scanned one (same dev:ino) are skipped."""
    host_mnt = (table.get(1) or {}).get('mnt')
    pmap = dict((p['pid'], p) for p in procs)
    reps = {}
    for pid in sorted(table):
        t = table[pid]
        if not t.get('mnt') or t['mnt'] == host_mnt or pid == C.me:
            continue
        p = pmap.get(pid)
        pri = 0 if (p and (any('keyutils' in x for x in p['ld_env']) or p['keyutils_maps'])) else 1
        cur = reps.get(t['mnt'])
        if cur is None or pri < cur[0]:
            reps[t['mnt']] = (pri, pid)
    seen = set()
    for d in list(BASE_LIBDIRS) + [CAGEFS_SKELETON + x for x in BASE_LIBDIRS]:
        st = r_stat(d)
        if st and (st['mode'] & S_IFMT) == S_IFDIR:
            seen.add((st['dev'], st['ino']))
    res = []
    for mnt in sorted(reps)[:500]:
        pri, pid = reps[mnt]
        root = '/proc/%d/root' % pid
        t = table[pid]
        carrier = pri == 0
        for d in BASE_LIBDIRS:
            full = resolve_in_ns(root, d)
            st = r_stat(full)
            if not st or (st['mode'] & S_IFMT) != S_IFDIR or (st['dev'], st['ino']) in seen:
                continue
            seen.add((st['dev'], st['ino']))
            for name, _, _ in sorted(r_listdir(full) or []):
                if 'keyutils' not in name:
                    continue
                fp = full + '/' + name
                lst = r_lstat(fp)
                if not lst:
                    continue
                fmt = lst['mode'] & S_IFMT
                rec = dict(pid=pid, comm=t['comm'], unit=t['unit'], mnt=mnt, path_in_ns=d + '/' + name, carrier=carrier)
                if fmt == S_IFLNK:
                    tgt = r_readlink(fp) or ''
                    rec['target'] = tgt
                    if IMPLANT_NAME_RE.match(tgt.rsplit('/', 1)[-1]):
                        rec.update(severity='hard', issue='libkeyutils link points at a .N.M name (%s)' % tgt)
                        res.append(rec)
                    continue
                if fmt != S_IFREG:
                    continue
                data = r_read(fp, 1 << 21, follow=False)
                info = elf_info(data)
                sha = sha256_bytes(data) if data is not None else None
                rec['sha256'] = sha
                bad = []
                if IMPLANT_NAME_RE.match(name):
                    bad.append('.N.M implant-style name')
                if lst['mode'] & 0o6000:
                    bad.append('setuid/setgid')
                if info.get('hooked'):
                    bad.append('exports %d libc hooks' % len(info['hooked']))
                if lst['size'] in KNOWN_IMPLANT_SIZES:
                    bad.append('known implant size %d B' % lst['size'])
                if sha in KNOWN_BAD:
                    bad.append('KNOWN-BAD trojan loader (%s)' % KNOWN_BAD[sha])      # 2.0.6: hard, not 'unknown hash'
                if bad:
                    rec.update(severity='hard', issue='implant copy inside this namespace: ' + ', '.join(bad))
                    res.append(rec)
                elif GENUINE_NAME_RE.match(name) and sha and C.map_trust is not None and sha not in C.map_trust:
                    rec.update(severity='soft', issue='libkeyutils in this namespace is not a known genuine hash (%s...)%s'
                               % (sha[:16], '; its processes carry LD_PRELOAD=libkeyutils.so.1' if carrier else ''))
                    res.append(rec)
    return res


def ns_views(procs, implant_ids):
    """Flagged mappings whose file is still reachable inside another mount namespace and is not a scanned inode."""
    res, seen = [], set()
    for p in procs:
        if not p['other_mntns']:
            continue
        for m in p['maps']:
            path = m['path']
            if path.endswith(' (deleted)'):
                continue
            st = r_stat(resolve_in_ns('/proc/%d/root' % p['pid'], path))
            if not st or (st['mode'] & S_IFMT) != S_IFREG:
                # only a regular file can be a copy. Seen 29.11.2026: fwupd (own mount namespace, /usr bind mount)
                # showed the quarantined implant as "/" once it was renamed out of that bind mount -> the namespace
                # root directory was reported as an implant copy (a hard finding no baseline could cover)
                continue
            key = dev_mm(st['dev']) + (st['ino'],)
            if key in implant_ids or key in seen:
                continue
            seen.add(key)
            res.append(dict(pid=p['pid'], comm=p['comm'], unit=p['unit'], path_in_ns=path, dev='%x:%x' % key[:2], ino=key[2]))
    return res


def date_epoch(s):
    """2.0.8: 'YYYY-MM-DD' -> epoch of 00:00 UTC that day, or None unless it is a valid calendar date (1970 or later).
    Pure arithmetic (days from the civil date): no calendar/datetime/_strptime import."""
    m = re.match(r'^(\d{4})-(\d{2})-(\d{2})$', s or '')
    if not m:
        return None
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    if y < 1970 or not 1 <= mo <= 12 or not 1 <= d <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[mo - 1]:
        return None
    yy = y - (1 if mo <= 2 else 0)
    era = yy // 400
    yoe = yy - era * 400
    doy = (153 * (mo + (-3 if mo > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return (era * 146097 + doe - 719468) * 86400


def past_date_epoch(s):
    """date_epoch() for a date that is not in the future (one day of slack for time zones), else None."""
    ep = date_epoch(s)
    return ep if ep is not None and ep <= time.time() + 86400 else None


def blob_header_chars(p):
    """03.12.2026 review: when the key-body fragment p starts a key blob, the number of its leading base64 characters
    that every key of that kind shares: the type name; for ssh-rsa the public exponent, the modulus length and its 0x00
    pad; for ssh-dss the length of p and its pad; for ECDSA the curve name, the point length and 0x04; for Ed25519 the
    key length; for a certificate the nonce length. A fragment that ends before a length it needs gets len(p) + 6.
    None when p does not start with a key-type name (a fragment from inside a blob). Same rule as blob_header_len in
    ebury-common.sh."""
    q = p[:len(p) // 4 * 4]
    if not q or '=' in q.rstrip('='):            # '=' only as the padding at the end of a whole blob
        return None
    try:
        b = bytearray(base64.b64decode(q.encode('ascii')))     # str or unicode on python 2, str on 3
    except Exception:
        return None
    big = len(p) + 6

    def u32(o):
        if len(b) < o + 4:
            raise IndexError(o)
        return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]
    try:
        tl = u32(0)
    except IndexError:
        return big
    if not 1 <= tl <= 64:
        return None
    t = bytes(b[4:4 + tl])
    if not re.match(br'^[a-z0-9@.-]+$', t):
        return None
    if len(t) < tl:
        return big                              # the fragment ends inside the type name
    o = 4 + tl
    try:
        if t.endswith(b'-cert-v01@openssh.com'):
            o += 4                              # nonce length (the nonce is random)
        elif t == b'ssh-rsa':
            o += 4 + u32(o) + 4                 # exponent, modulus length
            if o >= len(b) or b[o] == 0:
                o += 1                          # the modulus' 0x00 pad
        elif t == b'ssh-dss':
            o += 4
            if o >= len(b) or b[o] == 0:
                o += 1
        elif t.startswith(b'ecdsa-sha2-') or t.startswith(b'sk-ecdsa-sha2-'):
            o += 4 + u32(o) + 4 + 1             # curve name, point length, 0x04
        elif t in (b'ssh-ed25519', b'sk-ssh-ed25519@openssh.com'):
            o += 4
    except IndexError:
        return big
    return o * 4 // 3


def body_prefix_specific(p):
    """2.0.8: True when a key-body prefix names one key: it is not inside a key-type header and adds at least 6
    characters to the end of any header it overlaps. 03.12.2026 review: also at least 6 characters past the shared
    header of whatever key blob it starts (blob_header_chars)."""
    rest = len(p)
    for h in KEY_BODY_HEADERS:
        if p in h:
            return False
        for i in range(len(p), 3, -1):            # longest start of p that is the end of this header
            if h.endswith(p[:i]):
                rest = min(rest, len(p) - i)
                break
    hc = blob_header_chars(p)
    return rest >= 6 and (hc is None or len(p) - hc >= 6)


def parse_key_iocs(data, src):
    """2.0.8: site key IOCs. Lines 'PREFIX KIND LABEL...': PREFIX is a fingerprint prefix 'SHA256:...' or a key-body
    prefix 'AAAA...' (matched anywhere in the base64 key blob, like KEY_BODY_IOCS); KIND is attacker, stolen or review;
    LABEL is free text and may be empty. 'since YYYY-MM-DD' is the date of the first infection on this fleet. Blank
    lines and '#' comments are skipped. A malformed line is a warning and is ignored, never guessed at."""
    fps, bodies, warns, sinces = [], [], [], []
    for n, line in enumerate(txt(data or b'').splitlines(), 1):
        t = line.strip()
        if not t or t.startswith('#'):
            continue
        f = t.split(None, 2)
        if f[0] == 'since':
            ep = past_date_epoch(f[1]) if len(f) == 2 else None
            if ep is None:
                warns.append('%s line %d ignored: want "since YYYY-MM-DD" (a valid date, not in the future): %r' % (src, n, t[:80]))
            else:
                sinces.append((ep, f[1]))
            continue
        if len(f) < 2 or f[1] not in KEY_KINDS:
            warns.append('%s line %d ignored: want "PREFIX KIND LABEL" with KIND attacker, stolen or review: %r' % (src, n, t[:80]))
            continue
        pre, kind = f[0], f[1]
        what = (f[2].strip() if len(f) > 2 else '') or ('unlabelled %s key' % kind)
        what += ' (site key-iocs)'
        if KEY_FP_PREFIX_RE.match(pre):
            fps.append((pre, kind, what))
        elif KEY_BODY_PREFIX_RE.match(pre) and body_prefix_specific(pre):
            bodies.append((pre, kind, what))
        elif KEY_BODY_PREFIX_RE.match(pre):
            warns.append('%s line %d ignored: key-body prefix inside a key-type header or fewer than 6 characters past one '
                         '(it would match many keys): %r' % (src, n, t[:80]))
        else:
            warns.append('%s line %d ignored: PREFIX must be "SHA256:" + 4-43 base64 characters or "AAAA" + 8 or more: %r'
                         % (src, n, t[:80]))
    since = min(sinces) if sinces else None
    if len(set(s for _e, s in sinces)) > 1:
        warns.append('%s: %d different "since" lines; the earliest (%s) is used' % (src, len(set(s for _e, s in sinces)), since[1]))
    return dict(fp=fps, body=bodies, since=since, warnings=warns)


def tool_dir():
    """2.0.8: directory of this file, or None when the tool has no usable path (piped over stdin: no __file__, or a
    pseudo name like '<stdin>')."""
    try:
        f = __file__
    except NameError:
        return None
    try:
        if not f or f == '-' or f.startswith('<'):
            return None
        return os.path.dirname(os.path.abspath(f)) or None
    except Exception:
        return None


def load_key_iocs(args):
    """2.0.8: site key IOCs from --key-iocs FILE, else from <directory of this tool>/key-iocs when it exists; --since
    overrides the file's 'since' line. Returns (state, error). An explicit file that cannot be used, or a key-iocs next
    to the tool that is not a regular root-owned file writable only by root, is an error: the run refuses rather than
    silently dropping the site IOCs (or trusting IOCs an unprivileged user could have planted)."""
    ki = dict(file=None, fp=[], body=[], since=None, since_epoch=None, since_src=None, warnings=[], info=[])
    path = args.key_iocs
    if not path:
        d = tool_dir()
        if d is None:
            ki['info'].append('no site key IOCs: the tool\'s own path is unknown (piped over stdin?); pass --key-iocs FILE. '
                              'Only the built-in attacker keys are matched')
        else:
            cand = d.rstrip('/') + '/' + KEY_IOCS_NAME
            if r_lstat(cand) is not None:
                path = cand
            else:
                ki['info'].append('no site key IOCs (%s absent): only the built-in attacker keys are matched' % cand)
    if path:
        st = r_lstat(path)
        if st is None:
            return ki, 'key IOC file %s not found' % path
        fmt = st['mode'] & S_IFMT
        if fmt != S_IFREG:
            return ki, 'key IOC file %s is not a regular file (%s)' % (path, 'symlink' if fmt == S_IFLNK else 'mode %o' % st['mode'])
        if st['uid'] != 0 or st['mode'] & 0o022:
            return ki, 'key IOC file %s must be owned by root and writable only by root (uid %s, mode %o)' % (
                path, st['uid'], st['mode'] & 0o7777)
        if st['size'] > (1 << 20):
            return ki, 'key IOC file %s is larger than 1 MiB (%d B)' % (path, st['size'])
        data = r_read_reg(path, 1 << 20)
        if data is None:
            return ki, 'key IOC file %s not readable' % path
        p = parse_key_iocs(data, path)
        ki.update(file=path, fp=p['fp'], body=p['body'], warnings=p['warnings'])
        if p['since']:
            ki.update(since=p['since'][1], since_epoch=p['since'][0], since_src=path)
        ki['info'].append('site key IOCs from %s: %d fingerprint prefix(es), %d key-body prefix(es)%s' % (
            path, len(p['fp']), len(p['body']), ('; %d line(s) ignored' % len(p['warnings'])) if p['warnings'] else ''))
    if args.since:
        ki.update(since=args.since, since_epoch=args.since_epoch, since_src='--since')
    if ki['since']:
        ki['info'].append('first infection %s (from %s): root authorized_keys files modified since then are review items'
                          % (ki['since'], ki['since_src']))
    else:
        ki['info'].append('first infection date not set (no --since, no "since" line in a key IOC file): the check for root '
                          'authorized_keys files modified after the first infection is skipped')
    return ki, None


def authorized_key_iocs():
    ki = C.key_iocs or dict(fp=[], body=[], since=None, since_epoch=None, warnings=[], info=[])
    files = []
    for f in ('/root/.ssh/authorized_keys', '/root/.ssh/authorized_keys2', '/etc/ssh/authorized_keys'):
        if r_lstat(f):
            files.append(f)
    for n, _, _ in r_listdir('/') or []:
        if n.startswith('home'):
            for u, _, _ in (r_listdir('/' + n) or [])[:20000]:
                for f in ('/%s/%s/.ssh/authorized_keys' % (n, u), '/%s/%s/.ssh/authorized_keys2' % (n, u)):
                    if r_lstat(f):
                        files.append(f)
    hits, review, nkeys, nofrom = [], [], 0, 0
    rx = re.compile(r'(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+|sk-[\w@.-]+)\s+([A-Za-z0-9+/=]{16,})')
    since = ki.get('since_epoch')
    fp_iocs = KEY_FP_PREFIXES + tuple(ki.get('fp') or ())
    for f in files:
        st = r_lstat(f)
        # 2.0.8: the first-infection date comes from --since or the key IOC file; without one this check is skipped
        # (an info line says so) instead of using a date from another incident
        if since is not None and f.startswith('/root/') and st and st['mtime'] >= since:
            review.append('%s modified %s (after the first infection %s)' % (f, iso(st['mtime']), ki['since']))
        if f.startswith(('/root/', '/etc/')):
            data = r_read(f, 1 << 20)
        else:
            # 2.0.6: a user owns this path. Root never follows its symlink and never opens a non-regular file there
            # (a FIFO hangs the tool; a link to /dev/watchdog arms the watchdog and the host resets)
            data = r_read_reg(f, 1 << 20)
            fmt = (st['mode'] & S_IFMT) if st else None
            if data is None and fmt is not None and fmt != S_IFREG:
                review.append('%s is not a regular file (%s): not read, check it by hand' % (
                    f, ('symlink to %s' % r_readlink(f)) if fmt == S_IFLNK else 'mode %o' % st['mode']))
        for line in txt(data or b'').splitlines():
            m = rx.search(line)
            if not m or line.lstrip().startswith('#'):
                continue
            nkeys += 1
            opts = line[:m.start()].strip()
            has_from = 'from=' in opts
            if f.startswith('/root/') and not has_from:
                nofrom += 1
            if 'environment=' in opts:
                review.append('%s: key with environment= option' % f)
            try:
                blob = base64.b64decode(m.group(2))
            except (binascii.Error, TypeError, ValueError):
                continue
            fp = 'SHA256:' + txt(base64.b64encode(digest_bytes(blob, 'sha256'))).rstrip('=')
            comment = line[m.end():].strip()
            if fp in OPERATOR_KEY_FPS:
                hits.append(dict(file=f, fp=fp, what=OPERATOR_KEY_FPS[fp], kind='attacker'))
            site_body = [(pre, kind, what) for pre, kind, what in ki.get('body') or () if pre in m.group(2)]
            for pre, kind, what in [x for x in fp_iocs if fp.startswith(x[0])] + site_body:
                if kind == 'review':          # 2.0.6 (30.11.2026): unknown keys are review items (soft) only
                    review.append('%s: %s (%s...)' % (f, what, fp[:20]))
                elif kind == 'attacker' or not has_from:
                    hits.append(dict(file=f, fp=fp[:20] + '...', what=what, kind=kind, from_restricted=has_from))
                else:
                    review.append('%s: %s is present (restricted by from=)' % (f, what))
            for body, kind, what in KEY_BODY_IOCS:
                if body in m.group(2):
                    hits.append(dict(file=f, fp=fp[:20] + '...', what=what, kind=kind))
            for cm, kind, what in KEY_COMMENT_IOCS:
                if cm in comment:
                    if kind == 'review' or has_from:
                        review.append('%s: %s' % (f, what))
                    else:
                        hits.append(dict(file=f, fp=fp[:20] + '...', what=what, kind=kind))
    return dict(files=len(files), keys=nkeys, root_keys_without_from=nofrom, operator_key_hits=hits, review=review,
                info=list(ki.get('info') or ()), warnings=list(ki.get('warnings') or ()))


def read_sshd_config():
    files, lines = [], []

    def load(path, depth):
        if depth > 4:
            return
        data = r_read(path, 1 << 20)
        if data is None:
            return
        files.append(path)
        for ln in txt(data).splitlines():
            t = ln.strip()
            if not t or t.startswith('#'):
                continue
            parts = t.split(None, 1)
            kw, val = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else '')
            if kw == 'include':
                for pat in val.split():
                    if not pat.startswith('/'):
                        pat = '/etc/ssh/' + pat
                    d, b = pat.rsplit('/', 1)
                    for n, _, _ in sorted(r_listdir(d) or []):
                        if fnmatch.fnmatchcase(n, b):
                            load(d + '/' + n, depth + 1)
                continue
            lines.append((kw, val, path))
    load('/etc/ssh/sshd_config', 0)
    return files, lines


def grace_seconds(v):
    m = re.match(r'^(\d+)([smhdw]?)$', v.strip().lower())
    if not m:
        return 120
    n = int(m.group(1)) * dict(s=1, m=60, h=3600, d=86400, w=604800).get(m.group(2) or 's', 1)
    return n if n > 0 else 3600          # 0 = unlimited: still treat >1 h as resident


# 2.0.9 (16.12.2026): a whole-line comment never takes effect, so an LD_PRELOAD / LD_AUDIT inside one is not a setting.
# MariaDB's stock mariadb.service ends a commented example with '"LD_PRELOAD='; 2.0.8 matched '\s*' across the newline
# and took the next comment line as its value: a hard PERSISTENCE finding (or a review item with an empty value).
def _open_quote(line, q):
    """The quote (None, '"' or "'") still open at the end of LINE when Q was open at its start (shell-style rules; an
    unquoted '#' that starts a word starts a comment, so the apostrophe in '... # don't' opens nothing)."""
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if q == "'":
            if c == "'":
                q = None
        elif c == '\\':
            i += 1
        elif q == '"':
            if c == '"':
                q = None
        elif c in ('"', "'"):
            q = c
        elif c == '#' and (i == 0 or line[i - 1] in ' \t;&|('):
            break
        i += 1
    return q


def uncomment(text, quotes=True):
    """TEXT without its whole-line comments ('#', and ';' as in systemd and EnvironmentFile syntax), and with lines that
    end in a backslash joined to the next one (systemd, pam_env and the shell do). When unsure, a line counts: a comment
    line right after a line that ends in a backslash is kept (systemd 219 appends it to that setting), and with QUOTES
    (shell and environment files; not unit files, whose quotes never span lines) so is one inside a quote that an
    earlier line left open (the shell reads it as part of that string)."""
    res, q, cont = [], None, False
    for ln in text.split('\n'):
        ln = ln.rstrip('\r')
        if q is None and not cont and ln.lstrip(' \t')[:1] in ('#', ';'):
            continue
        if quotes:
            q = _open_quote(ln, q)
        cont = ln.endswith('\\')
        res.append(ln[:-1] + ' ' if cont else ln + '\n')
    return ''.join(res)


def preload_values(text):
    """The words of every LD_PRELOAD= / LD_AUDIT= value in TEXT (pass it through uncomment() first). A value ends at
    the end of its line: only blanks and tabs may surround '=' (2.0.8 allowed any whitespace, newlines included)."""
    vals = []
    for m in re.finditer(r'\bLD_(?:PRELOAD|AUDIT)[ \t]*=[ \t]*"?([^"\n]*)', text):
        vals += [x for x in re.split(r'[\s:]+', m.group(1)) if x]
    return vals


def preload_is_bad(vals):
    """True if an LD_PRELOAD/LD_AUDIT value names keyutils, a missing file, or a libc interposer."""
    for v in vals:
        if 'keyutils' in v:
            return True
        path = v if v.startswith('/') else find_lib(v)
        if not path:
            return True
        info = elf_info(r_read(path, 1 << 25))
        if interposer_verdict(info) in ('implant', 'interposer'):
            return True
    return False


def ssh_persistence_iocs():
    """SSH, PAM, environment and systemd paths an attacker with root could use to survive the libkeyutils cure."""
    if C.ssh_cache is not None:
        return C.ssh_cache
    hard, review, info = [], [], []
    files, lines = read_sshd_config()
    first = {}
    for kw, val, f in lines:
        first.setdefault(kw, val)
        lv = val.lower()
        where = '%s: %s %s' % (f, kw, val[:120])
        if kw in ('authorizedkeyscommand', 'authorizedprincipalscommand') and lv != 'none':
            review.append(where)
        elif kw in ('trustedusercakeys', 'authorizedprincipalsfile') and lv != 'none':
            review.append(where)
        elif kw == 'authorizedkeysfile':
            if '/proc' in val:
                hard.append(where + '  (the Ebury backdoor uses /proc/self/environ as its keys file)')
            elif not set(val.split()) <= set(('.ssh/authorized_keys', '.ssh/authorized_keys2', '%h/.ssh/authorized_keys',
                                               '%h/.ssh/authorized_keys2', '/etc/ssh/authorized_keys')):
                review.append(where)
        elif kw == 'permituserenvironment' and lv != 'no':
            review.append(where)
        elif kw == 'setenv':
            (hard if 'ld_' in lv else review).append(where)
        elif kw == 'acceptenv' and ('ld_' in lv or lv.strip() == '*'):
            review.append(where)
        elif kw == 'forcecommand':
            review.append(where)
    C.usepam_no = first.get('usepam', 'yes').lower() == 'no'
    C.login_grace = grace_seconds(first.get('logingracetime', '120'))
    info.append('sshd_config files: %s; UsePAM %s; LoginGraceTime %d s' % (', '.join(files) or 'none',
                                                                          first.get('usepam', '(default)'), C.login_grace))
    if C.login_grace > PREAUTH_CAP_S:
        info.append('LoginGraceTime %s (%d s; 0 = unlimited) is longer than %d s: the ssh-unit resident check still treats '
                    'only the first %d s as pre-auth' % (first.get('logingracetime'), C.login_grace, PREAUTH_CAP_S, PREAUTH_CAP_S))
    for f in ('/etc/ssh/sshrc', '/root/.ssh/rc'):
        if r_lstat(f):
            review.append('%s exists (runs at every login)' % f)
    env_hard = ('/etc/environment', '/etc/security/pam_env.conf', '/etc/default/locale', '/etc/sysconfig/sshd',
                '/etc/default/ssh', '/etc/systemd/system.conf', '/etc/systemd/user.conf')
    env_review = ['/etc/profile', '/etc/bash.bashrc', '/etc/bashrc', '/root/.bashrc', '/root/.bash_profile', '/root/.profile']
    for n, _, _ in sorted(r_listdir('/etc/profile.d') or []):
        env_review.append('/etc/profile.d/' + n)
    for n, _, _ in sorted(r_listdir('/etc/systemd/system.conf.d') or []):
        env_hard += ('/etc/systemd/system.conf.d/' + n,)
    rx_ld = re.compile(r'\bLD_(PRELOAD|AUDIT)\b')
    rx_lp = re.compile(r'\bLD_LIBRARY_PATH\b')
    for f in list(env_hard) + env_review:
        # 2.0.9: whole-line comments are not settings; systemd's own files (system.conf ...) have unit syntax (no quotes
        # that span lines), the others shell / EnvironmentFile / pam_env syntax
        d = uncomment(txt(r_read(f, 1 << 20) or b''), quotes=not f.startswith('/etc/systemd/'))
        if rx_ld.search(d):
            vals = preload_values(d)
            (hard if preload_is_bad(vals) or f in env_hard else review).append('%s sets LD_PRELOAD/LD_AUDIT=%s' % (f, ' '.join(vals)[:120]))
        elif rx_lp.search(d):
            (hard if f in env_hard else review).append('%s sets LD_LIBRARY_PATH' % f)
    pam_seen = {}
    for n, _, _ in sorted(r_listdir('/etc/pam.d') or []):
        for ln in txt(r_read('/etc/pam.d/' + n, 1 << 20) or b'').splitlines():
            t = ln.split('#', 1)[0].strip()
            if not t:
                continue
            mods = [x for x in t.split() if x.endswith('.so') or '.so' in x.rsplit('/', 1)[-1]]
            if not mods:
                continue
            mod = mods[0]
            if 'pam_exec.so' in mod:
                review.append('/etc/pam.d/%s: %s' % (n, t[:160]))
            if mod.startswith('/'):
                path = mod
                if not any(mod.startswith(d + '/') for d in PAM_DIRS):
                    review.append('/etc/pam.d/%s: PAM module outside the standard directories: %s' % (n, mod))
            else:
                path = None
                for d in PAM_DIRS:
                    if r_stat(d + '/' + mod):
                        path = d + '/' + mod
                        break
                if path is None:
                    if mod not in pam_seen:
                        review.append('/etc/pam.d/%s: PAM module %s not found in the standard directories' % (n, mod))
                    pam_seen[mod] = None
                    continue
            if path not in pam_seen:
                info_e = elf_info(r_read(path, 1 << 24))
                pam_seen[path] = len(info_e.get('hooked') or [])
                if pam_seen[path] >= 6:
                    hard.append('PAM module %s exports %d libc hooks (interposer)' % (path, pam_seen[path]))
    nfiles, ssh_dropins, seen_dirs = 0, [], set()
    # 2.0.6 (30.11.2026): plus the per-user runtime unit dirs of every numeric /run/user/<uid> (raw listdir)
    user_dirs = [(fm % u, u) for u, _, _ in sorted(r_listdir('/run/user') or []) if u.isdigit() for fm in USER_UNIT_FMTS]
    for d, uid in [(x, None) for x in SYSTEMD_DIRS] + user_dirs:
        dst = r_stat(d)
        if not dst or (dst['dev'], dst['ino']) in seen_dirs:
            continue
        seen_dirs.add((dst['dev'], dst['ino']))
        # a user other than root owns /run/user/<uid>: its unit files are read with r_read_reg (no FIFO hang, no
        # symlink), the LD_PRELOAD paths they name are never resolved or opened (a link to /dev/watchdog resets the
        # host), and what they set is a review item (that user's own processes only; no user can force a hard finding)
        trusted = uid is None or (uid == '0' and dst['uid'] == 0)
        stack = [d]
        while stack and nfiles < 6000:
            cur = stack.pop()
            for n, dt, _ in r_listdir(cur) or []:
                full = cur + '/' + n
                st = r_lstat(full)
                if not st:
                    continue
                if (st['mode'] & S_IFMT) == S_IFDIR and cur == d and n.endswith(('.d', '.wants', '.requires')):
                    if trusted and n in ('ssh.service.d', 'sshd.service.d'):
                        ssh_dropins += [full + '/' + x for x, _, _ in (r_listdir(full) or [])]
                    stack.append(full)
                    continue
                if (st['mode'] & S_IFMT) != S_IFREG or not n.endswith(('.service', '.conf', '.socket', '.timer', '.path')):
                    continue
                nfiles += 1
                body = txt((r_read(full, 1 << 18) if uid is None else r_read_reg(full, 1 << 18)) or b'')
                ubody = uncomment(body, quotes=False)            # 2.0.9: unit syntax; comment lines are not settings
                if rx_ld.search(ubody):
                    vals = preload_values(ubody)
                    if trusted:
                        (hard if preload_is_bad(vals) else review).append('systemd unit %s sets LD_PRELOAD/LD_AUDIT=%s' % (
                            full, ' '.join(vals)[:120]))
                    else:
                        review.append('user unit %s (uid %s, user-owned: value not resolved) sets LD_PRELOAD/LD_AUDIT=%s'
                                      % (full, uid, ' '.join(vals)[:120]))
                if trusted and n in ('ssh.service', 'sshd.service'):
                    for ln in body.splitlines():
                        if ln.strip().startswith(('ExecStartPre', 'ExecStart=', 'Environment', 'ExecStartPost')):
                            info.append('%s: %s' % (full, ln.strip()[:160]))
    for f in ssh_dropins:
        review.append('ssh unit drop-in %s' % f)
    for f in NERAT_PATHS:
        if r_lstat(f):
            hard.append('nerat/widdow IOC present: %s' % f)
    for n, _, _ in r_listdir('/root') or []:
        if n.startswith('vm_open_ssh_'):
            hard.append('nerat guest-toolkit IOC: /root/%s' % n)
    if r_lstat('/usr/lib/jvm/.cache'):
        info.append('/usr/lib/jvm/.cache exists (nerat v4 leftover directory)')
    C.ssh_cache = dict(hard=hard, review=review, info=info, systemd_files_scanned=nfiles)
    return C.ssh_cache


def audit_status():
    """('pid', 'failure') of the kernel's registered audit daemon via auditctl -s (raw exec, clean env)."""
    for c in ('/sbin/auditctl', '/usr/sbin/auditctl'):
        if r_stat(c):
            rc, o = r_spawn([c, '-s'], CLEAN_ENV, 30)
            pid = re.search(r'\bpid\s+(\d+)', o)
            fail = re.search(r'\bfailure\s+(\d+)', o)
            return dict(binary=c, rc=rc, pid=int(pid.group(1)) if pid else None,
                        failure=int(fail.group(1)) if fail else None, raw=o.strip()[:300])
    return None


# --------------------------------------------------------------------------------------------
# Scan + plan
# --------------------------------------------------------------------------------------------
def roots_to_scan():
    roots = ['']
    if not C.args.no_cagefs and is_dir(CAGEFS_SKELETON):
        roots.append(CAGEFS_SKELETON)
    for r in C.args.extra_root:
        r = r.rstrip('/')
        if r and r not in roots:
            roots.append(r)
    return roots


def scan_files():
    seen, dirs = set(), []
    for root in roots_to_scan():
        for d in lib_dirs(root, seen):
            d['entries'] = scan_dir(d)
            dirs.append(d)
    return dirs


def implant_ids_from(dirs):
    ids = set()
    for d in dirs:
        for e in d['entries']:
            if e.get('class') in ('implant', 'quarantined') and e['kind'] == 'file':
                ids.add(e['mm'] + (e['ino'],))
    return ids | known_quarantine_ids()


def hunt_links(e, limit_s=600):
    """Raw walk of the implant's mount looking for other names of its inode (same device only)."""
    m = mount_of(e['dir'])
    stack, found, t0 = [m['mp'] if m else '/'], [], time.time()
    while stack:
        if time.time() - t0 > limit_s:
            return found, True
        d = stack.pop()
        if d in ('/proc', '/sys', '/dev') or d.startswith(('/proc/', '/sys/', '/dev/')):
            continue
        for name, dtype, ino in r_listdir(d) or []:
            p = d.rstrip('/') + '/' + name
            if ino == e['ino']:
                st = r_lstat(p)
                if st and st['dev'] == e['dev'] and st['ino'] == e['ino']:
                    found.append(p)
            if dtype in (0, 4):
                st = r_lstat(p)
                if st and (st['mode'] & S_IFMT) == S_IFDIR and st['dev'] == e['dev']:
                    stack.append(p)
    return found, False


def qdir_for(dirpath):
    """A quarantine dir on the same mount as dirpath (rename() cannot cross mounts), or None."""
    m = mount_of(dirpath)
    if m is None:
        return None, 'mount of %s not found in mountinfo' % dirpath
    if 'ro' in m['opts']:
        return None, 'filesystem of %s is mounted read-only' % dirpath
    mq = mount_of(C.qmain_parent)
    if mq is not None and mq['id'] == m['id']:
        return C.qmain + '/quarantine', None
    return m['mp'].rstrip('/') + '/.ebury-quarantine-' + C.ts, None


def plan_files(dirs):
    plan, refusals = [], []
    all_ents = [e for d in dirs for e in d['entries']]
    implant_keys = set((e['dev'], e['ino']) for e in all_ents if e.get('class') == 'implant')
    C.host_genuine = {}
    C.host_genuine_strong = {}
    for d in sorted(dirs, key=lambda x: x['root'] != ''):           # host first: skeleton copies compare to it
        ents = d['entries']
        pd = dict(dir=d['path'], rel=d['rel'], root=d['root'], hwcap=d['hwcap'], actions=[], refuse=[], notes=[],
                  genuine=None, link=None, implants=[], status='clean')
        links = [e for e in ents if e['kind'] == 'symlink' and e['name'] == 'libkeyutils.so.1']
        implants = [e for e in ents if e.get('class') == 'implant']
        gens = [e for e in ents if e.get('class') == 'genuine-candidate']
        unknown = [e for e in ents if e.get('class') == 'unknown']
        companions = [e for e in ents if e.get('class') == 'companion']               # 2.0.6
        known_bad = [e for e in gens if e.get('sha256') in KNOWN_BAD]                 # 2.0.6
        pd['implants'] = [e['name'] for e in implants]
        pd['companions'] = [e['name'] for e in companions]
        for e in unknown:
            pd['refuse'].append('unclassified keyutils entry %s (%s)' % (e['path'], '; '.join(e.get('reasons') or [])))
        for e in ents:
            if (e.get('fsflags') and e['fsflags'] & (FS_IMMUTABLE_FL | FS_APPEND_FL) and
                    e.get('class') in ('implant', 'companion')):
                pd['refuse'].append('%s has chattr +i/+a (flags 0x%x); clear it with a static tool first' % (e['path'], e['fsflags']))
        link = links[0] if links else None
        pd['link'] = dict(path=link['path'], target=link['target'], ctime=link['ctime']) if link else None
        # 2.0.6 (30.11.2026): a genuine library without any libkeyutils.so.1 entry next to it: nothing on this host can load
        # it by SONAME, and the 2024 build renames its own preload path. Host dirs always; the CageFS skeleton and extra
        # roots only when an earlier scan of this run saw the link there (no history otherwise).
        has_so1 = any(e['name'] == 'libkeyutils.so.1' for e in ents)
        if gens and not has_so1 and (not d['root'] or d['path'] in C.link_seen):
            pd['refuse'].append('SONAME link libkeyutils.so.1 missing in %s' % d['path'])
        if has_so1:
            C.link_seen.add(d['path'])
        if d['hwcap']:
            # nothing named keyutils belongs in tls/ or hwcap subdirectories: move implants and links to them out
            for e in implants:
                pd['actions'].append(dict(op='quarantine', path=e['path'], name=e['name'], dev=e['dev'], ino=e['ino'], mm=e['mm']))
            for e in ents:
                if e['kind'] == 'symlink' and (e['resolves'] in implant_keys or e['resolves'] is None):
                    pd['actions'].append(dict(op='quarantine_link', path=e['path'], name=e['name'], target=e['target']))
        else:
            # other symlinks that end at an implant: fine if they go through libkeyutils.so.1 (re-pointed below)
            for e in ents:
                if e['kind'] != 'symlink' or e['name'] == 'libkeyutils.so.1' or e['resolves'] not in implant_keys:
                    continue
                if (e['target'] or '').rsplit('/', 1)[-1] == 'libkeyutils.so.1':
                    continue
                if e['name'] == 'libkeyutils.so':
                    pd['refuse'].append('development link %s points straight at the implant (%s)' % (e['path'], e['target']))
                else:
                    pd['actions'].append(dict(op='quarantine_link', path=e['path'], name=e['name'], target=e['target']))
            gen_keys = set((e['dev'], e['ino']) for e in gens)
            link_bad = link is not None and (link['resolves'] is None or link['resolves'] in implant_keys or
                                             link['resolves'] not in gen_keys)
            replace = C.args.replace.get(gens[0]['name'] if len(gens) == 1 else None) if gens else None
            if not replace and link is not None and link['target'] and GENUINE_NAME_RE.match(link['target'].rsplit('/', 1)[-1]):
                replace = C.args.replace.get(link['target'].rsplit('/', 1)[-1])
            if replace and any(e['name'] == replace[0] and e['sha256'] == replace[1][1] for e in gens):
                replace = None          # the official copy is already in place (second run)
            if implants or link_bad or replace or known_bad:       # 2.0.6: a KNOWN_BAD genuine-named file needs a cure too
                genuine = None
                if C.args.genuine:
                    genuine = [e for e in gens if e['name'] == C.args.genuine]
                    if not genuine and not replace:
                        pd['refuse'].append('--genuine %s not found in %s' % (C.args.genuine, d['path']))
                    genuine = genuine[0] if genuine else None
                elif len(gens) == 1:
                    genuine = gens[0]
                elif len(gens) > 1 and not replace:
                    pd['refuse'].append('several genuine candidates in %s (%s); choose one with --genuine NAME' % (
                        d['path'], ', '.join(e['name'] for e in gens)))
                if replace:
                    name, (src, want) = replace
                    data = r_read(src, 1 << 25)
                    if data is None:
                        pd['refuse'].append('--replace-genuine file %s is not readable' % src)
                    else:
                        fake = dict(name=name, path=src, sha256=sha256_bytes(data), md5=md5_bytes(data),
                                    size=len(data), mode=0o755, elf=None)
                        info = elf_info(data)
                        fake['elf'] = dict(ok=info.get('ok'), soname=info.get('soname'), hooked=info.get('hooked') or [],
                                           prelinked=info.get('prelinked'), error=info.get('error'))
                        if fake['sha256'] != want:
                            pd['refuse'].append('--replace-genuine %s: sha256 %s != %s' % (src, fake['sha256'], want))
                        ver = verify_genuine(dict(fake, path=d['path'] + '/' + name), d['root'], data=data, label=name)
                        ver['source'] = src
                        if fake['sha256'] == want and not ver['ok']:
                            # an explicitly verified replacement may differ from a tampered rpmdb only if --expect says so
                            pd['refuse'] += ['replacement %s: %s' % (name, p) for p in ver['problems']]
                        cur = [e for e in gens if e['name'] == name]
                        mode = (cur[0]['mode'] & 0o7777) if cur else (0o644 if C.family == 'dpkg' else 0o755)
                        pd['actions'].append(dict(op='replace_genuine', name=name, src=src, sha256=fake['sha256'], mode=mode,
                                                  data_len=len(data), old=cur[0]['path'] if cur else None,
                                                  old_ino=cur[0]['ino'] if cur else None))
                        pd['genuine'] = dict(name=name, sha256=fake['sha256'], verdict=ver, replaced=True)
                        if not d['root']:
                            C.host_genuine[name] = fake['sha256']
                            C.host_genuine_strong[name] = ver['strong']
                elif genuine is not None:
                    ver = verify_genuine(genuine, d['root'])
                    pd['genuine'] = dict(name=genuine['name'], sha256=genuine['sha256'], verdict=ver, replaced=False,
                                         path=genuine['path'], dev=genuine['dev'], ino=genuine['ino'])
                    if not ver['ok']:
                        pd['refuse'] += ['genuine %s: %s' % (genuine['path'], p) for p in ver['problems']]
                        C.untrusted_ids.add(genuine['mm'] + (genuine['ino'],))
                    else:
                        if not ver['strong']:
                            # --apply needs an anchor the infected host cannot have forged
                            pd['refuse'].append('genuine %s: %s' % (genuine['path'], ver['weak']))
                        if not d['root']:
                            C.host_genuine[genuine['name']] = genuine['sha256']
                            C.host_genuine_strong[genuine['name']] = ver['strong']
                elif not gens:
                    pd['refuse'].append('no genuine libkeyutils.so.1.N in %s; pass --replace-genuine NAME=FILE:SHA256 '
                                        'with the official package file' % d['path'])
                for e in known_bad:
                    # 2.0.6 (30.11.2026): a KNOWN_BAD genuine-named file that is neither being replaced nor the verified
                    # genuine (whose verification above already refuses with the same text) still blocks this directory
                    if not ((replace and replace[0] == e['name']) or (not replace and e is genuine)):
                        pd['refuse'].append('%s: %s' % (e['path'], known_bad_text(e['name'], KNOWN_BAD[e['sha256']])))
                if pd['genuine']:
                    gname = pd['genuine']['name']
                    if link is None:
                        pd['notes'].append('no libkeyutils.so.1 link in this directory; none will be created')
                    elif link['target'] != gname:
                        pd['actions'].append(dict(op='relink', path=link['path'], old_target=link['target'], new_target=gname))
                    pkg = (pd['genuine']['verdict'].get('package') or {})
                    if pkg.get('linkto') and pkg['linkto'] not in ('', gname):
                        pd['notes'].append('rpm records link target %s' % pkg['linkto'])
                for e in implants:
                    pd['actions'].append(dict(op='quarantine', path=e['path'], name=e['name'], dev=e['dev'], ino=e['ino'], mm=e['mm']))
            elif link is not None and gens:
                g = [e for e in gens if (e['dev'], e['ino']) == link['resolves']]
                if g:
                    # 2.0.6: also verified in a dry run when a companion is here, so dry run and --apply plan the same
                    vv = verify_genuine(g[0], d['root']) if C.args.verify or C.args.apply or companions else None
                    pd['genuine'] = dict(name=g[0]['name'], sha256=g[0]['sha256'], replaced=False, verdict=vv,
                                         path=g[0]['path'], dev=g[0]['dev'], ino=g[0]['ino'])
                    if not d['root']:
                        C.host_genuine[g[0]['name']] = g[0]['sha256']
                        C.host_genuine_strong[g[0]['name']] = bool(vv and vv['strong'])
        # 2.0.6 (30.11.2026): companions (libkeystats/libllz564) get the implant's quarantine (evidence copy, rename
        # NOREPLACE into the quarantine, chmod 000). Their ops come after every relink/replace op of this directory
        # (apply_plan runs the quarantine ops last, in plan order), so the trojan libkeyutils is replaced before the
        # library it dlopens disappears. Only when the directory is otherwise being cured without refusal, or the
        # companion is its only finding (no refusal, no implant, and the genuine the link resolves to, if any, is verified
        # by a strong anchor, as --apply requires); otherwise it stays on disk (NOT CLEAN, a hard finding) until then.
        q_comp = []
        if companions:
            gv = (pd.get('genuine') or {}).get('verdict')
            other = list(pd['actions'])
            only = (not other and not pd['refuse'] and not implants and
                    not (gv and not (gv['ok'] and gv['strong'])))
            if (other and not pd['refuse']) or only:
                for e in companions:
                    if any(a.get('path') == e['path'] for a in pd['actions']):
                        continue
                    if e['kind'] == 'file':
                        q_comp.append(e)
                        pd['actions'].append(dict(op='quarantine', path=e['path'], name=e['name'], dev=e['dev'], ino=e['ino'],
                                                  mm=e['mm'], companion=True))
                    else:
                        pd['actions'].append(dict(op='quarantine_link', path=e['path'], name=e['name'], target=e['target'],
                                                  companion=True))
            else:
                pd['notes'].append('companion(s) %s left in place until the rest of %s is cured (refusals, or a genuine '
                                   'without a strong anchor: --expect-sha256 / --replace-genuine)' % (', '.join(pd['companions']), d['path']))
        # hard links: every name of an implant (or quarantined companion) inode must be among the scanned entries
        for e in implants + q_comp:
            names = [x['path'] for x in all_ents if (x['dev'], x['ino']) == (e['dev'], e['ino'])]
            if e['nlink'] > len(names):
                extra = []
                if C.args.hunt_links:
                    found, timed_out = hunt_links(e)
                    extra = [x for x in found if x not in names]
                    pd['notes'].append('hard links of %s outside library dirs: %s%s' % (
                        e['path'], extra or 'none found', ' (time limit hit)' if timed_out else ''))
                if not C.args.accept_extra_links:
                    pd['refuse'].append('%s has %d hard links, %d in library directories%s; check them, then '
                                        '--accept-extra-links (or run --hunt-links first)' % (
                                            e['path'], e['nlink'], len(names), (', others: %s' % extra) if extra else ''))
        # quarantine target for this dir
        if any(a['op'] in ('quarantine', 'quarantine_link', 'relink', 'replace_genuine') for a in pd['actions']):
            q, why = qdir_for(d['path'])
            if q is None:
                pd['refuse'].append('no quarantine location on the same mount as %s: %s' % (d['path'], why))
            fl = r_fsflags(d['path'])
            if fl and fl & (FS_IMMUTABLE_FL | FS_APPEND_FL):
                pd['refuse'].append('directory %s has chattr +i/+a (flags 0x%x): the renames would fail midway; clear it first'
                                    % (d['path'], fl))
            pd['qdir'] = q
            pd['status'] = 'needs-cure'
        elif implants or pd['refuse'] or companions:
            pd['status'] = 'needs-cure'
        refusals += pd['refuse']
        plan.append(pd)
    return plan, refusals


def global_refusals(st, procs):
    r = []
    if st['ld_so_preload']:
        r.append('/etc/ld.so.preload exists (%r): a second persistence path; handle it by hand first' % st['ld_so_preload'][:120])
    p1 = [p for p in procs if p['pid'] == 1]
    if p1 and (p1[0]['maps'] or any('keyutils' in x for x in p1[0]['ld_env'])):
        r.append('PID 1 maps the implant or carries LD_PRELOAD: out of scope for an online cure (plan a reboot)')
    if st.get('pkg_running'):
        r.append('package manager or ldconfig running (%s): it may run ldconfig in the middle of the cure; wait for it'
                 % ', '.join(st['pkg_running']))
    if r_readlink('/proc/%d/ns/mnt' % C.me) != r_readlink('/proc/1/ns/mnt'):
        r.append('this tool runs in a different mount namespace than PID 1 (container/chroot/CageFS?); run it on the host')
    return r


def prelim_map_trust(dirs):
    """sha256 values a keyutils MAPPING may have: the trusted table plus host genuine candidates that verify."""
    t = set(C.trusted)
    for d in dirs:
        if d['root']:
            continue
        for e in d['entries']:
            if e.get('class') == 'genuine-candidate' and e.get('sha256'):
                v = verify_genuine(e, '')
                if v['ok']:
                    t.add(e['sha256'])
                else:
                    C.untrusted_ids.add(e['mm'] + (e['ino'],))
    return t


def host_links_genuine(dirs):
    """True when no host lib dir holds an implant and every host libkeyutils.so.1 resolves to a trusted file."""
    for d in dirs:
        if d['root']:
            continue
        gens = dict(((e['dev'], e['ino']), e) for e in d['entries'] if e.get('class') == 'genuine-candidate')
        for e in d['entries']:
            if e.get('class') == 'implant':
                return False
            if e['kind'] == 'symlink' and e['name'] == 'libkeyutils.so.1':
                g = gens.get(e['resolves'])
                if g is None or g.get('sha256') not in (C.map_trust or ()):
                    return False
    return True


def scan_all():
    st = dict(host=host_info(), raw_mode=K.mode, raw_notes=list(K.notes), ts=C.ts)
    C.ancestors = ancestors_of(C.me)
    load_mounts()
    load_trusted()
    selfmaps = txt(r_read('/proc/%d/maps' % C.me, 1 << 24) or b'')
    C.pkg_running = running_pkg_managers()
    st['pkg_running'] = C.pkg_running
    st['dirs'] = scan_files()
    ids = implant_ids_from(st['dirs'])
    st['implant_ids'] = sorted(ids)
    C.map_trust = prelim_map_trust(st['dirs'])
    if not C.hashlib_ok and host_links_genuine(st['dirs']):
        C.hashlib_ok = True
        C.notes.append('hashlib enabled: every host libkeyutils.so.1 link resolves to a trusted genuine file')
    st['hashing'] = 'hashlib' if C.hashlib_ok else 'pure-python (hashlib would load libkeyutils = the implant)'
    st['ssh_persistence'] = ssh_persistence_iocs()
    sf, sk = classify_maps(C.me, selfmaps, ids)
    st['self'] = dict(pid=C.me, ancestors=C.ancestors, maps_implant=bool(sf), keyutils_maps=[m['path'] for m in sk],
                      I_set=bool(os.environ.get('I')), hashing=st['hashing'])
    pr = scan_processes(ids, deep=C.args.deep)
    st['procs'] = pr['procs']
    st['proc_table'] = pr['table']
    st['sockets'] = sorted(set(pr['sockets'].values()))
    st['netns_scanned'] = pr['netns']
    st['netns_rep'] = pr['netns_rep']
    st['unix_raw'] = pr['unix_raw']
    st['residents'] = ssh_residents(pr['procs'], pr['table'])
    # 2.0.6: companions (on disk or quarantined) and KNOWN_BAD files are scanned inodes too, not copies to --extra-root
    st['ns_unknown'] = ns_views(pr['procs'], ids | C.companion_ids | set(C.known_bad_ids))
    st['ns_lib'] = ns_libcheck(pr['procs'], pr['table'])
    pre = r_lstat('/etc/ld.so.preload')
    st['ld_so_preload'] = txt(r_read('/etc/ld.so.preload', 4096) or b'?') if pre else None
    cache = r_read('/etc/ld.so.cache', 1 << 24) or b''
    # informational only: ld.so.cache is keyed by SONAME and stores the SONAME-link path, so this rarely fires
    st['ld_so_cache_bad'] = sorted(set(txt(x) for x in re.findall(b'[\x20-\x7e]*libkeyutils\\.so\\.1\\.[0-9]+\\.[0-9]+', cache)))
    st['dev_shm_k'] = bool(r_lstat('/dev/shm/k'))
    st['authorized_keys'] = authorized_key_iocs()
    um = r_read(C.args.unexplained_file, 4096) if C.args.unexplained_file else None
    st['unexplained'] = txt(um).strip().splitlines()[0][:200] if um is not None and txt(um).strip() else (
        'marker present (empty)' if um is not None else None)
    st['audit'] = audit_status() if [p for p in pr['procs'] if p['helper_class']] else None
    C.audit = st['audit']
    if C.args.manifest:
        st['manifest'] = check_manifest(C.args.manifest)
    if C.args.verify_maps:
        st['verify_maps'] = verify_maps(C.args.verify_maps)
    return st


def check_manifest(path):
    """Compare files with an OFF-HOST manifest ('<sha256>  <path>' lines, e.g. built from official packages)."""
    res = dict(file=path, ok=0, bad=[], missing=[])
    data = r_read(path, 1 << 22)
    if data is None:
        res['error'] = 'manifest not readable'
        return res
    for line in txt(data).splitlines():
        f = line.strip().split(None, 1)
        if len(f) != 2 or not re.match(r'^[0-9a-fA-F]{64}$', f[0]):
            continue
        fp = f[1].strip().lstrip('*')
        d = r_read(fp, 1 << 28)
        if d is None:
            res['missing'].append(fp)
        elif sha256_bytes(d) != f[0].lower():
            res['bad'].append(fp)
        else:
            res['ok'] += 1
    return res


def verify_maps(pids):
    """Every file mapped by these PIDs vs the host package database (rpm -qf / dpkg md5sums), read via map_files.
    The host DB is attacker-writable: a match is corroboration, a mismatch or an unowned library is a finding."""
    out_ = []
    for pid in pids:
        maps = txt(r_read('/proc/%d/maps' % pid, 1 << 25) or b'')
        seen = set()
        for line in maps.splitlines():
            f = line.split(None, 5)
            if len(f) < 6 or not f[5].startswith('/'):
                continue
            path = f[5].replace(' (deleted)', '')
            if path in seen:
                continue
            seen.add(path)
            data = r_read('/proc/%d/map_files/%s' % (pid, f[0]), 1 << 27)
            rec = dict(pid=pid, path=f[5])
            if data is None:
                rec['result'] = 'unreadable'
                out_.append(rec)
                continue
            pkg = package_digest(path)
            if not pkg or not pkg.get('digest'):
                rec['result'] = 'UNOWNED (%s)' % ((pkg or {}).get('error') or 'no package') if not f[5].endswith('(deleted)') else 'DELETED'
            else:
                got = file_digest(data, pkg['algo'])
                rec['result'] = 'ok (%s)' % pkg['pkg'] if got == pkg['digest'] else 'MISMATCH vs %s' % pkg['pkg']
            out_.append(rec)
    return out_


# --------------------------------------------------------------------------------------------
# Evidence, apply, kill
# --------------------------------------------------------------------------------------------
class EvidenceIncomplete(Exception):
    pass


def ev_write(rel, data, mode=0o400):
    """Write one evidence file (O_EXCL, fsync) and read it back byte for byte. Failures are collected in C.ev_fail;
    --apply and --kill-helpers stop before any change / kill when any evidence write failed."""
    path = C.qmain + '/' + rel
    parent = path.rsplit('/', 1)[0]
    try:
        mkdirs(parent)
        r_write_new(path, data, mode)
        back = r_read(path, len(data) + 1, follow=False, noatime=False)
        if back != data:
            raise RawError('read-back', errno.EIO, path)
    except RawError as e:
        C.ev_fail.append('%s: %s' % (rel, e))
        C.notes.append('evidence write failed: %s' % e)
        return False
    C.evidence.append(dict(file=rel, size=len(data)))
    return True


def mkdirs(path):
    if r_lstat(path):
        return
    parent = path.rsplit('/', 1)[0]
    if parent and parent != path and not r_lstat(parent):
        mkdirs(parent)
    try:
        r_mkdir(path, 0o700)
    except RawError as e:
        if e.err != errno.EEXIST:
            raise


def make_qmain():
    if C.qmain and r_lstat(C.qmain):
        return
    mkdirs(C.qmain_parent)
    r_mkdir(C.qmain, 0o700)
    r_mkdir(C.qmain + '/quarantine', 0o700)
    C.notes.append('evidence/quarantine directory: %s' % C.qmain)


def space_problem(need):
    target = C.qmain if (C.qmain and r_lstat(C.qmain)) else C.qmain_parent
    sf = r_statfs(target)
    if sf is None:
        return 'statfs(%s) failed' % target
    want = need + (C.args.min_free_mb << 20)
    if sf['bavail_bytes'] < want:
        return ('only %d MB free on the filesystem of %s; need %d MB (evidence %d MB + --min-free-mb %d)'
                % (sf['bavail_bytes'] >> 20, target, want >> 20, need >> 20, C.args.min_free_mb))
    return None


def mem_regions(pid, prios):
    """Memory regions to dump, by priority: 0 implant RW + the bss right after it, 1 anonymous executable,
    2 [heap], 3 other anonymous RW, 4 [stack]."""
    maps = txt(r_read('/proc/%d/maps' % pid, 1 << 25) or b'')
    regions, prev_k = [], False
    for line in maps.splitlines():
        f = line.split(None, 5)
        if len(f) < 5:
            continue
        perms, path = f[1], (f[5] if len(f) == 6 else '')
        try:
            lo, hi = [int(x, 16) for x in f[0].split('-')]
        except ValueError:
            continue
        if 'r' not in perms or path in ('[vvar]', '[vsyscall]', '[vdso]', '[vvar_vclock]'):
            prev_k = False
            continue
        kfile = path.startswith('/') and ('keyutils' in path or bool(QUAR_PATH_RE.search(path)) or path.endswith(' (deleted)'))
        anon = not path.startswith('/') and not path.startswith('[heap') and not path.startswith('[stack')
        prio = None
        if kfile and 'w' in perms:
            prio = 0
        elif anon and prev_k and 'w' in perms:
            prio = 0
        elif (anon or path.startswith('/memfd:')) and 'x' in perms:
            prio = 1
        elif path == '[heap]':
            prio = 2
        elif anon and 'w' in perms:
            prio = 3
        elif path.startswith('[stack'):
            prio = 4
        prev_k = kfile
        if prio is not None and prio in prios:
            regions.append((prio, lo, hi, f[0], path))
    regions.sort()
    return regions


def mem_estimate(pid, prios, cap):
    return min(cap, sum(min(hi - lo, 64 << 20) for _, lo, hi, _, _ in mem_regions(pid, prios)))


def dump_memory(pid, rel, cap, prios):
    regions = mem_regions(pid, prios)
    if not regions:
        return None
    try:
        fd = r_open('/proc/%d/mem' % pid, O_RDONLY)
    except RawError as e:
        return 'cannot open /proc/%d/mem: %s' % (pid, e)
    total, skipped = 0, 0
    try:
        for prio, lo, hi, rng, path in regions:
            size = min(hi - lo, 64 << 20)
            if total + size > cap:
                skipped += 1
                continue
            chunks, off = [], 0
            while off < size:
                d = r_pread(fd, min(1 << 20, size - off), lo + off)
                if not d:
                    break
                chunks.append(d)
                off += len(d)
            data = b''.join(chunks)
            if data:
                total += len(data)
                ev_write(rel + '/mem/p%d_%s%s.bin' % (prio, rng, ('__' + flat(path)[-40:]) if path else ''), data)
    finally:
        r_close(fd)
    return None if not skipped else 'pid %d: %d memory regions skipped (cap %d MB)' % (pid, skipped, cap >> 20)


def save_map_files(pid, only_flagged=None):
    """One copy per distinct (dev, ino) of every deleted, keyutils, quarantined or interposing mapping, deduped
    across all processes (so older in-memory generations are preserved before their processes restart)."""
    base = '/proc/%d' % pid
    maps = txt(r_read(base + '/maps', 1 << 25) or b'')
    idx = []
    for line in maps.splitlines():
        f = line.split(None, 5)
        if len(f) < 6 or not f[5].startswith('/') or f[5].startswith('/memfd:'):
            continue
        path = f[5]
        bn = path.replace(' (deleted)', '').rsplit('/', 1)[-1]
        try:
            key = tuple(int(x, 16) for x in f[3].split(':')) + (int(f[4]),)
        except ValueError:
            continue
        if key in C.saved_maps:
            continue
        if only_flagged is not None:
            want = key in only_flagged
        else:
            want = (path.endswith(' (deleted)') or 'keyutils' in bn or bool(QUAR_PATH_RE.search(path)) or
                    is_companion(bn) or                       # 2.0.6: libkeystats/libllz564 copies of a helper
                    ('x' in f[1] and mapped_file_verdict(pid, f[0], key) in ('implant', 'interposer')))
        if not want:
            continue
        data = r_read(base + '/map_files/' + f[0], 1 << 26)
        if data is None:
            continue
        C.saved_maps.add(key)
        name = 'map_files/%x_%x_%d__%s' % (key[0], key[1], key[2], flat(path.replace(' (deleted)', ''))[-80:])
        if ev_write(name, data):
            idx.append('%s  pid %d  %s' % (name, pid, path))
    return idx


def capture_proc(pid, rel, heavy=False, mem_cap=0, prios=(0, 1)):
    base = '/proc/%d' % pid
    for n in ('maps', 'environ', 'cmdline', 'status', 'cgroup', 'stat', 'loginuid', 'sessionid', 'attr/current'):
        data = r_read(base + '/' + n, 1 << 24)
        if data is not None:
            ev_write(rel + '/' + n.replace('/', '_'), data)
    if not heavy:
        return []
    exe = r_read(base + '/exe', 1 << 27)
    if exe is not None:
        ev_write(rel + '/exe.bin', exe)
    else:
        C.notes.append('pid %d: /proc/PID/exe not readable' % pid)
    fds = []
    for fdn, _, _ in r_listdir(base + '/fd') or []:
        fds.append('%s -> %s' % (fdn, r_readlink(base + '/fd/' + fdn)))
        info = r_read(base + '/fdinfo/' + fdn, 4096)
        if info:
            fds.append('    fdinfo: ' + txt(info).strip().replace('\n', ' | '))
    ev_write(rel + '/fds.txt', enc('\n'.join(fds) + '\n'))
    for n in ('smaps', 'net/unix', 'mountinfo'):
        data = r_read(base + '/' + n, 1 << 26)
        if data is not None:
            ev_write(rel + '/' + n.replace('/', '_'), data)
    idx = save_map_files(pid)
    msg = dump_memory(pid, rel, mem_cap or (32 << 20), prios)
    return idx + ([msg] if msg else [])


def light_estimate(st, plan):
    n = 64 << 20
    for pd in plan:
        for a in pd['actions']:
            n += 1 << 20
    if not C.args.no_logs:
        for path, _w, cap in LOGS:
            s = r_stat(path)
            if s:
                n += min(s['size'], cap)
    return n


def capture_evidence(st, plan):
    """Everything that must exist before the first change (failures stop --apply)."""
    for pd in plan:
        for a in pd['actions']:
            src = a.get('path') if a['op'] == 'quarantine' else (a.get('old') if a['op'] == 'replace_genuine' else None)
            if src:
                data = r_read(src, 1 << 26, follow=False)
                if data is None:
                    C.ev_fail.append('could not read %s for the evidence copy' % src)
                else:
                    ev_write('files/' + flat(src) + '.bin', data)
    lines = []
    for d in st['dirs']:
        for e in d['entries']:
            lines.append('%s kind=%s class=%s dev=%x:%x ino=%d nlink=%d mode=%o uid=%s size=%d atime=%s mtime=%s ctime=%s ns=%s btime=%s '
                         'target=%s sha256=%s reasons=%s' % (
                             e['path'], e['kind'], e.get('class', '-'), e['mm'][0], e['mm'][1], e['ino'], e['nlink'], e['mode'],
                             e['uid'], e['size'], e.get('atime'), e['mtime'], e['ctime'], e.get('ts_ns'), e.get('btime'),
                             e.get('target'), e.get('sha256'), '; '.join(e.get('reasons') or [])))
    ev_write('keyutils-entries.txt', enc('\n'.join(lines) + '\n'))
    for f in ('/proc/%d/mountinfo' % C.me, '/etc/ld.so.cache', '/etc/ld.so.preload', '/etc/ssh/sshd_config'):
        data = r_read(f, 1 << 24)
        if data is not None:
            ev_write('system/' + flat(f), data)
    for path, data in sorted(st.get('unix_raw', {}).items()):
        ev_write('system/unix-sockets/' + flat(path), data)
    if not C.args.no_logs:
        for path, where, cap in LOGS:
            data, size = r_read_part(path, cap, where)
            if data is not None:
                ev_write('logs/%s%s' % (flat(path), '' if size <= cap else '.%s-%dMB' % (where, cap >> 20)), data)
    heavy = set(p['pid'] for p in st['procs'] if p['helper_class'] or p['hidden'])
    heavy |= set(r['pid'] for r in st.get('residents', []))
    # members of every scope that holds a helper, a dud or a hidden process (attacker sessions): capture them all
    scopes = set(p['unit'] for p in st['procs'] if p['pid'] in heavy and p['cg_kind'] == 'session')
    members = set(pid for pid, t in st['proc_table'].items() if t['unit'] in scopes)
    idx = []
    flagged_keys = set()
    for p in st['procs']:
        for m in p['maps']:
            try:
                flagged_keys.add(tuple(int(x, 16) for x in m['dev'].split(':')) + (m['ino'],))
            except ValueError:
                pass
    pmap = dict((p['pid'], p) for p in st['procs'])
    for pid in sorted(set(pmap) | members):
        p = pmap.get(pid)
        if p is not None and not (p['maps'] or p['ld_env'] or pid in heavy or pid in members):
            continue
        comm = (p or st['proc_table'].get(pid) or {}).get('comm', '?')
        rel = 'procs/%d-%s' % (pid, re.sub(r'[^A-Za-z0-9_.-]', '_', comm)[:20])
        if pid in heavy:
            for msg in capture_proc(pid, rel, heavy=True):
                (idx if msg.startswith('map_files/') else C.notes).append(msg)
        else:
            capture_proc(pid, rel, heavy=False)
            if p is not None and p['maps']:
                idx += save_map_files(pid, only_flagged=flagged_keys)
    if idx:
        ev_write('map_files/INDEX.txt', enc('\n'.join(x for x in idx if x) + '\n'))


def act(rec):
    rec['t'] = iso(time.time())
    C.actions.append(rec)
    out('   + %s' % ' '.join('%s=%s' % (k, rec[k]) for k in sorted(rec) if k not in ('t',)))


def ensure_qdir(q):
    if not r_lstat(q):
        mkdirs(q)
    st = r_lstat(q)
    if not st or (st['mode'] & S_IFMT) != S_IFDIR:
        raise RawError('quarantine', errno.ENOTDIR, q)


def genuine_still_ok(pd):
    """TOCTOU guard: the genuine file the plan verified must still be the same inode with the same bytes."""
    g = pd.get('genuine') or {}
    if g.get('replaced') or not g.get('path'):
        return None
    st = r_stat(g['path'])
    if not st or (st['dev'], st['ino']) != (g.get('dev'), g.get('ino')):
        return 'genuine %s is no longer the planned inode' % g['path']
    data = r_read(g['path'], 1 << 25, follow=False)
    if data is None or sha256_bytes(data) != g['sha256']:
        return 'genuine %s changed content since the plan' % g['path']
    return None


def smoke_test():
    """Exec binaries that load libkeyutils.so.1 (raw execve, clean env with I=1) and look for loader errors."""
    res = []
    for path, args in SMOKE:
        if not r_stat(path):
            continue
        rc, o = r_spawn([path] + args, CLEAN_ENV, 60)
        res.append(dict(binary=path, rc=rc, loader_error=(rc == 127 or bool(LOADER_ERR_RE.search(o))), out=o.strip()[:200]))
    return res


def py_cmd(code):
    return "%s -c '%s'" % ('python3 -I -S' if PY3 else 'python -E -s -S', code)


def atomic_symlink(target, link, tag):
    tmp = link.rsplit('/', 1)[0] + '/.libkeyutils.so.1.ebury-new-' + C.ts + tag
    r_symlink(target, tmp)
    r_rename_replace(tmp, link)


def apply_plan(plan):
    replaced = {}
    for pd in plan:
        if pd['refuse'] or not pd['actions']:
            continue
        busy = running_pkg_managers()
        if busy:
            raise RawError('apply', errno.EBUSY, 'package manager/ldconfig started meanwhile (%s); stopped before %s'
                           % (', '.join(busy), pd['dir']))
        prob = genuine_still_ok(pd)
        if prob:
            raise RawError('apply', errno.ESTALE, prob)
        q = pd['qdir']
        ensure_qdir(q)
        tag = flat(pd['dir'])
        restore_genuine = None
        for a in [x for x in pd['actions'] if x['op'] == 'replace_genuine']:
            data = r_read(a['src'], 1 << 25)
            if data is None or sha256_bytes(data) != a['sha256']:
                raise RawError('replace_genuine', errno.EIO, a['src'] + ' changed since the plan')
            dst = pd['dir'] + '/' + a['name']
            tmp = pd['dir'] + '/.' + a['name'] + '.ebury-new-' + C.ts
            r_write_new(tmp, data, a['mode'])
            if r_read(tmp, len(data) + 1, follow=False) != data:
                raise RawError('replace_genuine', errno.EIO, tmp + ' does not read back correctly')
            keep = None
            if r_lstat(dst):
                keep = '%s/%s__%s.replaced-genuine.ino%d' % (q, tag, a['name'], r_lstat(dst)['ino'])
                r_link(dst, keep)            # keep the old inode: never delete
                act(dict(op='preserve_old_genuine', path=dst, kept_as=keep))
                st_old = r_lstat(keep)
                if st_old:
                    C.untrusted_ids.add(dev_mm(st_old['dev']) + (st_old['ino'],))
            r_rename_replace(tmp, dst)
            if r_read(dst, len(data) + 1, follow=False) != data:
                raise RawError('replace_genuine', errno.EIO, dst + ' does not hold the official bytes after the rename')
            replaced[pd['dir']] = a['sha256']
            restore_genuine = (keep, dst) if keep else None
            act(dict(op='replace_genuine', path=dst, sha256=a['sha256'], mode='%o' % a['mode']))
            if keep:
                C.undo.append('# restore the previous (distrusted) %s -- only if the official file breaks logins:\n%s' % (
                    dst, py_cmd('import os; os.link("%s", "%s.undo"); os.rename("%s.undo", "%s")' % (keep, dst, dst, dst))))
        relinked = []
        for a in [x for x in pd['actions'] if x['op'] == 'relink']:
            link = a['path']
            keep = '%s/libkeyutils.so.1.old-symlink.%s' % (q, tag)
            tmp = pd['dir'] + '/.libkeyutils.so.1.ebury-new-' + C.ts
            r_symlink(a['new_target'], tmp)
            preserved = None
            prev = r_readlink(link)
            if r_lstat(link):
                try:
                    r_link(link, keep)
                    preserved = 'hardlink'
                except RawError as e:
                    C.notes.append('could not hard-link the old symlink (%s); moving it instead (microsecond gap)' % e)
                    r_rename_noreplace(link, keep)
                    preserved = 'moved'
            r_rename_replace(tmp, link)
            now = r_readlink(link)
            if now != a['new_target']:
                raise RawError('relink', errno.EIO, '%s now -> %r' % (link, now))
            relinked.append((link, prev))
            act(dict(op='relink', path=link, old=a['old_target'], new=now, old_link_kept=keep, how=preserved))
            C.undo.append('# re-point %s back to %s -- ONLY to restore logins; if that is the .2 file this re-enables the implant:\n# %s'
                          % (link, prev, py_cmd('import os; os.symlink("%s", "%s.undo"); os.rename("%s.undo", "%s")'
                                                % (prev, link, link, link))))
        if relinked and not pd['root'] and not C.args.no_smoke_test:
            sm = smoke_test()
            act(dict(op='smoke_test', dir=pd['dir'], results='; '.join('%s rc=%s%s' % (x['binary'], x['rc'],
                                                                                    ' LOADER-ERROR' if x['loader_error'] else '')
                                                                       for x in sm) or 'no test binary found'))
            failed = [x for x in sm if x['loader_error']]
            if failed:
                if restore_genuine:
                    keep, dst = restore_genuine
                    r_link(keep, dst + '.ebury-restore-' + C.ts)
                    r_rename_replace(dst + '.ebury-restore-' + C.ts, dst)
                    act(dict(op='restore_previous_genuine', path=dst, from_=keep))
                else:
                    for link, prev in relinked:
                        if prev:
                            atomic_symlink(prev, link, '-restore')
                            act(dict(op='restore_previous_link', path=link, target=prev))
                raise RawError('smoke-test', errno.ELIBBAD, 'loader error after the relink (%s): previous state restored for '
                               'logins; the implant was NOT quarantined; investigate the genuine file' %
                               '; '.join('%s: %s' % (x['binary'], x['out'][:80]) for x in failed))
        for a in [x for x in pd['actions'] if x['op'] in ('quarantine', 'quarantine_link')]:
            src = a['path']
            st = r_lstat(src)
            if st is None:
                C.notes.append('%s vanished before quarantine' % src)
                continue
            if a['op'] == 'quarantine' and (st['dev'], st['ino']) != (a['dev'], a['ino']):
                raise RawError('quarantine', errno.ESTALE, '%s is no longer the planned inode' % src)
            dst = '%s/ino%d__%s__%s' % (q, st['ino'], tag, a['name'])
            try:
                how = r_rename_noreplace(src, dst)
            except RawError as e:
                dst = '%s/EBURY-QUARANTINED-%s.%s' % (pd['dir'], a['name'], C.ts)   # same dir: never EXDEV; ldconfig skips non-lib* names
                C.notes.append('rename into %s failed (%s); used in-directory fallback %s' % (q, e, dst))
                how = r_rename_noreplace(src, dst)
            if a['op'] == 'quarantine':
                r_chmod(dst, 0)
                if (r_lstat(dst)['mode'] & 0o7777) != 0:
                    raise RawError('chmod', errno.EIO, dst)
            rec = dict(op=a['op'], path=src, moved_to=dst, how=how, mode='000' if a['op'] == 'quarantine' else 'symlink')
            if a.get('companion'):
                rec['companion'] = True          # 2.0.6: libkeystats/libllz564
            act(rec)
            if a['op'] == 'quarantine':
                C.undo.append('# the %s %s is in %s (mode 000). NEVER move it back.' % (
                    'implant-family companion' if a.get('companion') else 'implant', src, dst))
        # ldconfig race: something may have re-pointed the link at the .2 between the relink and the quarantine
        g = pd.get('genuine') or {}
        links = [l for l, _p in relinked]
        if g.get('name') and not links and r_lstat(pd['dir'] + '/libkeyutils.so.1'):
            links = [pd['dir'] + '/libkeyutils.so.1']
        for link in links:
            want = r_stat(pd['dir'] + '/' + g['name']) if g.get('name') else None
            got = r_stat(link)
            if want is None or got is None or (got['dev'], got['ino']) != (want['dev'], want['ino']):
                C.notes.append('%s no longer resolves to %s after the quarantine (ldconfig race?): re-pointing again' % (link, g.get('name')))
                atomic_symlink(g['name'], link, '-2')
                got = r_stat(link)
                if want is None or got is None or (got['dev'], got['ino']) != (want['dev'], want['ino']):
                    raise RawError('relink', errno.EIO, '%s does not resolve to the genuine %s after a second relink' % (link, g.get('name')))
                act(dict(op='relink_again', path=link, new=g['name']))
        r_fsync_path(pd['dir'])
        r_fsync_path(q)
    return replaced


def write_undo():
    if not C.undo or not C.qmain or not r_lstat(C.qmain):
        return
    body = ('# UNDO notes for ebury_live_cure_v2 %s (%s). rename/symlink/link are not hooked by the implant, so these\n'
            '# python one-liners work even from an infected shell. Run them only on purpose, one at a time.\n\n' % (C.ts, VERSION)
            + '\n\n'.join(C.undo) + '\n')
    try:
        r_write_new(C.qmain + '/UNDO-%s.txt' % C.ts, enc(body), 0o400)
        out('undo notes: %s/UNDO-%s.txt' % (C.qmain, C.ts))
    except RawError as e:
        out('!! could not write the UNDO file: %s' % e)
        out(body)


def find_static_ldconfig():
    for c in ('/sbin/ldconfig.real', '/usr/sbin/ldconfig.real', '/sbin/ldconfig', '/usr/sbin/ldconfig'):
        d = r_read(c, 1 << 23)
        if d and d[:4] == b'\x7fELF':
            info = elf_info(d)
            if info.get('ok') and not info.get('interp'):
                return c
    return None


def run_ldconfig():
    """Only with --run-ldconfig: not needed for the cure (ld.so.cache stores the SONAME-link path), and executing a
    binary an attacker with root could have replaced is a risk of its own."""
    ld = find_static_ldconfig()
    if not ld:
        C.notes.append('no static ldconfig found; ldconfig not run')
        return None
    pkg = package_digest(ld)
    if pkg and pkg.get('digest'):
        got = file_digest(r_read(ld, 1 << 25) or b'', pkg['algo'])
        if got != pkg['digest']:
            C.notes.append('ldconfig %s does not match its package digest: NOT run' % ld)
            return None
    rc, o = r_spawn([ld], CLEAN_ENV, 300)
    act(dict(op='ldconfig', binary=ld, rc=rc))
    if o.strip():
        C.notes.append('ldconfig output: %s' % o.strip()[:500])
    return rc


def files_clean(plan):
    for pd in plan:
        if pd['implants'] or pd['refuse'] or [a for a in pd['actions'] if a['op'] in ('relink', 'quarantine', 'quarantine_link',
                                                                                    'replace_genuine')]:
            return False
        if pd.get('companions'):
            return False          # 2.0.6 (30.11.2026): a libkeystats/libllz564 left in a library directory is NOT CLEAN
        g = pd.get('genuine')
        if g and g.get('verdict') and not g['verdict']['ok']:
            return False
    return True


def kill_candidates(st):
    """Everything that MAY be killed, with its class. Only class 'helper'/'helper-child' is selected automatically."""
    table = st['proc_table']
    ch = children_map(table)
    protect = set([1, 2, C.me] + list(C.ancestors))
    pmap = dict((p['pid'], p) for p in st['procs'])
    audit = C.audit or {}
    cands, seen = [], set()

    def add(pid, cls, auto, sig, why, parent=None):
        s = table.get(pid)
        if not s or pid in seen:
            return
        seen.add(pid)
        kind = s['kind']
        prot = None
        stop = sig == SIGKILL
        if pid in protect:
            prot = 'self/ancestor/pid1'
        elif kind == 'init' and cls in ('helper', 'helper-child') and 'qemu' not in s['comm'] and s['ppid'] != 2:
            # 29.11.2026 (an Ubuntu 24.04 cPanel host): a classified helper, or its implant-mapping worker, hiding in init.scope.
            # Never AUTO; killable only with --allow-init-helper AND its explicit --kill-only token.
            # PID 1 / self / ancestors stay protected above.
            auto = False
            if not getattr(C.args, 'allow_init_helper', False):
                prot = 'protected (init; after review: --allow-init-helper --kill-only %d:%d)' % (pid, s['starttime'])
        elif 'qemu' in s['comm'] or kind in ('vm', 'container', 'container-monitor', 'init'):
            prot = 'protected (%s)' % kind
        elif s['ppid'] == 2:
            prot = 'kernel thread'
        if audit.get('pid') and pid == audit['pid']:
            auto, sig, stop = False, SIGTERM, False
            why += '; it IS the kernel-registered audit daemon (auditctl -s: pid %d, failure %s): never SIGSTOP/SIGKILL' % (
                pid, audit.get('failure'))
            if audit.get('failure') == 2:
                prot = 'registered audit daemon with failure=2 (kernel panics on audit loss): owner decides on auditctl -f 1 first'
        p = pmap.get(pid) or {}
        cands.append(dict(pid=pid, starttime=s['starttime'], token='%d:%d' % (pid, s['starttime']), comm=s['comm'],
                          exe=p.get('exe') or r_readlink('/proc/%d/exe' % pid), unit=s['unit'], start=start_iso(s['starttime']),
                          cls=cls, auto=bool(auto and not prot), signal=sig, stop=bool(stop and not prot), why=why,
                          parent=parent, protected=prot))
    for p in sorted(st['procs'], key=lambda x: x['pid']):
        c = p['helper_class']
        if c == 'helper':
            add(p['pid'], 'helper', True, SIGKILL, p['helper'])
            rel = descendants(p['pid'], ch) | set(x for x, s in table.items() if s['sid'] == p['pid'] and x != p['pid'])
            for k in sorted(rel):
                kp = pmap.get(k)
                envb = r_read('/proc/%d/environ' % k, 1 << 20) or b''
                if (kp and kp['maps']) or HELPER_PRELOAD_MARK in envb:
                    add(k, 'helper-child', True, SIGKILL, 'child/session member of helper %d with implant evidence' % p['pid'], p['pid'])
                else:
                    add(k, 'helper-relative', False, SIGKILL, 'child/session member of helper %d WITHOUT implant evidence' % p['pid'], p['pid'])
        elif c == 'dud':
            add(p['pid'], 'dud', False, SIGTERM, p['helper'] + '; genuine daemon code: SIGTERM only, no children, then restart '
                'its service (check auditctl -s / crond.pid first)')
        elif c in ('unknown-socket', 'look-alike'):
            add(p['pid'], c, False, SIGKILL, p['helper'])
    for r in st.get('residents', []):
        add(r['pid'], 'ssh-' + r['cls'], False, SIGKILL, 'lives in %s for %d s: %s' % (
            r['unit'], r['age_s'], '; '.join(r['markers'] + r['weak']) or 'no shell, no marker'))
        for k, _c in r['children']:
            add(k, 'ssh-resident-child', False, SIGKILL, 'descendant of ssh-unit resident %d' % r['pid'], r['pid'])
    return cands


def select_targets(cands):
    if C.args.kill_only:
        have = dict((c['token'], c) for c in cands)
        bad = [t for t in C.args.kill_only if t not in have]
        if bad:
            return None, ('token(s) %s are not kill candidates on this host now (PID gone or reused, or never a candidate): '
                          'nothing killed' % ', '.join(bad))
        sel = [have[t] for t in C.args.kill_only]
        prot = [c for c in sel if c['protected']]
        if prot:
            return None, 'listed but protected: %s' % '; '.join('%s %s (%s)' % (c['token'], c['comm'], c['protected']) for c in prot)
        return sel, None
    return [c for c in cands if c['auto']], None


def send_sig(t, sig):
    fd = t.get('_fd')
    if fd is not None:
        return r_pidfd_signal(fd, sig), 'pidfd_send_signal'
    cur = read_stat(t['pid'])
    if cur is None or cur['starttime'] != t['starttime']:
        return errno.ESRCH, 'kill (skipped: PID changed)'
    return r_kill(t['pid'], sig), 'kill'


def ioc_socket_inodes(netns_rep):
    socks = parse_unix_sockets(r_read('/proc/net/unix', 1 << 26))
    for _ns, pid in netns_rep.items():
        socks.update(parse_unix_sockets(r_read('/proc/%d/net/unix' % pid, 1 << 26)))
    return socks


def refresh_netns():
    rep = {}
    for n, _, _ in r_listdir('/proc') or []:
        if n.isdigit():
            ns = r_readlink('/proc/%s/ns/net' % n)
            if ns and ns not in rep:
                rep[ns] = int(n)
    return rep


def trigger_sshd():
    """Exec 'sshd -t' as root WITHOUT I= (the implant's respawn condition), only once no implant file is reachable:
    an sshd start is the known respawn path, and the CentOS 7 first-wave helpers were born at sshd start."""
    sshd = C.args.sshd_path
    if not r_stat(sshd):
        return dict(binary=sshd, result='not present')
    env = [x for x in CLEAN_ENV if not x.startswith('I=')]
    rc, o = r_spawn([sshd, '-t'], env, 60)
    return dict(binary=sshd, rc=rc, loader_error=bool(LOADER_ERR_RE.search(o)), out=o.strip()[:200])


def respawn_watch(seconds, trigger, baseline_inodes):
    res = dict(watched_s=seconds, trigger=None, respawned_sockets=[])
    if seconds <= 0:
        return res
    rep = refresh_netns()
    t0, last = time.time(), time.time()
    while time.time() - t0 < seconds:
        if trigger and res['trigger'] is None and time.time() - t0 >= 2:
            res['trigger'] = trigger_sshd()
        if time.time() - last >= 10:
            rep = refresh_netns()
            last = time.time()
        socks = ioc_socket_inodes(rep)
        new = dict((k, v) for k, v in socks.items() if k not in baseline_inodes)
        if new:
            res['respawned_sockets'] = sorted(set(new.values()))
            res['after_s'] = round(time.time() - t0, 1)
            break
        time.sleep(1)
    return res


def kill_helpers(st):
    cands = kill_candidates(st)
    targets, err = select_targets(cands)
    res = dict(candidates=cands, results=[], error=err)
    if err:
        return res
    live = []
    for t in targets:
        cur = read_stat(t['pid'])
        if cur is None or cur['starttime'] != t['starttime']:
            res['results'].append(dict(t, result='gone or PID reused, skipped'))
            continue
        t['_fd'] = r_pidfd_open(t['pid'])
        if t['_fd'] is not None:
            cur2 = read_stat(t['pid'])
            if cur2 is None or cur2['starttime'] != t['starttime']:
                r_close(t['_fd'])
                res['results'].append(dict(t, result='changed while opening pidfd, skipped'))
                continue
        live.append(t)
    stopped = []
    for t in live:
        if t['stop']:
            e, how = send_sig(t, SIGSTOP)
            if not e:
                stopped.append(t)
    need = sum(mem_estimate(t['pid'], (0, 1, 2, 3, 4), C.args.mem_cap_mb << 20) if t['stop'] else (8 << 20) for t in live)
    sp = space_problem(need + (32 << 20))
    if sp and not C.args.allow_incomplete_evidence:
        C.ev_fail.append(sp)
    else:
        idx = []
        for t in live:
            rel = 'prekill/procs/%d-%s' % (t['pid'], re.sub(r'[^A-Za-z0-9_.-]', '_', t['comm'])[:20])
            msgs = capture_proc(t['pid'], rel, heavy=True, mem_cap=(C.args.mem_cap_mb << 20) if t['stop'] else (32 << 20),
                                prios=(0, 1, 2, 3, 4) if t['stop'] else (0, 1))
            for m in msgs:
                if m and m.startswith('cannot open') and t['stop']:
                    C.ev_fail.append(m)
                elif m and not m.startswith('map_files/'):
                    C.notes.append(m)
            idx += [m for m in msgs if m and m.startswith('map_files/')]
        if idx:
            ev_write('prekill/map_files-INDEX.txt', enc('\n'.join(idx) + '\n'))
    if C.ev_fail and not C.args.allow_incomplete_evidence:
        for t in stopped:
            send_sig(t, SIGCONT)
        for t in live:
            if t.get('_fd') is not None:
                r_close(t['_fd'])
        res['error'] = ('evidence capture incomplete (%s); the stopped targets were resumed and NOTHING was killed '
                        '(fix it, or pass --allow-incomplete-evidence)' % '; '.join(C.ev_fail[:3]))
        return res
    for t in live:
        e, how = send_sig(t, t['signal'])
        sname = {SIGKILL: 'SIGKILL', SIGTERM: 'SIGTERM'}.get(t['signal'], str(t['signal']))
        r = dict((k, v) for k, v in t.items() if k != '_fd')
        r['result'] = '%s sent via %s' % (sname, how) if not e else 'error %s' % os.strerror(e)
        res['results'].append(r)
        act(dict(op='kill', pid=t['pid'], comm=t['comm'], signal=sname, how=how, err=e, cls=t['cls']))
    for t in live:
        if t.get('_fd') is not None:
            r_close(t['_fd'])
    deadline = time.time() + (12 if any(t['signal'] == SIGTERM for t in live) else 5)
    while time.time() < deadline:
        alive = [t['pid'] for t in live if (read_stat(t['pid']) or {}).get('starttime') == t['starttime'] and
                 (read_stat(t['pid']) or {}).get('state') not in (None, 'Z', 'X')]
        if not alive:
            break
        time.sleep(0.2)
    res['survivors'] = [t['pid'] for t in live if (read_stat(t['pid']) or {}).get('starttime') == t['starttime'] and
                        (read_stat(t['pid']) or {}).get('state') not in (None, 'Z', 'X')]
    base_inodes = set(ioc_socket_inodes(refresh_netns()))
    res['sockets_left'] = sorted(set(ioc_socket_inodes(refresh_netns()).values()))
    w = respawn_watch(C.args.watch if C.args.watch is not None else 60, C.args.trigger_sshd, base_inodes)
    res.update(w)
    return res


# --------------------------------------------------------------------------------------------
# Advice: units, sessions, VMs, containers
# --------------------------------------------------------------------------------------------
UNIT_HINTS = [
    (r'^auditd\.service$', 'infra', 'auditctl -s (failure mode!) then: service auditd restart   (systemctl refuses to stop auditd)'),
    (r'^crond?\.service$', 'infra', 'systemctl restart {u}   (running jobs are not killed)'),
    (r'^virtlogd\.service$', 'infra', 'systemctl reload virtlogd   (re-exec; never stop it while VMs run)'),
    (r'^libvirtd\.service$', 'infra', 'systemctl restart libvirtd   (running VMs are not affected)'),
    (r'^(gssproxy|rpcbind|fwupd|udisks2|packagekit|sw-engine|wp-toolkit-.*|cpanel_php_fpm|imunify.*)\.service$', 'infra',
     'systemctl restart {u}'),
    (r'^(postfix.*|sendmail)\.service$', 'infra', 'systemctl restart {u}   (queue is kept)'),
    (r'^svmstack-.*\.service$', 'infra', 'systemctl restart {u}   (SolusVM node stack; seconds of API outage)'),
    (r'^sshd?\.service$', 'ssh', 'sshd -t && systemctl restart {u}   (KillMode=process keeps existing sessions, INCLUDING a '
     'backdoor session: read the "ssh-unit residents" list first; keep a fallback session or console)'),
    (r'^cpanel\.service$', 'customer', '/scripts/restartsrv_cpsrvd   (WHM/cPanel/webmail UI reconnects)'),
    (r'^httpd\.service$', 'customer', '/scripts/restartsrv_httpd --stop; /scripts/restartsrv_httpd --start (or --hard): a FULL '
                                      'restart; graceful keeps the infected parent; check that the parent PID changed'),
    (r'^apache2\.service$', 'customer', 'systemctl restart apache2: a FULL restart, not graceful; check the parent PID changed'),
    (r'^(lshttpd|lsws|litespeed)\.service$', 'customer', 'LiteSpeed: unmonitor httpd in chkservd, lswsctrl stop, check no lshttpd/lsphp '
                                                         'is left (raw), lswsctrl start, re-monitor; end leftover detached lsphp'),
    (r'^.*php.*fpm.*\.service$', 'customer', 'systemctl restart {u}   (in-flight PHP requests fail; not reload)'),
    (r'^dovecot\.service$', 'customer', '/scripts/restartsrv_dovecot or systemctl restart dovecot   (IMAP/POP clients reconnect)'),
    (r'^(exim|exim4)\.service$', 'customer', '/scripts/restartsrv_exim or systemctl restart {u}   (senders retry)'),
    (r'^clamd.*\.service$', 'customer', 'systemctl restart {u}   (30-90 s signature load; mail scanning pauses)'),
    (r'^(NetworkManager|systemd-networkd)\.service$', 'network', 'prefer to accept as a residual; if restarted: snapshot '
     '"ip -br a; ip r" first, console open, then /scripts/restartsrv_ipaliases on cPanel and compare'),
    (r'^(openvswitch|openvswitch-switch|ovsdb-server|ovs-vswitchd)\.service$', 'network',
     'window + console: ovs-ofctl dump-flows <br> per bridge, then a flow-preserving "ovs-ctl restart" (or systemctl reload '
     'ovs-vswitchd), compare the flows; guests lose packets for seconds'),
    (r'^dhcpd\.service$', 'network', 'systemctl restart dhcpd   (VM DHCP; leases survive)'),
]
CATEGORY_ORDER = ['infra', 'ssh', 'customer', 'network', 'unknown']


def unit_hint(u):
    if u.endswith('.scope'):
        return 'unknown', 'transient scope: "systemctl stop %s" ends every process in it; check what it is first' % u
    for rx, cat, h in UNIT_HINTS:
        if re.match(rx, u):
            return cat, h.replace('{u}', u)
    return 'unknown', 'systemctl restart %s   (check what it is first)' % u


def advice(st):
    mapped = [p for p in st['procs'] if p['maps']]
    carriers = [p for p in st['procs'] if not p['maps'] and any('keyutils' in x for x in p['ld_env'])]
    units, sessions, vms, containers, users = {}, {}, [], {}, {}
    for p in mapped:
        k, u = p['cg_kind'], p['unit']
        if p['vm'] or 'qemu' in p['comm']:
            vms.append(p)
        elif k == 'service' and not p['helper']:
            units.setdefault(u, []).append(p)
        elif k == 'session':
            sessions.setdefault(u, []).append(p)
        elif k in ('container', 'container-monitor'):
            containers.setdefault(u, []).append(p)
        elif k == 'user-manager':
            users.setdefault(u, []).append(p)
        elif k == 'service' and p['helper']:
            pass
        else:
            units.setdefault(u, []).append(p)
    for p in carriers:
        if p['cg_kind'] in ('container', 'container-monitor'):
            containers.setdefault(p['unit'], []).append(p)
        elif p['cg_kind'] == 'session':
            sessions.setdefault(p['unit'], []).append(p)
    unit_list = []
    for u, ps in units.items():
        cat, hint = unit_hint(u)
        unit_list.append(dict(unit=u, category=cat, command=hint, n=len(ps), comms=sorted(set(x['comm'] for x in ps))))
    unit_list.sort(key=lambda x: (CATEGORY_ORDER.index(x['category']), x['unit']))
    table = st['proc_table']
    flagged = set(p['pid'] for p in mapped)
    sess_list = []
    for s, ps in sorted(sessions.items()):
        members = sorted(pid for pid, t in table.items() if t['unit'] == s)
        mine = set([C.me] + list(C.ancestors))
        unflagged = [pid for pid in members if pid not in flagged and pid not in mine]
        ll = sorted(set(table[x]['comm'] for x in unflagged if is_long_lived(table[x]['comm'])))
        warn = []
        qemu = [x for x in members if 'qemu' in table[x]['comm']]
        if qemu:
            warn.append('DO NOT terminate: contains qemu pid(s) %s (the VM would stop)' % qemu)
        own = any(x in C.ancestors for x in members)
        if own:
            warn.append('this tool is running in it (your own session)')
        if any(table[x]['comm'] in ('screen', 'SCREEN') or table[x]['comm'].startswith('tmux') for x in members):
            warn.append('screen/tmux: ask the owner')
        if any(p['helper'] for p in st['procs'] if p['unit'] == s):
            warn.append('holds a helper/dud (see the KILL PLAN)')
        if ll:
            warn.append('unflagged long-lived members: %s (ask the owner)' % ', '.join(ll))
        safe = not qemu and not ll and not any(table[x]['comm'] in ('screen', 'SCREEN') for x in members)
        sid = s[len('session-'):-len('.scope')]
        sess_list.append(dict(session=s, uids=sorted(set(x['uid'] for x in ps if x['uid'] is not None)),
                              comms=sorted(set(table[x]['comm'] for x in members)), n=len(members), n_flagged=len(ps),
                              first_start=min([x['start'] for x in ps] or ['?']), warnings=warn,
                              command=('loginctl terminate-session %s' % sid) if safe else None))
    return dict(mapped=mapped, carriers=carriers, units=unit_list, sessions=sess_list, vms=vms,
                containers=[dict(name=c, comms=sorted(set(x['comm'] for x in ps)), n=len(ps)) for c, ps in sorted(containers.items())],
                user_managers=[dict(unit=u, n=len(ps)) for u, ps in sorted(users.items())])


# --------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------
def print_files(plan, dirs):
    out('== Library directories with keyutils entries')
    for d in dirs:
        if not d['entries']:
            continue
        pd = [x for x in plan if x['dir'] == d['path']][0]
        out('  %s%s%s  [%s]' % (d['path'], ' (hwcap)' if d['hwcap'] else '', ' (ld.so.conf)' if d['fromconf'] else '',
                                pd['status']))
        for e in d['entries']:
            if e['kind'] == 'symlink':
                out('    %-28s -> %s   (link ctime %s)' % (e['name'], e['target'], e['ctime']))
            else:
                out('    %-28s %-17s %6d B mode %o ino %d ctime %s%s' % (
                    e['name'], e.get('class', '-'), e['size'], e['mode'] & 0o7777, e['ino'], e['ctime'],
                    '  HIDDEN-from-libc' if e.get('hidden_from_libc') else ''))
                if e.get('sha256'):
                    out('        sha256 %s' % e['sha256'])
                for r in e.get('reasons') or []:
                    out('        - %s' % r)
        g = pd.get('genuine')
        if g and g.get('verdict'):
            v = g['verdict']
            out('    genuine %s: %s (trust: %s)' % (g['name'], ('VERIFIED-STRONG' if v['strong'] else 'VERIFIED-WEAK') if v['ok']
                                                   else 'NOT VERIFIED', '+'.join(v.get('trust') or []) or 'none'))
            for x in v['evidence']:
                out('        + %s' % x)
            for x in v['problems']:
                out('        ! %s' % x)
            if v.get('weak'):
                out('        ~ %s' % v['weak'])
        for a in pd['actions']:
            if a['op'] == 'relink':
                out('    PLAN re-point %s: %s -> %s (atomic rename of a new symlink; old link hard-linked into %s)' % (
                    a['path'], a['old_target'], a['new_target'], pd.get('qdir')))
            elif a['op'] == 'quarantine':
                out('    PLAN move %s%s -> %s/ (rename, then chmod 000%s)' % (
                    'companion ' if a.get('companion') else '', a['path'], pd.get('qdir'),
                    '; after the relink/replace of this directory' if a.get('companion') else ''))
            elif a['op'] == 'quarantine_link':
                out('    PLAN move stray link %s (-> %s) into %s/' % (a['path'], a['target'], pd.get('qdir')))
            elif a['op'] == 'replace_genuine':
                out('    PLAN install %s from %s (sha256 %s, mode %o); keep the old inode in %s/' % (
                    a['name'], a['src'], a['sha256'], a['mode'], pd.get('qdir')))
        for n in pd['notes']:
            out('    note: %s' % n)


def print_kill_plan(st):
    cands = kill_candidates(st)
    out('== KILL PLAN (%d candidate(s); a dry run kills nothing)' % len(cands))
    if not cands:
        return cands
    for c in cands:
        out('  %-18s %-19s %-6s %-7s %-14s unit=%-22s start=%s exe=%s%s' % (
            c['token'], c['cls'], 'AUTO' if c['auto'] else 'manual', {SIGKILL: 'KILL', SIGTERM: 'TERM'}.get(c['signal'], c['signal']),
            c['comm'][:14], c['unit'][:22], c['start'], c['exe'], (' parent=%s' % c['parent']) if c['parent'] else ''))
        out('      why: %s%s' % (c['why'], ('  PROTECTED: %s' % c['protected']) if c['protected'] else ''))
    auto = [c['token'] for c in cands if c['auto']]
    sugg = [c['token'] for c in cands if not c['protected'] and (c['auto'] or c['cls'] in (
        'dud', 'look-alike', 'unknown-socket', 'ssh-backdoor-candidate') or (c['unit'] == 'init.scope' and c['cls'] in (
        'helper', 'helper-child')))]          # init.scope helpers are manual, but they are the point of the kill
    out('  without --kill-only, --kill-helpers kills only the AUTO rows: %s' % (','.join(auto) or 'none'))
    out('  suggested explicit set (review EVERY token; helper-relative / ssh-resident rows are deliberately left out):')
    out('      --kill-only %s' % (','.join(sugg) or '-'))
    init_h = [c['token'] for c in cands if c['unit'] == 'init.scope' and c['cls'] in ('helper', 'helper-child') and
              (c['protected'] or '').startswith('protected (init; after review')]
    if init_h:      # 29.11.2026: the dry run cannot take --allow-init-helper, so say exactly what the kill run needs
        out('  init.scope helper(s) %s stay protected unless the kill run has --allow-init-helper; after review, the set '
            'including them:' % ','.join(init_h))
        out('      --kill-helpers --allow-init-helper --kill-only %s' % ','.join(sugg + init_h))
    if C.audit:
        out('  audit daemon: %s' % C.audit.get('raw', '').replace('\n', ' | ')[:200])
    return cands


def print_procs(st, adv):
    helpers = [p for p in st['procs'] if p['helper']]
    out('== Socket owners / helpers (%d)' % len(helpers))
    for p in helpers:
        out('  pid %d %s exe=%s uid=%s start=%s unit=%s  [%s] %s' % (p['pid'], p['comm'], p['exe'], p['uid'], p['start'], p['unit'],
                                                                    p['helper_class'], p['helper']))
        for m in p['maps']:
            out('      maps %s (%s)' % (m['path'], m['why']))
    out('== IOC sockets: %s (network namespaces read: %d)' % (', '.join(st['sockets']) or 'none', st['netns_scanned']))
    print_kill_plan(st)
    if st.get('residents'):
        out('== ssh-unit residents (live in ssh(d).service, not the listener, not pre-auth): %d' % len(st['residents']))
        for r in st['residents']:
            out('  %s pid %d %s %s age %d s children %s  %s' % ('!! BACKDOOR-CANDIDATE' if r['cls'] == 'backdoor-candidate' else
                                                              '   resident', r['pid'], r['comm'], r['cmdline'][:60], r['age_s'],
                                                              r['children'][:6], '; '.join(r['markers'] + r['weak'])))
    out('== Processes that still map the implant or an unverified keyutils library (%d)' % len(adv['mapped']))
    for p in sorted(adv['mapped'], key=lambda x: (x['unit'], x['pid'])):
        out('  %7d ppid %-7d uid %-5s %-16s %-24s start %s exe=%s%s%s' % (
            p['pid'], p['ppid'], p['uid'], p['comm'][:16], p['unit'][:24], p['start'], p['exe'],
            ' OTHER-MNTNS' if p['other_mntns'] else '', ' (own session)' if p['own'] else ''))
        out('          %s' % '; '.join('%s [%s]' % (m['path'], m['why']) for m in p['maps']))
    if adv['units']:
        out('== Units to restart, in this order (the tool restarts nothing)')
        for u in adv['units']:
            out('  [%s] %-36s %3d proc (%s)  ->  %s' % (u['category'], u['unit'], u['n'], ', '.join(u['comms'])[:60], u['command']))
    if adv['sessions']:
        out('== Login sessions holding infected processes')
        for s in adv['sessions']:
            out('  %-22s uids %s since %s: %d members, %d flagged (%s)  -> %s %s' % (
                s['session'], s['uids'], s['first_start'], s['n'], s['n_flagged'], ', '.join(s['comms'])[:70],
                s['command'] or '(no terminate command: see warnings)', ' | '.join(s['warnings'])))
    if adv['user_managers']:
        out('== User managers: %s (they end with the last session of that user)' % ', '.join(u['unit'] for u in adv['user_managers']))
    if adv['vms']:
        out('== VMs whose qemu process maps the implant (%d): a guest reboot does NOT help; it needs a new qemu process' % len(adv['vms']))
        for p in adv['vms']:
            out('  pid %d %s unit=%s start=%s' % (p['pid'], p['vm'] or p['comm'], p['unit'], p['start']))
    if adv['containers']:
        out('== Containers (restart = customer downtime)')
        for c in adv['containers']:
            out('  %s: %d proc (%s)' % (c['name'], c['n'], ', '.join(c['comms'])))
    if adv['carriers']:
        out('== LD_PRELOAD carriers (harmless once the link is genuine; restart them to tidy up) (%d)' % len(adv['carriers']))
        for p in adv['carriers'][:200]:
            out('  pid %d %s unit=%s %s' % (p['pid'], p['comm'], p['unit'], p['ld_env'][:1]))
    if st['ns_unknown']:
        out('== Implant copies visible in other mount namespaces and NOT in any scanned root (add --extra-root)')
        for x in st['ns_unknown']:
            out('  pid %d %s %s: %s dev %s ino %d' % (x['pid'], x['comm'], x['unit'], x['path_in_ns'], x['dev'], x['ino']))
    if st.get('ns_lib'):
        out('== Library directories of other mount namespaces (containers, cages)')
        for x in st['ns_lib']:
            out('  %s pid %d %s %s: %s: %s' % ('!!' if x['severity'] == 'hard' else '  ', x['pid'], x['comm'], x['unit'],
                                             x['path_in_ns'], x['issue']))


def print_iocs(st):
    out('== Other indicators')
    out('  /etc/ld.so.preload: %s' % ('PRESENT: %r' % st['ld_so_preload'][:120] if st['ld_so_preload'] else 'absent'))
    out('  ld.so.cache keyutils .N.M entries (informational): %s' % (', '.join(st['ld_so_cache_bad']) or 'none'))
    out('  /dev/shm/k: %s' % ('PRESENT' if st['dev_shm_k'] else 'absent'))
    ak = st['authorized_keys']
    out('  authorized_keys: %d files, %d keys, root keys without from=: %d, key IOC hits: %s' % (
        ak['files'], ak['keys'], ak['root_keys_without_from'], ak['operator_key_hits'] or 'none'))
    for x in ak['review']:
        out('    review: %s' % x)
    for x in ak.get('warnings') or ():
        out('    warning: %s' % x)
    for x in ak.get('info') or ():
        out('    info: %s' % x)
    sp = st['ssh_persistence']
    for x in sp['hard']:
        out('  !! PERSISTENCE %s' % x)
    for x in sp['review']:
        out('    review: %s' % x)
    for x in sp['info']:
        out('    info: %s' % x)
    if st.get('unexplained'):
        out('  !! UNEXPLAINED marker %s: %s' % (C.args.unexplained_file, st['unexplained']))
    if st.get('manifest'):
        m = st['manifest']
        out('  manifest %s: %d ok, mismatches %s, missing %s%s' % (m['file'], m['ok'], m['bad'] or 'none', m['missing'] or 'none',
                                                                 (' ERROR ' + m['error']) if m.get('error') else ''))
    for r in st.get('verify_maps') or []:
        if not r['result'].startswith('ok'):
            out('  verify-maps pid %d %s: %s' % (r['pid'], r['path'], r['result']))
    s = st['self']
    out('  this process maps the implant: %s; hashing: %s; ancestors %s' % (
        'YES (raw syscalls are used regardless)' if s['maps_implant'] else 'no', s['hashing'], s['ancestors']))


def write_report(rep, path, replace=True):
    """Atomic: write a new file next to the target and rename it over (our own earlier report only)."""
    data = enc(json.dumps(jsafe(rep), indent=1, sort_keys=True))
    tmp = path + '.tmp-' + C.ts + '-%d' % int(time.time() * 1000 % 100000)
    try:
        if replace:
            r_write_new(tmp, data, 0o600)
            r_rename_replace(tmp, path)
        else:
            r_write_new(path, data, 0o400)
        out('report: %s' % path)
        return True
    except RawError as e:
        out('!! could not write report %s: %s' % (path, e))
        return False


def verdict(st, plan, adv, refusals):
    """hard: list of text. soft: list of (baseline_key, text)."""
    hard, soft = [], []
    file_bad = [pd['dir'] for pd in plan if pd['implants'] or
                any(a['op'] in ('relink', 'quarantine', 'quarantine_link', 'replace_genuine') for a in pd['actions'])]
    if file_bad:
        hard.append('implant files or bad links in: ' + ', '.join(file_bad))
    for pd in plan:
        for n in pd.get('companions') or []:
            # 2.0.6 (30.11.2026): a companion on disk is a hard finding (--verify included), quarantine planned or not
            hard.append('implant-family companion library on disk: %s/%s (libkeystats/libllz564)' % (pd['dir'], n))
    for r in refusals:
        hard.append('refusal: ' + r)
    if st['sockets']:
        hard.append('IOC sockets alive: ' + ', '.join(st['sockets']))
    if st['ns_unknown']:
        hard.append('implant reachable inside other mount namespaces')
    for x in st.get('ns_lib') or []:
        if x['severity'] == 'hard':
            hard.append('namespace %s (pid %d): %s %s' % (x['mnt'], x['pid'], x['path_in_ns'], x['issue']))
        else:
            soft.append(('nslib:%s:%s' % (x['path_in_ns'], (x.get('sha256') or '')[:16]),     # stable across container restarts
                         'namespace pid %d %s: %s' % (x['pid'], x['path_in_ns'], x['issue'])))
    ak = st['authorized_keys']
    for h in ak['operator_key_hits']:
        hard.append('%s key in %s: %s' % (h['kind'], h['file'], h['what']))
    for x in ak['review']:
        soft.append(('keys:' + x, 'authorized_keys review: ' + x))
    if st['dev_shm_k']:
        hard.append('/dev/shm/k present')
    for pd in plan:
        g = pd.get('genuine')
        if g and g.get('verdict'):
            if not g['verdict']['ok']:
                hard.append('genuine %s in %s not verified (%s)' % (g['name'], pd['dir'], '; '.join(g['verdict']['problems'])[:200]))
            elif not g['verdict']['strong']:
                soft.append(('genuine-weak:%s:%s' % (pd['dir'], g['sha256'][:16]), 'genuine %s in %s: %s' % (
                    g['name'], pd['dir'], g['verdict'].get('weak'))))
    if st.get('unexplained'):
        hard.append('host is marked UNEXPLAINED by the operator (%s): %s' % (C.args.unexplained_file, st['unexplained']))
    m = st.get('manifest')
    if m and (m['bad'] or m['missing'] or m.get('error')):
        hard.append('manifest %s: mismatches %s, missing %s %s' % (m['file'], m['bad'][:10], m['missing'][:10], m.get('error') or ''))
    for r in st.get('verify_maps') or []:
        if r['result'].startswith('MISMATCH'):
            hard.append('pid %d maps %s: %s' % (r['pid'], r['path'], r['result']))
        elif r['result'].startswith(('UNOWNED', 'DELETED')):
            soft.append(('vmaps:%s' % r['path'], 'pid %d maps %s: %s' % (r['pid'], r['path'], r['result'])))
    sp = st['ssh_persistence']
    for x in sp['hard']:
        hard.append('persistence: ' + x)
    for x in sp['review']:
        soft.append(('ssh:' + x, 'review: ' + x))
    for p in st['procs']:
        if p['helper_class'] in ('look-alike', 'unknown-socket'):
            hard.append('%s pid %d %s (%s)' % (p['helper_class'], p['pid'], p['comm'], p['helper']))
    for r in st.get('residents') or []:
        if r['cls'] == 'backdoor-candidate':
            hard.append('possible backdoor session in %s: pid %d %s (%s)' % (r['unit'], r['pid'], r['comm'], '; '.join(r['markers'])))
        else:
            soft.append(('resident:%d:%d' % (r['pid'], r['starttime']), 'ssh-unit resident pid %d %s age %d s %s' % (
                r['pid'], r['comm'], r['age_s'], '; '.join(r['weak']))))
    for p in adv['mapped']:
        soft.append(('map:%d:%d' % (p['pid'], p['starttime']), 'MAPPED pid=%d comm=%s unit=%s vm=%s why=%s' % (
            p['pid'], p['comm'], p['unit'], p['vm'] or '-', '; '.join(sorted(set(m['why'] for m in p['maps']))))))
    for p in adv['carriers']:
        soft.append(('carrier:%d:%d' % (p['pid'], p['starttime']), 'CARRIER pid=%d comm=%s unit=%s %s' % (
            p['pid'], p['comm'], p['unit'], p['ld_env'][:1])))
    for p in st['procs']:
        if p['hidden']:
            soft.append(('hidden:%d:%d' % (p['pid'], p['starttime']), 'hidden pid %d %s (seen only because this process is infected)'
                         % (p['pid'], p['comm'])))
    return hard, soft


def load_baseline():
    if not C.args.baseline:
        return None, None
    data = r_read(C.args.baseline, 1 << 24)
    if data is None:
        return None, 'baseline %s not readable' % C.args.baseline
    try:
        b = json.loads(txt(data))
    except ValueError as e:
        return None, 'baseline %s is not JSON (%s)' % (C.args.baseline, e)
    if b.get('expires_epoch') and time.time() > b['expires_epoch']:
        return None, 'baseline %s expired on %s: re-review the residuals and write a new one' % (C.args.baseline, b.get('expires'))
    return b, None


def classify_soft(st, soft, base):
    """Split soft findings into (covered by the baseline, new). A process forked from a baselined mapper is covered:
    forks inherit mappings; an exec'd child of an infected parent loads the genuine library after the cure."""
    if base is None:
        return [], soft
    keys = base.get('keys') or {}
    table = st['proc_table']
    covered, new = [], []
    for k, t in soft:
        ok = k in keys
        if not ok and k.startswith('map:'):
            pid = int(k.split(':')[1])
            for a in ancestors_of(pid)[1:]:
                s = table.get(a) or read_stat(a)
                if s and ('map:%d:%d' % (a, s['starttime'])) in keys:
                    ok = True
                    break
        (covered if ok else new).append((k, t))
    return covered, new


def write_baseline(path, st, soft):
    days = C.args.baseline_days
    b = dict(tool=VERSION, host=st['host']['hostname'], created=iso(time.time()), expires=iso(time.time() + days * 86400),
             expires_epoch=int(time.time() + days * 86400), keys=dict(soft))
    return write_report(b, path)


def result_line(kind, parts):
    out('RESULT: %s%s' % (kind, (' (%s)' % '; '.join(parts)) if parts else ''))


def final_result(st, plan, adv, refusals, base, base_err):
    hard, soft = verdict(st, plan, adv, refusals)
    covered, new = classify_soft(st, soft, base)
    if base_err:
        hard.append(base_err)
    for k, t in new:
        out('!! %s' % t)
    for k, t in covered:
        out('   residual (baseline) %s' % t)
    scope = 'scope: no known Ebury file, mapping, helper, socket, key or persistence indicator'
    if hard or new:
        kind, rc = 'SUSPICIOUS', 2
        parts = hard[:12] + [t for _k, t in new[:12]]
        if len(hard) + len(new) > 24:
            parts.append('... %d more' % (len(hard) + len(new) - 24))
    elif covered:
        kind, rc = 'RESIDUAL', 1
        parts = ['%d accepted residual finding(s), baseline %s expires %s' % (len(covered), C.args.baseline, base.get('expires'))]
    else:
        kind, rc, parts = 'clean', 0, [scope]
    return kind, rc, parts, hard, soft, new, covered


# --------------------------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------------------------
def do_whoami():
    load_mounts()
    load_trusted()
    dirs = scan_files()
    ids = implant_ids_from(dirs)
    C.map_trust = prelim_map_trust(dirs)
    genuine_keys = set()
    for d in dirs:
        for e in d['entries']:
            if e.get('class') == 'genuine-candidate' and e.get('sha256') in C.map_trust and e['sha256'] in C.trusted:
                genuine_keys.add(e['mm'] + (e['ino'],))
    chain = ancestors_of(C.me)
    bad = False
    out('== Process chain of this tool (pid %d up to PID 1)' % C.me)
    for pid in chain:
        s = read_stat(pid) or {}
        maps = txt(r_read('/proc/%d/maps' % pid, 1 << 24) or b'')
        flagged, keyu = classify_maps(pid, maps, ids)
        for m in keyu:
            try:
                k = tuple(int(x, 16) for x in m['dev'].split(':')) + (m['ino'],)
            except ValueError:
                k = None
            if k not in genuine_keys and not [f for f in flagged if f['ino'] == m['ino']]:
                flagged.append(dict(m, why='keyutils mapping is not the verified genuine inode'))
        envb = r_read('/proc/%d/environ' % pid, 1 << 20) or b''
        ld = [txt(x) for x in envb.split(b'\0') if x.startswith((b'LD_PRELOAD=', b'LD_AUDIT='))]
        state = 'INFECTED' if flagged else ('LD_PRELOAD' if ld else 'clean')
        if flagged or any('keyutils' in x for x in ld):
            bad = True
        out('  %7d %-14s %-10s keyutils mapped: %s%s' % (pid, s.get('comm', '?'), state,
                                                         ', '.join(sorted(set(m['path'] for m in keyu))) or '-',
                                                         ('  env: ' + ' '.join(ld)) if ld else ''))
        for m in flagged:
            out('          !! %s (%s)' % (m['path'], m['why']))
    if not genuine_keys:
        out('  note: no host genuine file is anchored in the trusted table; pass --expect-sha256 or install %s' % C.args.trusted_file)
    if bad:
        result_line('SUSPICIOUS', ['this session is NOT clean; keep using it only as a fallback'])
    else:
        result_line('clean', ['this session may be used for the rest of the cure'])
    return 2 if bad else 0


def parse_args(argv):
    ap = argparse.ArgumentParser(description='Online cure for the Ebury libkeyutils implant (dry run by default).')
    ap.add_argument('--apply', action='store_true', help='capture evidence, fix the link, quarantine the implant')
    ap.add_argument('--kill-helpers', action='store_true', help='kill helpers once no implant file is reachable (see --kill-only)')
    ap.add_argument('--allow-init-helper', action='store_true', help='allow killing an explicitly listed (--kill-only) helper or helper-child that lives in init.scope '
                         '(never PID 1; needs --kill-only)')
    ap.add_argument('--kill-only', action='append', default=[], metavar='PID:STARTTIME[,...]',
                    help='kill exactly these reviewed candidates from the dry-run KILL PLAN, nothing else')
    ap.add_argument('--verify', action='store_true', help='read-only check (RESULT line, exit 0/1/2)')
    ap.add_argument('--whoami', action='store_true', help='check this process chain only')
    ap.add_argument('--expect-sha256', action='append', default=[], metavar='NAME=HEX',
                    help='sha256 of the official genuine file extracted OFF-HOST, e.g. libkeyutils.so.1.10=81e5...')
    ap.add_argument('--replace-genuine', action='append', default=[], metavar='NAME=FILE:SHA256',
                    help='install a verified official copy as NAME first (old inode is kept and treated as untrusted)')
    ap.add_argument('--genuine', help='choose the genuine file by name when a directory holds several')
    ap.add_argument('--extra-root', action='append', default=[], help='also cure ROOT/<libdirs> (container rootfs)')
    ap.add_argument('--no-cagefs', action='store_true', help='do not include %s automatically' % CAGEFS_SKELETON)
    ap.add_argument('--run-ldconfig', action='store_true', help='run the static ldconfig after the fix (not needed; off by default)')
    ap.add_argument('--no-ldconfig', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--no-smoke-test', action='store_true', help='skip the loader smoke test after the relink')
    ap.add_argument('--qdir', help='evidence/quarantine directory (default /root/ebury-live-cure-<UTC>)')
    ap.add_argument('--report', help='write the JSON report to this file (atomic replace; also written into the qdir)')
    ap.add_argument('--deep', action='store_true', help='ELF-check every executable mapping of every process for libc interposers')
    ap.add_argument('--accept-extra-links', action='store_true', help='accept implant inodes with hard links outside library dirs')
    ap.add_argument('--hunt-links', action='store_true', help='walk the implant\'s filesystem (raw, time-limited) to find its other hard links')
    ap.add_argument('--watch', type=int, default=None, help='seconds to watch every netns for a respawn (kill: default 60; verify: 0)')
    ap.add_argument('--trigger-sshd', action='store_true', help='during the watch, exec "sshd -t" as root without I= (files must be clean)')
    ap.add_argument('--sshd-path', default='/usr/sbin/sshd')
    ap.add_argument('--manifest', help='off-host manifest of "<sha256>  <path>" lines to compare (sshd, PAM, libc, ...)')
    ap.add_argument('--verify-maps', help='PID[,PID]: compare every file these processes map with the host package DB')
    ap.add_argument('--baseline', help='JSON of accepted residual findings (written with --write-baseline)')
    ap.add_argument('--write-baseline', help='write the current soft findings as accepted residuals to this file')
    ap.add_argument('--baseline-days', type=int, default=14)
    ap.add_argument('--trusted-file', default=TRUSTED_FILE)
    ap.add_argument('--unexplained-file', default=UNEXPLAINED_FILE)
    ap.add_argument('--min-free-mb', type=int, default=1024)
    ap.add_argument('--mem-cap-mb', type=int, default=256, help='memory captured per kill target before SIGKILL')
    ap.add_argument('--allow-incomplete-evidence', action='store_true', help='continue although an evidence write failed')
    ap.add_argument('--no-logs', action='store_true', help='do not copy wtmp/btmp/lastlog/auth/secure/audit logs into the evidence')
    ap.add_argument('--no-trampoline', action='store_true', help='use glibc syscall() instead of the private trampoline')
    ap.add_argument('--key-iocs', metavar='FILE',
                    help="site key IOCs: 'PREFIX KIND LABEL' lines (PREFIX 'SHA256:...' or 'AAAA...', KIND attacker|stolen|review) "
                         "and an optional 'since YYYY-MM-DD' line; root-owned, writable only by root "
                         "(default: %s next to the tool, when it exists)" % KEY_IOCS_NAME)
    ap.add_argument('--since', metavar='YYYY-MM-DD',
                    help='date of the first infection on this fleet (overrides the key IOC file\'s since line); '
                         'without one, the "root authorized_keys modified since the first infection" check is skipped')
    a = ap.parse_args(argv)
    if a.key_iocs is not None:
        if not a.key_iocs.strip():
            ap.error('--key-iocs wants a file path')
        a.key_iocs = os.path.abspath(a.key_iocs)
    a.since_epoch = None
    if a.since is not None:
        a.since = a.since.strip()
        a.since_epoch = past_date_epoch(a.since)
        if a.since_epoch is None:
            ap.error('--since wants YYYY-MM-DD, a valid date that is not in the future')
    a.expect = {}
    for x in a.expect_sha256:
        if '=' not in x or not re.match(r'^[0-9a-fA-F]{64}$', x.split('=', 1)[1]):
            ap.error('--expect-sha256 wants NAME=<64 hex>')
        n, h = x.split('=', 1)
        a.expect[n] = h.lower()
    a.replace = {}
    for x in a.replace_genuine:
        m = re.match(r'^([^=]+)=(/[^:]+):([0-9a-fA-F]{64})$', x)
        if not m:
            ap.error('--replace-genuine wants NAME=/abs/file:<64 hex>')
        a.replace[m.group(1)] = (m.group(1), (m.group(2), m.group(3).lower()))
        a.expect.setdefault(m.group(1), m.group(3).lower())
    toks = []
    for x in a.kill_only:
        for t in x.split(','):
            t = t.strip()
            if t:
                if not re.match(r'^\d+:\d+$', t):
                    ap.error('--kill-only wants PID:STARTTIME tokens from the dry-run KILL PLAN')
                toks.append(t)
    a.kill_only = toks
    if a.kill_only and not a.kill_helpers:
        ap.error('--kill-only needs --kill-helpers')
    if a.allow_init_helper and not a.kill_only:
        ap.error('--allow-init-helper needs --kill-only with the reviewed init.scope helper token(s)')
    a.verify_maps = [int(x) for x in (a.verify_maps or '').split(',') if x.strip().isdigit()]
    return a


def tool_sha():
    try:
        return sha256_bytes(r_read(os.path.abspath(__file__), 1 << 24) or b'')
    except Exception:
        return None


def write_manifest():
    """sha256 of every evidence file (re-read now), including the reports; printed so it can be copied off-host."""
    lines = []
    for x in C.evidence:
        d = r_read(C.qmain + '/' + x['file'], 1 << 30, follow=False)
        if d is None:
            lines.append('MISSING  %s' % x['file'])
        elif not C.hashlib_ok and len(d) > (8 << 20):
            lines.append('UNHASHED(%d B, hashlib unsafe)  %s' % (len(d), x['file']))
        else:
            lines.append('%s  %s' % (sha256_bytes(d), x['file']))
    for n, _, _ in sorted(r_listdir(C.qmain) or []):
        if n.startswith(('report-', 'state-before-', 'UNDO-')):
            d = r_read(C.qmain + '/' + n, 1 << 26) or b''
            lines.append('%s  %s' % (sha256_bytes(d), n))
    body = enc('\n'.join(lines) + '\n')
    mpath = C.qmain + '/MANIFEST-%s.sha256' % C.ts
    try:
        r_write_new(mpath, body, 0o400)
        out('MANIFEST %s sha256 %s  <- copy this line off-host (chain of custody)' % (mpath, sha256_bytes(body)))
    except RawError as e:
        out('!! could not write the manifest: %s' % e)


def main(argv=None):
    global K
    args = parse_args(sys.argv[1:] if argv is None else argv)
    C.args = args
    if not platform_ok():
        result_line('SKIPPED', ['only Linux x86_64'])
        return 4
    if K is None:
        K = Kernel(allow_trampoline=not args.no_trampoline)
        problems = K.crosscheck()
        if problems:
            for p in problems:
                out('!! raw syscall self-test: %s' % p)
            result_line('REFUSED', ['raw syscall layer not trustworthy'])
            return 2
    C.me = my_pid()
    if K.sc(NR['geteuid'])[0] != 0:
        result_line('REFUSED', ['must run as root'])
        return 2
    pk = hashlib_pulls_keyutils()
    C.hashlib_ok = pk is False
    if args.whoami:
        C.qmain = args.qdir
        return do_whoami()
    C.key_iocs, kerr = load_key_iocs(args)
    if kerr:
        # 2.0.8: site IOCs the operator provided are never dropped silently
        result_line('REFUSED', [kerr + '; nothing was scanned or changed'])
        return 2
    C.qmain = args.qdir or '/root/ebury-live-cure-' + C.ts
    C.qmain_parent = C.qmain.rstrip('/').rsplit('/', 1)[0] or '/'
    mode = 'VERIFY' if args.verify else ('APPLY' if args.apply else ('KILL-HELPERS' if args.kill_helpers else 'DRY-RUN'))
    st = scan_all()
    h = st['host']
    out('== ebury_live_cure %s  %s  host=%s  %s  kernel %s  up %.1f d  python %s' % (
        VERSION, mode, h['hostname'], h['os'], h['kernel'], h['uptime_days'], h['python']))
    out('   raw syscalls: %s%s; hashing: %s (hashlib pulls libkeyutils: %s)' % (
        K.mode, ('  [' + '; '.join(K.notes) + ']') if K.notes else '', st['hashing'], pk))
    plan, refusals = plan_files(st['dirs'])
    refusals = global_refusals(st, st['procs']) + refusals
    rep = dict(tool='ebury_live_cure', version=VERSION, tool_sha256=tool_sha(), argv=list(sys.argv if argv is None else argv),
               mode=mode, ts=C.ts, host=h, raw_mode=K.mode, raw_notes=K.notes, self=st['self'], dirs=st['dirs'], plan=plan,
               refusals=refusals, key_iocs=C.key_iocs)
    print_files(plan, st['dirs'])
    if refusals:
        out('== REFUSALS (nothing is changed while any of these exists)')
        for r in refusals:
            out('  !! %s' % r)
    base, base_err = load_baseline()
    if args.verify or not (args.apply or args.kill_helpers):
        adv = advice(st)
        print_procs(st, adv)
        print_iocs(st)
        if args.verify and args.watch:
            if files_clean(plan):
                w = respawn_watch(args.watch, args.trigger_sshd, set(ioc_socket_inodes(refresh_netns())))
                rep['watch'] = w
                if w['respawned_sockets']:
                    st['sockets'] = sorted(set(st['sockets']) | set(w['respawned_sockets']))
                    out('!! RESPAWN: IOC socket(s) %s appeared within %s s' % (', '.join(w['respawned_sockets']), w.get('after_s')))
            else:
                out('!! --watch/--trigger-sshd skipped: an implant file is still reachable (sshd -t would load it)')
        vref = [r for r in refusals if not r.startswith('package manager or ldconfig running')] if args.verify else refusals
        if args.verify and len(vref) != len(refusals):
            out('  note: a package manager is running; the package-database lookups were skipped')
        kind, rc, parts, hard, soft, new, covered = final_result(st, plan, adv, vref, base, base_err)
        rep.update(state=dict(procs=st['procs'], sockets=st['sockets'], ns_unknown=st['ns_unknown'], ns_lib=st['ns_lib'],
                              residents=st['residents'], ld_so_preload=st['ld_so_preload'], ld_so_cache_bad=st['ld_so_cache_bad'],
                              authorized_keys=st['authorized_keys'], ssh_persistence=st['ssh_persistence'],
                              unexplained=st['unexplained'], manifest=st.get('manifest'), verify_maps=st.get('verify_maps'),
                              audit=st['audit']),
                   kill_plan=kill_candidates(st),
                   advice=dict(units=adv['units'], sessions=adv['sessions'], containers=adv['containers'],
                               vms=[dict(pid=p['pid'], vm=p['vm'], unit=p['unit'], start=p['start']) for p in adv['vms']]),
                   hard=hard, soft=soft, soft_new=new, residual=covered, result=kind)
        if not args.verify:
            out('== DRY RUN: nothing was changed. %s' % ('Fix the refusals first.' if refusals else
                                                        'Review the KILL PLAN, then run --apply --kill-helpers --kill-only ...'))
            if refusals:
                kind, rc, parts = 'REFUSED', 2, ['%d refusal(s): %s' % (len(refusals), refusals[0][:160])]
        if args.write_baseline:
            write_baseline(args.write_baseline, st, soft)
        result_line(kind, parts)
        if args.report:
            write_report(rep, args.report)
        return rc
    # ---------------- apply / kill ----------------
    if refusals:
        result_line('REFUSED', ['%d refusal(s); nothing was changed' % len(refusals)])
        if args.report:
            write_report(rep, args.report)
        return 2
    if args.kill_helpers and args.kill_only:
        _sel, err = select_targets(kill_candidates(st))
        if err:
            result_line('REFUSED', ['--kill-only: ' + err + '; nothing was changed'])
            return 2
    needs = [pd for pd in plan if pd['actions']]
    rc = 3
    try:
        if args.apply and needs:
            make_qmain()
            sp = space_problem(light_estimate(st, plan))
            if sp:
                result_line('REFUSED', [sp + '; nothing was changed'])
                return 2
            ev_write('state-before-%s.json' % C.ts, enc(json.dumps(jsafe(dict(rep, note='state before any change')), indent=1,
                                                                    sort_keys=True)))
            out('== Evidence capture -> %s' % C.qmain)
            capture_evidence(st, plan)
            if C.ev_fail and not args.allow_incomplete_evidence:
                raise EvidenceIncomplete('; '.join(C.ev_fail[:5]))
            out('== Applying')
            apply_plan(plan)
            if args.run_ldconfig:
                run_ldconfig()
        elif args.apply:
            out('== Nothing to fix on disk')
        st2 = scan_all()
        plan2, ref2 = plan_files(st2['dirs'])
        clean = files_clean(plan2)
        if clean and not C.hashlib_ok:
            C.hashlib_ok = True
        out('== Post-fix file check: %s' % ('CLEAN (no implant file, every libkeyutils.so.1 points at a verified genuine library)'
                                            if clean else 'NOT CLEAN'))
        if not clean:
            print_files(plan2, st2['dirs'])
            for r in ref2:
                out('  !! %s' % r)
        rep['post_fix_files_clean'] = clean
        if args.kill_helpers:
            if not clean:
                out('!! --kill-helpers refused: an implant is still reachable, a killed helper would be respawned')
                rep['kill'] = 'refused: files not clean'
            else:
                make_qmain()
                out('== Killing helpers')
                k = kill_helpers(st2)
                rep['kill'] = k
                if k.get('error'):
                    out('!! KILL STOPPED: %s' % k['error'])
                for r in k['results']:
                    out('  pid %d %s [%s]: %s (%s)' % (r['pid'], r['comm'], r['cls'], r['result'], r['why'][:120]))
                if k.get('survivors'):
                    out('!! still alive after the signal: %s' % k['survivors'])
                if k.get('trigger'):
                    out('  trigger: %s' % k['trigger'])
                if k.get('respawned_sockets'):
                    out('!! RESPAWN: IOC socket(s) %s came back after %s s: unknown persistence, stop and investigate'
                        % (', '.join(k['respawned_sockets']), k.get('after_s')))
                st2 = scan_all()
                plan2, ref2 = plan_files(st2['dirs'])
                if k.get('respawned_sockets'):
                    st2['sockets'] = sorted(set(st2['sockets']) | set(k['respawned_sockets']))
        adv = advice(st2)
        print_procs(st2, adv)
        print_iocs(st2)
        kind, rc, parts, hard, soft, new, covered = final_result(st2, plan2, adv, global_refusals(st2, st2['procs']) + ref2,
                                                                  base, base_err)
        if rep.get('kill') and isinstance(rep['kill'], dict) and rep['kill'].get('error'):
            kind, rc = 'SUSPICIOUS', max(rc, 2)
            parts = ['kill step stopped: ' + rep['kill']['error'][:160]] + parts
        rep.update(actions=C.actions, evidence=C.evidence, notes=C.notes, ev_fail=C.ev_fail,
                   final=dict(procs=st2['procs'], sockets=st2['sockets'], residents=st2['residents'], ns_lib=st2['ns_lib']),
                   advice=dict(units=adv['units'], sessions=adv['sessions'], containers=adv['containers'],
                               vms=[dict(pid=p['pid'], vm=p['vm'], unit=p['unit'], start=p['start']) for p in adv['vms']]),
                   hard=hard, soft=soft, soft_new=new, residual=covered, result=kind)
        for n in C.notes:
            out('  note: %s' % n)
        result_line(kind, parts)
    except EvidenceIncomplete as e:
        out('!! APPLY STOPPED BEFORE ANY CHANGE: evidence incomplete: %s' % e)
        out('!! Free space / fix the cause and re-run (or --allow-incomplete-evidence with the owner\'s consent).')
        rep.update(actions=C.actions, evidence=C.evidence, notes=C.notes, ev_fail=C.ev_fail, error='evidence incomplete: %s' % e)
        result_line('ERROR', ['evidence incomplete, nothing changed'])
        rc = 3
    except Exception as e:
        out('!! APPLY STOPPED: %s' % e)
        out('!! The state may be half-done. Do NOT run ldconfig or package updates. Re-run without --apply to see it;')
        out('!! the UNDO notes list the exact reverse commands.')
        rep.update(actions=C.actions, evidence=C.evidence, notes=C.notes, ev_fail=C.ev_fail, error=str(e))
        result_line('ERROR', ['apply stopped: %s' % str(e)[:160]])
        rc = 3
    if C.qmain and r_lstat(C.qmain):
        write_undo()
        write_report(rep, C.qmain + '/report-%s.json' % C.ts, replace=False)
        write_manifest()
    if args.report:
        write_report(rep, args.report)
    return rc


if __name__ == '__main__':
    sys.exit(main())
