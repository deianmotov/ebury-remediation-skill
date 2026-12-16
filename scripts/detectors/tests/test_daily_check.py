# Tests of the shell wrapper ebury-daily-check (02.12.2026). A copy of the real script runs under /bin/sh (and under
# /bin/dash, the /bin/sh of Debian/Ubuntu, when present) with stub detectors (each prints a canned output and exits with
# a canned rc) and stub logger/curl/timeout/hostname/python commands in a temporary directory, so nothing is logged,
# sent or installed. Covers: no alert.conf = log only and exit
# 1; a configured channel that refuses the alert = exit 1 too (03.12.2026 review); a clean RESULT with rc != 0 alerts; MAPPED lines reach the alert; RESULT: clean-partial and the credential-handling /
# no-package-database NOTE lines are logged without an alert; the python3 -> platform-python -> python chain (never an
# empty interpreter: that gave rc=126 on every detector). Contacts nothing, needs a POSIX sh and Python >= 3.8.
#   python3 -I test_daily_check.py [path/to/ebury-daily-check]
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'ebury-daily-check')
SHELLS = [x for x in ('/bin/sh', '/bin/dash') if os.path.exists(x)]   # dash = /bin/sh on Debian/Ubuntu
SH = SHELLS[0]
DETS = ('ebury_check2', 'ebury_deep', 'ebury_maps', 'implant_maps', 'sockets')
CLEAN = {'ebury_check2': 'RESULT: clean (arch=x86_64 py=3.9 uptime_days=3)', 'ebury_deep': 'RESULT: clean (0 findings)',
         'ebury_maps': 'RESULT: clean (0 unowned executable mappings)', 'implant_maps': 'RESULT: clean (100 processes read)',
         'sockets': ''}
STUB = '''import os, sys
b = os.path.splitext(os.path.abspath(sys.argv[0]))[0]
try:
    sys.stdout.write(open(b + '.out').read())
except IOError:
    pass
try:
    rc = int(open(b + '.rc').read())
except (IOError, ValueError):
    rc = 0
sys.exit(rc)
'''
fails = 0

def sh_script(path, body):
    with open(path, 'w') as f:
        f.write('#!/bin/sh\n' + body + '\n')
    os.chmod(path, 0o755)

def run(outs=None, rcs=None, conf=True, py3='ok', pp='ok', args=(), curl_rc=0):
    t = tempfile.mkdtemp(prefix='ebdc-')
    try:
        lib = os.path.join(t, 'lib'); binp = os.path.join(t, 'bin'); os.mkdir(lib); os.mkdir(binp)
        log = os.path.join(t, 'logger.log'); curl = os.path.join(t, 'curl.log'); interp = os.path.join(t, 'interp.log')
        for d in DETS:
            with open(os.path.join(lib, d + '.py'), 'w') as f: f.write(STUB)
            o = dict(CLEAN, **(outs or {}))[d]
            with open(os.path.join(lib, d + '.out'), 'w') as f: f.write(o + ('\n' if o else ''))
            with open(os.path.join(lib, d + '.rc'), 'w') as f: f.write(str((rcs or {}).get(d, 0)))
        real = sys.executable
        sh_script(os.path.join(binp, 'python3'), 'echo "python3 $*" >> %s; exec %s "$@"' % (interp, real) if py3 == 'ok' else 'exit 1')
        ppath = os.path.join(t, 'platform-python')
        if pp == 'ok': sh_script(ppath, 'echo "platform-python $*" >> %s; exec %s "$@"' % (interp, real))
        elif pp == 'broken': sh_script(ppath, 'exit 1')
        sh_script(os.path.join(binp, 'python'), 'echo "python $*" >> %s; exec %s "$@"' % (interp, real))
        sh_script(os.path.join(binp, 'timeout'), 'shift; exec "$@"')
        sh_script(os.path.join(binp, 'hostname'), 'echo testhost')
        sh_script(os.path.join(binp, 'logger'), 'printf "%%s\\n" "$*" >> %s' % log)
        sh_script(os.path.join(binp, 'curl'), 'for a in "$@"; do printf "%%s\\n" "$a"; done >> %s; exit %d' % (curl, curl_rc))   # 22 = curl -f on an HTTP error
        cpath = os.path.join(t, 'alert.conf')
        if conf:
            with open(cpath, 'w') as f: f.write('ALERT_URL=https://push.example/topic\nALERT_AUTH="Bearer x"\n')
        s = open(SRC).read()
        for old, new in (('CONF=/etc/ebury-check/alert.conf\n', 'CONF=%s\n' % cpath), ('L=/usr/local/lib/ebury-check\n', 'L=%s\n' % lib),
                         ('PP=/usr/libexec/platform-python\n', 'PP=%s\n' % ppath)):
            assert s.count(old) == 1, 'the wrapper no longer has the line %r' % old
            s = s.replace(old, new)
        w = os.path.join(t, 'ebury-daily-check'); open(w, 'w').write(s)
        p = subprocess.Popen([SH, w] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env={'PATH': binp + ':/usr/bin:/bin', 'LC_ALL': 'C'})
        out = p.communicate()[0].decode('utf-8', 'replace')
        rd = lambda f: open(f).read() if os.path.exists(f) else ''
        return dict(rc=p.returncode, out=out, log=rd(log), curl=rd(curl), interp=rd(interp))
    finally:
        shutil.rmtree(t, ignore_errors=True)

def check(name, r, rc=None, log=(), not_log=(), curl=None, curl_has=(), interp=None):
    global fails
    probs = []
    if rc is not None and r['rc'] != rc: probs.append('rc %s, want %s' % (r['rc'], rc))
    probs += ['log lacks %r' % x for x in log if x not in r['log']]
    probs += ['log has %r' % x for x in not_log if x in r['log']]
    if curl is True and not r['curl']: probs.append('no alert sent')
    if curl is False and r['curl']: probs.append('alert sent')
    probs += ['alert lacks %r' % x for x in curl_has if x not in r['curl']]
    if interp is not None:
        runs = [l.split()[0] for l in r['interp'].splitlines() if '.py' in l]
        if len(runs) != 5 or set(runs) != {interp}: probs.append('detectors ran with %s, want 5 x %s' % (runs, interp))
    print('%s  %s' % ('FAIL' if probs else 'PASS', name))
    if probs:
        fails += 1
        print('      ' + '; '.join(probs)); print('      out: %r\n      log: %r\n      curl: %r' % (r['out'][:400], r['log'][:600], r['curl'][:600]))

def cases():
  global fails   # the inline FAIL lines below count too (without this they raised UnboundLocalError)
  r = run(conf=False)
  check('all clean, no alert.conf: summary logged, exit 0', r, rc=0, curl=False, log=['result: ebury_check2:clean ebury_deep:clean ebury_maps:clean implant_maps:clean sockets:none'])
  r = run(conf=False, outs={'ebury_check2': 'HIDDEN FILE /tmp/.x size=1\nRESULT: SUSPICIOUS (arch=x86_64)'})
  check('SUSPICIOUS without alert.conf: log only, exit 1', r, rc=1, curl=False, log=['ALERT (no alert channel configured):  ebury_check2:SUSPICIOUS'])
  # 03.12.2026 review: a configured channel that refuses the alert exited 0 (logger's status): the unit showed as succeeded
  r = run(outs={'ebury_check2': 'HIDDEN FILE /tmp/.x size=1\nRESULT: SUSPICIOUS (arch=x86_64)'}, curl_rc=22)
  check('SUSPICIOUS, alert send fails: logged, exit 1 (failed unit)', r, rc=1, curl=True, log=['alert send FAILED: ebury_check2:SUSPICIOUS'])
  r = run(args=['--test'], curl_rc=7)
  check('--test, send fails: exit 1 (post-cure.sh greps send FAILED)', r, rc=1, log=['alert send FAILED: '])
  r = run(outs={'ebury_check2': 'HIDDEN FILE /tmp/.x size=1\nRESULT: SUSPICIOUS (arch=x86_64)'})
  check('SUSPICIOUS, alert sent: exit 0', r, rc=0, curl=True, not_log=['send FAILED'])
  r = run(rcs={'ebury_deep': 3})
  check('clean RESULT but rc=3 alerts', r, curl=True, curl_has=['[ebury_deep] rc=3', 'testhost: POSSIBLE EBURY'])
  r = run(outs={'ebury_deep': 'Traceback (most recent call last):\nLookupError: unknown error handler'}, rcs={'ebury_deep': 1})
  check('no RESULT (crash) alerts', r, curl=True, curl_has=['[ebury_deep] no result, rc=1'])
  r = run(outs={'implant_maps': 'MAPPED pid=1180 comm=sshd cgroup=/system.slice/sshd.service libs=/usr/lib64/libkeystats.so\nRESULT: MAPPED 1 (90 processes read)'})
  check('MAPPED lines reach the alert', r, curl=True, curl_has=['[implant_maps] RESULT: MAPPED 1', 'MAPPED pid=1180 comm=sshd'])
  r = run(outs={'ebury_deep': '!! keyutils file inside a hwcap/tls directory (the loader prefers it): /usr/lib64/tls/libkeyutils.so.1.8\nRESULT: SUSPICIOUS (1 findings)'})
  check('deep !! lines reach the alert', r, curl=True, curl_has=['!! keyutils file inside a hwcap/tls directory'])
  r = run(outs={'ebury_maps': 'NOTE no package database (rpm -qal): only the memfd, anonymous-ELF and temp-dir checks ran\nRESULT: clean-partial (no package database)'})
  check('clean-partial: no alert, logged', r, rc=0, curl=False, log=['ebury_maps:clean-partial', 'ebury_maps: NOTE no package database (rpm -qal)'])
  r = run(outs={'ebury_maps': 'NOTE credential-handling program replaced by an update but still running, restart it: /usr/sbin/sshd (pid 1180 sshd)\nNOTE upgrade remnant still mapped: /usr/lib64/libz.so.1 (pid 9 x)\nRESULT: clean (0 unowned executable mappings)'})
  check('credential-handling NOTE logged without an alert', r, rc=0, curl=False, log=['ebury_maps: NOTE credential-handling program replaced by an update but still running, restart it: /usr/sbin/sshd'],
        not_log=['upgrade remnant'])
  r = run(outs={'ebury_maps': 'FLAG DELETED executable mapping not owned by any package: /usr/bin/login;6ac3b9c6 (first pid 1237 login; not an rpm upgrade remnant: credential-handling program: needs a verified sha256 in /etc/ebury-check/allow-maps.txt)\nRESULT: SUSPICIOUS (1 unowned executable mappings)'})
  check('ebury_maps FLAG (console login remnant) alerts with the line', r, curl=True, curl_has=['FLAG DELETED executable mapping not owned by any package: /usr/bin/login;6ac3b9c6'])
  r = run(outs={'sockets': '@tmp-AXavD9MZ6M'})
  check('IOC socket alerts', r, curl=True, curl_has=['IOC sockets: @tmp-AXavD9MZ6M'], log=['sockets:@tmp-AXavD9MZ6M'])
  r = run(outs={'ebury_deep': 'RESULT: SKIPPED arch aarch64'})
  check('SKIPPED does not alert', r, rc=0, curl=False)
  r = run(args=['--test'])
  check('--test sends a test message', r, curl=True, curl_has=['testhost: TEST, not an alert', 'Priority: default'])
  r = run(args=['--test'], outs={'ebury_check2': 'HIDDEN FILE /tmp/.x size=1\nRESULT: SUSPICIOUS (arch=x86_64)'})
  check('--test with a finding: the real alert, urgent, not labelled TEST (03.12)', r, curl=True,
        curl_has=['testhost: POSSIBLE EBURY (during --test)', 'Priority: urgent', '[ebury_check2] RESULT: SUSPICIOUS'])
  if 'TEST, not an alert' in r['curl'] or 'Priority: default' in r['curl']:
      print('FAIL  --test with a finding still carries the TEST label or the default priority'); fails += 1
  r = run(outs={'ebury_deep': 'WALK dirs=40000 hidden=0\nINFO WALK truncated at /home/u512/public_html after 40000 dirs (budget 40000): the raw-vs-libc walk did not cover the rest of that root\nRESULT: clean-partial (0 findings; walk truncated)'})
  check('ebury_deep walk truncated: clean-partial, no alert, INFO logged (03.12)', r, rc=0, curl=False,
        log=['ebury_deep:clean-partial', 'ebury_deep: INFO WALK truncated at /home/u512/public_html'])
  r = run(py3='ok', pp='ok')
  check('python3 works: detectors run with python3 -I', r, rc=0, interp='python3')
  r = run(py3='broken', pp='ok')
  check('python3 broken: platform-python -I (EL8)', r, rc=0, interp='platform-python')
  r = run(py3='broken', pp='missing')
  check('python3 and platform-python missing: python -E -s (CentOS 7)', r, rc=0, interp='python')
  r = run(py3='broken', pp='broken')
  check('platform-python present but broken: python -E -s', r, rc=0, interp='python')
  if '-E -s' not in run(py3='broken', pp='missing')['interp']:
      print('FAIL  python fallback without -E -s'); fails += 1
  else:
      print('PASS  python fallback keeps -E -s')
for SH in SHELLS:
    print('--- %s' % SH)
    cases()
p = subprocess.Popen([SH, '-n', SRC], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
o = p.communicate()[0]
print('%s  sh -n ebury-daily-check' % ('PASS' if p.returncode == 0 else 'FAIL %r' % o))
if p.returncode: fails += 1

print('\n%d failure(s)' % fails); sys.exit(1 if fails else 0)
