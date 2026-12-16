# ebury-remediation operator config. Copy to ~/.config/ebury-remediation/config.sh (mode 600), or point EBURY_CONF at
# another file. Sourced with bash by scripts/ebury-common.sh, i.e. by gen-dry, node-dry, gen-apply, gen-finish,
# post-cure, r9-check, sweep, deploy-detectors, key-swap, entry-window and stage-official-c7. check-host.sh and the
# offline tests do not read it. No secrets belong here: only names, addresses and key PATHS.
# Every value ships EMPTY on purpose: a driver that needs one STOPs until you fill it in. The addresses in the comments
# are documentation examples (RFC 5737), not defaults.

# --- access and helper hosts ----------------------------------------------------------------------------------------
SSH_KEY=""              # private key that logs in as root on the hosts; empty = ~/.ssh/id_ed25519. Never type a password
                        # into a suspected host: the implant records it.
OPERATOR_IP=""          # e.g. 203.0.113.10: the address the hosts see you from. gen-dry.sh puts it into cPHulk's
                        # whitelist with ALLOWLIST=1 and shows its CSF allow/ignore entries; empty = both skipped.
CLEAN_HOST=""           # e.g. 198.51.100.20: a CLEAN host (never touched by the incident) with curl and rpm/apt, to fetch
                        # and signature-check official packages. stage-official-c7.sh STOPs while it is empty.
EVIDENCE_HOST=""        # e.g. 198.51.100.30: isolated analysis host (no outbound traffic) with /srv/evidence and
                        # /srv/samples, root login by SSH_KEY; samples are chgrp'd to group 'analyst' when it exists.
                        # post-cure.sh STOPs while it is empty.
SAMPLE_A=""             # optional: file names in /srv/samples on the evidence host; post-cure.sh compares every new
SAMPLE_C=""             # sample with them byte by byte (e.g. an Ebury 1.8.4a 64600 B and a 1.8.3 63368 B sample)

# --- optional overrides (defaults shown) -----------------------------------------------------------------------------
# EBURY_LOGDIR=$HOME/ebury-cure-runs   # run logs, created mode 700; keep them out of iCloud/Dropbox-synced folders
# EBURY_CMDIR=${TMPDIR:-/tmp}          # ssh ControlMaster sockets (keep the path short: sockets have a length limit)
# TOOL=<skill>/scripts/ebury_live_cure_v2.py   # the cure tool the drivers copy to /root/ebury-cure/
# DETECTORS=<skill>/scripts/detectors          # the detector set post-cure.sh / deploy-detectors.sh install

# --- site IOCs: this incident's values. gen-dry.sh / node-dry.sh write them to /root/ebury-cure/key-iocs (root-only)
# next to the tool; r9-check.sh and entry-window.sh match the same list. The tool has only the incident-independent
# attacker keys built in.
# STOLEN_KEY_FPS: one "PREFIX KIND LABEL" entry per key.
#   PREFIX  SHA256: plus at least 4 fingerprint characters (ssh-keygen -lf KEY.pub), or a key-body fragment that starts
#           with AAAA and is specific to one key (12+ characters, not just the key-type header)
#   KIND    attacker = a key the attacker planted (hard finding everywhere)
#           stolen   = your own key that was on an infected host or in an infected ssh-agent (hard finding unless the
#                      authorized_keys line restricts it with from=; a from= key is still stolen: rotate it)
#           review   = an unknown key you found (always a review item)
#   LABEL   free text, may be empty
# A malformed entry stops the drivers; it is never skipped silently. An EMPTY array stops gen-dry.sh, node-dry.sh and
# r9-check.sh too (only the built-in attacker keys would be matched): fill it in, or set NO_SITE_IOCS=1 below.
# A key-body fragment that is only the type/exponent/length header of a key (e.g. the first 30 characters of any
# RSA-2048 key) is refused; take it at least 6 characters past that header, or use the SHA256 fingerprint.
STOLEN_KEY_FPS=(
#  "SHA256:AbCd1234 stolen old admin key, was loaded in ssh-agents on infected hosts"
#  "SHA256:EfGh5678 review unknown root key found on one web host"
)
FIRST_INFECTION=""      # YYYY-MM-DD: the earliest infection on this fleet (earliest implant or companion ctime). The tool
                        # flags root key files changed since then; r9-check.sh lists cron/at/rc changed since then
                        # (SINCE=YYYY-MM-DD overrides it for one run). Empty = gen-dry.sh/node-dry.sh STOP (unless
                        # NO_SITE_IOCS=1; then the tool skips that check and says so); r9 lists without a date filter.
# NO_SITE_IOCS=1        # only when this fleet really has no stolen keys / no known first infection date: the drivers then
                        # run with the built-in attacker keys only (an explicit choice, never the default)
ATTACKER_IPS=""         # space separated addresses the attacker logged in from (entry-window.sh; a trailing dot = a
                        # prefix). Add the sources of every unexplained 'Accepted password for root'.

# --- daily check alert channel --------------------------------------------------------------------------------------
# ALERT_CONF_SRC=$HOME/.config/ebury-remediation/alert.conf   # optional: a local alert.conf (mode 600) with
                        # ALERT_URL=https://... and optional ALERT_AUTH=...: a PRIVATE channel (an authenticated push
                        # topic, mail or Slack hook), never a public topic. post-cure.sh installs it as
                        # /etc/ebury-check/alert.conf on a host that has none, so no token is typed on the host.

# --- per-run settings: give them on the command line (VAR=value bash scripts/...), not here --------------------------
#   APPLY=1                 deploy-detectors.sh, key-swap.sh: change the hosts (default: dry run)
#   ALLOWLIST=1             gen-dry.sh: whitelist OPERATOR_IP in cPHulk
#   FORCE_SSHD=1, VFLAGS=--deep   gen-finish.sh (VFLAGS also post-cure.sh): CentOS 7 / older generations
#   ENABLE_TIMER=1, ALLOW_LOG_ONLY=1, WRITE_BASELINE=1   post-cure.sh: daily timer, log-only timer, 14-day baseline
#   SINCE=YYYY-MM-DD, R9_SCRIPT=/path   r9-check.sh: date window, one unattributed root script to describe
#   RUN_SERVICE=1, SKIP_TESTS=1         deploy-detectors.sh
#   NEW_KEY, STOLEN_KEY, LOGIN_KEY, SSH_EXTRA, REVOKE=1, RESTORE, CT, CT_IP, CT_UTS, CT_USER, CT_PORT, CT_JUMP,
#   CT_NO_LOGIN             key-swap.sh (see its header)
#   PREWARM_ONLY=1, CONTINUE_ON_WARN=1, MARGIN_MB, PREFAULT_MB, PREFAULT_TIMEOUT   vmcycle.sh (on the node, --setenv)
#   DNS_ZONE                rs-templates/rs-c7-cpanel-dns.sh
