#!/bin/bash
# stage-official-c7.sh <host> <port>
# Download CentOS 7 keyutils-libs-1.5.8-3.el7 from vault.centos.org on CLEAN_HOST, check its signature in a throwaway rpm
# database, extract libkeyutils.so.1.5 and pipe it to <host>:/root/ebury-cure/libkeyutils.so.1.5.official
# (for --replace-genuine). Nothing is installed anywhere.
set -u
. "$(dirname "$0")/ebury-common.sh"
[ -n "$CLEAN_HOST" ] || { echo "STOP: CLEAN_HOST is not set in $EBURY_CONF"; exit 1; }
WANT=dfe70bd63f57aa3fc805f88ffb04b9440794faacbf7cffd080fc68984d25f3fb
T=$(mktemp "${TMPDIR:-/tmp}/official.XXXXXX")
ssh $K root@$CLEAN_HOST 'bash -s' > "$T" <<'R'
set -e; D=$(mktemp -d); cd $D; N=keyutils-libs-1.5.8-3.el7.x86_64.rpm
curl -fsS -m 60 -o $N https://vault.centos.org/7.9.2009/os/x86_64/Packages/$N; curl -fsS -m 30 -o k7 https://vault.centos.org/RPM-GPG-KEY-CentOS-7
mkdir db; rpm --dbpath $D/db --initdb; rpm --dbpath $D/db --import k7; rpm --dbpath $D/db -K $N >&2
mkdir x; (cd x; rpm2cpio ../$N | cpio -idm --quiet 2>/dev/null); cat x/lib64/libkeyutils.so.1.5; cd /; rm -rf "$D"
R
SHA=$( (shasum -a 256 "$T" 2>/dev/null || sha256sum "$T") | cut -d' ' -f1)
echo "local copy: $SHA"
[ "$SHA" = "$WANT" ] || { echo "STOP: unexpected hash (want $WANT)"; mv "$T" "$T.bad"; exit 1; }
ssh $K -p $2 root@$1 'umask 022; mkdir -p -m 700 /root/ebury-cure; cat > /root/ebury-cure/libkeyutils.so.1.5.official.new && chmod 0755 /root/ebury-cure/libkeyutils.so.1.5.official.new && mv /root/ebury-cure/libkeyutils.so.1.5.official.new /root/ebury-cure/libkeyutils.so.1.5.official; sha256sum /root/ebury-cure/libkeyutils.so.1.5.official; echo "host .1.5 now: $(sha256sum /usr/lib64/libkeyutils.so.1.5 | cut -c1-16) (995096... = the trojan loader)"' < "$T"
mv "$T" "$T.sent"   # the official library (not malware); remove it yourself when done
