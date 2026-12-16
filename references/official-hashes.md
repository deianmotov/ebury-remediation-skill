# Official genuine-library hashes

The cure tool refuses to re-point `libkeyutils.so.1` unless the genuine library is anchored by a hash the infected host
cannot have forged: `--expect-sha256 NAME=SHA` from a package you fetched and verified on a CLEAN machine, the tool's
built-in upstream table, or `/etc/ebury-check/trusted-sha256` written after an earlier cure. Never take the hash from the
infected host: its rpm/dpkg databases and even the "genuine" file may be forged (CentOS 7 trojan loader).

## How to fetch

**Debian/Ubuntu** (on a clean host with the same release, or an isolated apt dir for another release):
```bash
apt-get download libkeyutils1=<version>          # apt verifies the signed chain
dpkg-deb -x libkeyutils1_*.deb x && sha256sum x/usr/lib/x86_64-linux-gnu/libkeyutils.so.1.*
# other release without touching system sources:
apt-get -o Dir::Etc::sourcelist=/tmp/s.list -o Dir::Etc::sourceparts=- -o Dir::State::Lists=/tmp/lists \
        -o Dir::Cache=/tmp/cache update && apt-get -o ...same... download libkeyutils1=<version>
```

**RPM** (vendor repo or vault, signature checked in a throwaway rpm database):
```bash
D=$(mktemp -d); cd $D
curl -fsS -o p.rpm https://vault.centos.org/7.9.2009/os/x86_64/Packages/keyutils-libs-1.5.8-3.el7.x86_64.rpm
curl -fsS -o key https://vault.centos.org/RPM-GPG-KEY-CentOS-7
rpm --dbpath $D/db --initdb; rpm --dbpath $D/db --import key; rpm --dbpath $D/db -K p.rpm   # must say "digests signatures OK"
rpm2cpio p.rpm | cpio -idm; sha256sum lib64/libkeyutils.so.1.5
```
`scripts/stage-official-c7.sh HOST PORT` does exactly this on the configured clean host and pipes the file to
`/root/ebury-cure/libkeyutils.so.1.5.official` on the target (for `--replace-genuine`).

**Container libraries** (mailcow, LXC rootfs): compare with the official package of the container's own distro
(Debian Packages index, Alpine dl-cdn) and its `/var/lib/dpkg/info/libkeyutils1:amd64.md5sums`. Never execute container
binaries from the host to get a hash (the only exception, an opt-in detector run inside containers you own and believe
clean, is in vm-and-containers.md).

## Known values (verified off-host)

| Distro | Package | Library | sha256 |
|---|---|---|---|
| Ubuntu 22.04 | libkeyutils1 1.6.1-2ubuntu3 | libkeyutils.so.1.9 | `ad20d5fb89df5297073b46373c65bfbb01f33a00b4949894055d29a7fcf00900` |
| Ubuntu 24.04 | libkeyutils1 1.6.3-3build1 | libkeyutils.so.1.10 | `f48214417757f18793ed6e180cc14ee1d6f04252a518fc7270e8ca1d0b4260fe` |
| EL9 / AlmaLinux 9 / CloudLinux 9 | keyutils-libs 1.6.3-1.el9 | libkeyutils.so.1.10 | `81e5c45716b8393b7c8fc7aba62b899537c21ac14f75b1410adbfe18c0230aeb` |
| AlmaLinux 10 | keyutils-libs 1.6.3-5.el10 | libkeyutils.so.1.10 | `e65f468b…` (fetch the full value again before use) |
| AlmaLinux 8 | keyutils-libs 1.5.10-9.el8 | libkeyutils.so.1.6 | `2777d33d48dd4c49fc2a34602034d381dc8a867b6803813a5ad2a8bd954fa75d` |
| CentOS 7 | keyutils-libs 1.5.8-3.el7 | libkeyutils.so.1.5 | `dfe70bd63f57aa3fc805f88ffb04b9440794faacbf7cffd080fc68984d25f3fb` |
| Debian 12 | libkeyutils1 1.6.3-2 | libkeyutils.so.1.10 | `3b2f8f3f07a1f8083f1084c6d61f242071fb6e6938a318dbf968b345507c7b71` |
| Debian 13 | libkeyutils1 1.6.3-6 | libkeyutils.so.1.10 | `e5d5a745…` (fetch again) |
| Alpine 3.24 | keyutils-libs 1.6.3-r4 | libkeyutils.so.1 | `3bf4dbce…` (fetch again) |

**Known bad:** `995096036f10b3beb39dbff9e6361ef50d4afe2d2b2003d02d33991499ff3987` = the trojan loader posing as CentOS 7
`libkeyutils.so.1.5`. Replace it with `--replace-genuine libkeyutils.so.1.5=/root/ebury-cure/libkeyutils.so.1.5.official:dfe70bd6…`.

Values marked "fetch again" were recorded as prefixes only; re-derive the full hash with the procedure above. Package
versions move: check the host's installed version (`rpm -q keyutils-libs` / `dpkg-query -W libkeyutils1` - the version
string is reliable even when the database digests are not) and fetch exactly that version.
