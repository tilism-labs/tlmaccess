# An Ubuntu 24.04 server under systemd for `tlmaccess host add`, with what such a server has before the install: sudo, and an
# account that uses it without a password (the same account, password field and root-owned .ssh directory as the hostadd stage of
# sysvinit.Dockerfile). The base, the snapshot and the package versions are those of e2e/images/ubuntu-24.04.Dockerfile, which
# also says why each package is there. Ubuntu 24.04 has no sysvinit-core, so this server runs systemd.
FROM ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
RUN set -eu; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    echo "deb http://archive.ubuntu.com/ubuntu noble main" > /etc/apt/sources.list; \
    apt-get update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null; \
    for s in "" -updates -security; do echo "deb https://snapshot.ubuntu.com/ubuntu/20261115T000000Z noble${s} main"; done > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv \
        openssh-server=1:9.6p1-3ubuntu13.20 openssh-client=1:9.6p1-3ubuntu13.20 \
        libpam-systemd dbus=1.14.10-4ubuntu4.1 sudo=1.9.15p5-3ubuntu5.24.04.4 >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --create-home --shell /bin/sh --password '*' deploy; \
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/deploy; \
    chmod 0440 /etc/sudoers.d/deploy; \
    mkdir /home/deploy/.ssh; \
    echo 'LogLevel VERBOSE' >/etc/ssh/sshd_config.d/00-e2e-loglevel.conf
CMD ["/sbin/init"]
