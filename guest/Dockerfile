# Guest root filesystem for Fuuin sandbox mode (Alpine, aarch64/x86_64 alike).
# Pinned by tag AND digest (multi-arch index digest) for reproducibility.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# shadow supplies useradd/chpasswd for the runner; busybox applets are kept too.
# agetty + util-linux-login give `agetty --autologin` and `login -f`.
RUN apk add --no-cache \
      agetty=2.42.3-r1 \
      bash=5.3.9-r1 \
      binutils=2.45.1-r1 \
      ca-certificates=20261020-r0 \
      coreutils=9.11-r0 \
      curl=8.23.0-r0 \
      file=5.47-r2 \
      inotify-tools=4.23.9.0-r0 \
      iproute2=7.0.0-r0 \
      lsof=4.99.6-r0 \
      ltrace=0.7.3-r6 \
      procps-ng=4.0.6-r0 \
      python3=3.14.10-r1 \
      shadow=4.18.0-r1 \
      strace=6.19-r1 \
      tcpdump=4.99.6-r1 \
      tzdata=2026f-r0 \
      util-linux=2.42.3-r1 \
      util-linux-login=2.42.3-r1

COPY hide-tools.sh /tmp/hide-tools.sh
COPY init/init /sbin/fuuin-init
COPY init/banner /etc/motd
COPY init/profile-devtools.sh /etc/profile.d/devtools.sh

RUN set -eu; \
    sh /tmp/hide-tools.sh; rm -f /tmp/hide-tools.sh; \
    # PID 1: replace busybox's /sbin/init and also provide /init
    chmod 0755 /sbin/fuuin-init; \
    ln -sf /sbin/fuuin-init /sbin/init; ln -sf /sbin/fuuin-init /init; \
    # bash as login shell for root; root account locked (no password, "!")
    sed -i 's#^root:[^:]*:\(.*\):/bin/ash$#root:x:\1:/bin/bash#; s#^root:\(.*\):/bin/sh$#root:\1:/bin/bash#' /etc/passwd; \
    sed -i 's#^root:[^:]*:#root:!:#' /etc/shadow; \
    # useradd default shell for runner-created console user
    sed -i 's#^SHELL=.*#SHELL=/bin/bash#' /etc/default/useradd 2>/dev/null || true; \
    mkdir -p /sample /etc/fuuin /var/log /run /mnt; \
    printf '/dev/vda / ext4 rw,relatime 0 1\n' > /etc/fstab; \
    chmod 0644 /etc/profile.d/devtools.sh /etc/motd
