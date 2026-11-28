# Guest helper (sysmond): static musl binary, built for the image platform.
# build-rootfs.sh passes --platform linux/arm64 or linux/amd64; on an arm64 Mac the
# amd64 build runs under Docker emulation and takes much longer.
# The image already ships musl-dev (checked), so no apk step.
FROM rust:1.100-alpine3.22@sha256:f8ddfd4b265d9a9e7fd7c36821af4a55771aee2ac3894294687a66c709319be9 AS helper
COPY helper /helper
WORKDIR /helper
ENV RUSTFLAGS="-C panic=abort --remap-path-prefix=/helper=helper --remap-path-prefix=/usr/local/cargo=cargo -C strip=symbols"
RUN cargo build --release --locked

# Guest root filesystem for Fuuin sandbox mode (Alpine, aarch64/x86_64 alike).
# Both stages are pinned by tag AND digest (multi-arch index digest) for reproducibility.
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
      python3=3.14.10-r2 \
      shadow=4.20.4-r0 \
      strace=6.19-r1 \
      tcpdump=4.99.6-r1 \
      tzdata=2026f-r0 \
      util-linux=2.42.3-r1 \
      util-linux-login=2.42.3-r1

COPY --from=helper --chmod=0755 /helper/target/release/sysmond /usr/sbin/sysmond
COPY hide-tools.sh /tmp/hide-tools.sh
COPY init/init /tmp/init
COPY init/banner /etc/motd
COPY init/profile-devtools.sh /etc/profile.d/devtools.sh

RUN set -eu; \
    sh /tmp/hide-tools.sh; rm -f /tmp/hide-tools.sh; \
    # PID 1: replace busybox's /sbin/init and also provide /init
    rm -f /sbin/init; cp /tmp/init /sbin/init; rm -f /tmp/init; \
    chmod 0755 /sbin/init; ln -sf /sbin/init /init; \
    # bash as login shell for root; root account locked (no password, "!")
    sed -i 's#^root:[^:]*:\(.*\):/bin/ash$#root:x:\1:/bin/bash#; s#^root:\(.*\):/bin/sh$#root:\1:/bin/bash#' /etc/passwd; \
    sed -i 's#^root:[^:]*:#root:!:#' /etc/shadow; \
    # useradd default shell for runner-created console user
    mkdir -p /etc/default; printf 'SHELL=/bin/bash\n' > /etc/default/useradd; \
    mkdir -p /sample /var/log /run /mnt; \
    printf '/dev/vda / ext4 rw,relatime 0 1\n' > /etc/fstab; \
    chmod 0644 /etc/profile.d/devtools.sh /etc/motd; \
    # /tmp is a plain directory on the root fs (not tmpfs): 1777 root:root, empty
    find /tmp -mindepth 1 -delete; chown 0:0 /tmp; chmod 1777 /tmp
