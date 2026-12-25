# syntax=docker/dockerfile:1
# Aegis bastion (phase 4): hardened OpenSSH + fail2ban, the only SSH entry point.
FROM alpine:3.24

# Fail the build if any command in a pipe fails (hadolint DL4006).
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# apk upgrade: also patch packages that come with the base image (busybox, musl,
# libssl), not only the ones installed here.
RUN apk upgrade --no-cache \
    && apk add --no-cache openssh-server openssh-keygen fail2ban iptables tini \
    # Alpine's package enables its own sshd jail on /var/log/messages; ours replaces it.
    && rm -f /etc/fail2ban/jail.d/alpine-ssh.conf \
    # ops: UID 1000, no usable password. '*' (not '!'): without PAM, Alpine's sshd
    # treats a '!'-locked account as locked and refuses even key logins.
    && adduser -D -s /bin/sh -u 1000 ops \
    && echo 'ops:*' | chpasswd -e \
    && mkdir -p /etc/ssh/keys /etc/ssh/authorized_keys /opt/aegis \
    && chmod 700 /etc/ssh/keys

COPY sshd_config /etc/ssh/sshd_config
COPY jail.local /etc/fail2ban/jail.local
COPY action.d/aegis-log.conf /etc/fail2ban/action.d/aegis-log.conf
COPY --chmod=755 entrypoint.sh /entrypoint.sh

EXPOSE 22

# Healthy only when both controls work: sshd answers with its banner (not just
# an open port) AND fail2ban's sshd jail is running. Without the jail, brute
# force is no longer banned, so the bastion must not report healthy.
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=3 \
    CMD sh -c 'echo | nc -w 3 127.0.0.1 22 | grep -q "^SSH-2.0" && fail2ban-client status sshd >/dev/null 2>&1'

ENTRYPOINT ["/sbin/tini", "--", "/entrypoint.sh"]
