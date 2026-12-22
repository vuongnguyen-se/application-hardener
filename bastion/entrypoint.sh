#!/bin/sh
# Aegis bastion entrypoint (P4-03). Runs under tini as PID 1.
# Order: host key -> authorized_keys -> syslogd -> log tail -> fail2ban -> sshd.
set -eu
umask 022

log() { printf '[entrypoint] %s\n' "$*"; }

HOSTKEY=/etc/ssh/keys/ssh_host_ed25519_key
KEYS_SRC=/opt/aegis/authorized_keys
KEYS_DST=/etc/ssh/authorized_keys/ops
AUTH_LOG=/var/log/auth.log
BANACTION_FILE=/var/lib/fail2ban/banaction

# 1. Host key: created once into the bastion-hostkeys volume, so the
#    fingerprint survives rebuilds and `ssh` never warns about a changed host.
if [ ! -s "$HOSTKEY" ]; then
    log 'generating ed25519 host key (first start)'
    ssh-keygen -q -t ed25519 -N '' -C aegis-bastion -f "$HOSTKEY"
fi
chmod 600 "$HOSTKEY"
log "host key: $(ssh-keygen -lf "$HOSTKEY.pub")"

# 2. authorized_keys: the bind mount from Windows is world-writable, which
#    StrictModes rejects. Copy it to a root-owned 0644 file and strip any CR.
if [ -d "$KEYS_SRC" ]; then
    log "ERROR: pki/out/authorized_keys is a directory on the host (Docker created it because the file was missing). Remove it, then run: .\\aegis.ps1 keys (or make keys)"
    exit 1
fi
if [ ! -s "$KEYS_SRC" ] || ! grep -q '^ssh-ed25519 ' "$KEYS_SRC"; then
    log "ERROR: $KEYS_SRC missing, empty or without an ssh-ed25519 key. Run: .\\aegis.ps1 keys (or make keys)"
    exit 1
fi
tr -d '\r' < "$KEYS_SRC" > "$KEYS_DST"
chown root:root "$KEYS_DST"
chmod 644 "$KEYS_DST"

# 3. Logging: busybox syslogd writes auth events to the bastion-logs volume
#    (read by fail2ban and, later, Promtail). Rotate at 1 MiB, keep 1 old file.
mkdir -p /var/log
touch "$AUTH_LOG"
chmod 640 "$AUTH_LOG"
# -S: short lines (no hostname, no "auth.info"); fail2ban's sshd filter
#     does not match the default busybox format.
syslogd -n -S -O "$AUTH_LOG" -s 1024 -b 1 &

# 4. Mirror the log to stdout so `docker compose logs bastion` shows it.
tail -n 0 -F "$AUTH_LOG" 2>/dev/null &

# 5. Egress lock: the bastion may talk to its own networks (app-net, mgmt-net)
#    and answer connections, nothing else. mgmt-net cannot be `internal`
#    (Docker does not publish ports from internal networks), so the "no
#    internet" rule is enforced here. ops is not root and cannot change it.
if iptables -w -L -n >/dev/null 2>&1; then
    iptables -w -F OUTPUT
    iptables -w -A OUTPUT -o lo -j ACCEPT
    iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # The default gateway is the Docker host: block it before allowing its subnet.
    for gw in $(ip -4 route show default | awk '{print $3}'); do
        iptables -w -A OUTPUT -d "$gw" -j REJECT
    done
    for net in $(ip -4 route show scope link | awk '{print $1}'); do
        iptables -w -A OUTPUT -d "$net" -j ACCEPT
    done
    iptables -w -A OUTPUT -j REJECT
    log 'egress: own networks only (internet and Docker host blocked)'
else
    log 'WARNING: iptables unusable here; egress is NOT restricted'
fi

# 6. fail2ban. Use iptables when this kernel allows it, else the aegis-log
#    fallback that only records bans (see action.d/aegis-log.conf).
banaction="${FAIL2BAN_BANACTION:-iptables-multiport}"
if [ "$banaction" != 'aegis-log' ] && ! iptables -w -L -n >/dev/null 2>&1; then
    log "WARNING: iptables unusable here; falling back from $banaction to aegis-log"
    banaction=aegis-log
fi
mkdir -p /var/lib/fail2ban /run/fail2ban
printf '[DEFAULT]\nbanaction = %s\n' "$banaction" > /etc/fail2ban/jail.d/zz-aegis-banaction.local
printf '%s\n' "$banaction" > "$BANACTION_FILE"
log "fail2ban banaction: $banaction"
fail2ban-client -x start >/dev/null

# 7. sshd in the foreground (not exec'd, so the trap can stop fail2ban).
#    No -e: sshd must log through syslog, which is what fail2ban reads.
/usr/sbin/sshd -D &
sshd_pid=$!

shutdown() {
    log 'stopping'
    fail2ban-client stop >/dev/null 2>&1 || true
    kill -TERM "$sshd_pid" 2>/dev/null || true
}
trap shutdown TERM INT

log 'bastion ready'
wait "$sshd_pid" || true
# wait returns early when a trapped signal arrives; wait again for sshd to exit.
wait "$sshd_pid" 2>/dev/null || true
