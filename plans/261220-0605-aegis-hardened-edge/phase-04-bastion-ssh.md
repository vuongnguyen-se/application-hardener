---
title: "Phase 4: Bastion & SSH Hardening"
status: in-progress
---

# Phase 4: Bastion & SSH Hardening

**Owner**: Dev A - **Estimate**: 5h - **Depends on**: phase 1 - **Blocks**: phases 6, 7

## Overview

Add the management plane: a small bastion container running a hardened OpenSSH server with
key-only authentication, a dedicated non-root admin user, and fail2ban that detects and bans
brute-force / invalid-user attempts. The bastion is the only host-published SSH port and the
only way to reach the private app network.

## Requirements

- **Image**: `alpine:3.20` + `openssh`, `fail2ban`, `tini`, `iptables` (or nftables fallback),
  `busybox` syslogd (already in Alpine). Runs `sshd -D` in foreground under `tini`.
- **User**: `ops` (UID 1000), shell `/bin/sh`, no root login, no password set (locked `!`).
- **Keys**: `aegis.ps1 keys` generates `pki/out/id_ed25519` + `.pub` if missing (lab key, clearly
  labelled, gitignored) and writes `pki/out/authorized_keys`. Bastion mounts that file read-only
  at `/etc/ssh/authorized_keys/ops` via `AuthorizedKeysFile`.
- **sshd_config**:

  ```
  Port 22
  Protocol 2
  PermitRootLogin no
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PubkeyAuthentication yes
  AuthorizedKeysFile /etc/ssh/authorized_keys/%u
  AllowUsers ops
  MaxAuthTries 3
  LoginGraceTime 20
  MaxSessions 2
  MaxStartups 10:30:60
  ClientAliveInterval 300
  ClientAliveCountMax 2
  AllowAgentForwarding no
  AllowTcpForwarding no
  X11Forwarding no
  PermitTunnel no
  PermitEmptyPasswords no
  UseDNS no
  LogLevel VERBOSE
  HostKey /etc/ssh/keys/ssh_host_ed25519_key
  ```
  Modern `KexAlgorithms`, `Ciphers`, `MACs`; only ed25519 host key (generated on first start into
  named volume `bastion-hostkeys`, persisted so host fingerprints stay stable).
- **fail2ban**: `jail.local` enables `[sshd]`, `logpath = /var/log/auth.log`, `backend = polling`,
  `maxretry = 3`, `findtime = 300`, `bantime = 300`, `banaction` from env
  `FAIL2BAN_BANACTION` (default `iptables-multiport`; fallback `aegis-log`). The default sshd
  filter in normal mode already matches `Invalid user ... from <HOST>` and
  `User ... not allowed because not listed in AllowUsers`, so the brute-force demo works
  without ever enabling password auth.
- **Logging**: `busybox syslogd -n -O /var/log/auth.log` writes to named volume `bastion-logs`;
  a `tail -F` to stdout so `docker compose logs bastion` shows auth events.
- **Container**: only `NET_ADMIN` + `NET_RAW` added on top of the minimum sshd caps
  (`CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID, SYS_CHROOT`); no read-only rootfs (sshd needs
  to write pid/runtime), but drop everything else. `mem_limit: 128m`, `pids_limit: 64`.
- **Compose**: `bastion` on `mgmt-net` + `app-net`; publishes `${BASTION_SSH_PORT:-2222}:22`.

## Files owned by this phase

- `bastion/Dockerfile`, `bastion/sshd_config`, `bastion/entrypoint.sh`, `bastion/jail.local`,
  `bastion/action.d/aegis-log.conf` (fallback action), `bastion/sshd-entrypoint`
- `scripts/brute-demo.ps1`
- `compose.yaml`: `bastion` service block; `mgmt-net`, `bastion-hostkeys`, `bastion-logs`
- `aegis.ps1`: `keys`, `ssh`, `unban`, `brute`
- `docs/ssh.md`

## Implementation Steps

1. `aegis.ps1 keys`: if `pki/out/id_ed25519` missing, run `ssh-keygen -t ed25519 -N '""'
   -C aegis-lab -f pki/out/id_ed25519`; copy `.pub` to `pki/out/authorized_keys` (LF endings!).
2. `bastion/Dockerfile`: add packages; create `ops` user; copy configs; `EXPOSE 22`;
   `ENTRYPOINT ["/sbin/tini","--","/entrypoint.sh"]`.
3. `entrypoint.sh`: create host key if absent; start `syslogd`; start `fail2ban-client -x start`
   (or `fail2ban-server -xf start`); `tail -F /var/log/auth.log &`; `exec /usr/sbin/sshd -D -e`.
   Trap TERM to stop fail2ban cleanly.
4. `jail.local` + fallback `action.d/aegis-log.conf` (appends `[time] ban <ip>` to
   `/var/lib/fail2ban/banned.txt`; used only if iptables unavailable).
5. Compose: service `bastion`, env `FAIL2BAN_BANACTION`, `cap_add`, tmpfs `/run`, mounts
   (`authorized_keys` ro, `bastion-hostkeys`, `bastion-logs`), healthcheck
   `nc -z 127.0.0.1 22` (busybox nc) or `ssh-keyscan`.
6. `aegis.ps1 ssh`: `ssh -i pki/out/id_ed25519 -p 2222 -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new ops@localhost`.
7. `scripts/brute-demo.ps1`: 5 attempts as `nosuchuser` (and a wrong key file) with
   `-o BatchMode=yes -o StrictHostKeyChecking=no`; then `docker exec aegis-bastion fail2ban-client status sshd`.
8. `aegis.ps1 unban`: `fail2ban-client set sshd unbanip <ip>` or `unban --all`.
9. `docs/ssh.md`: connect, fingerprint, what is banned, how to unban, why key-only.

## Todo

- [x] P4-01 `keys` target: lab ed25519 keypair + `authorized_keys` (LF)
- [x] P4-02 `sshd_config` hardened (key-only, no root, AllowUsers ops, modern crypto)
- [x] P4-03 `entrypoint.sh`: host key persistence, syslogd, tail, fail2ban, sshd foreground
- [x] P4-04 `jail.local` + `aegis-log` fallback action
- [x] P4-05 Compose `bastion` block: ports 2222, networks, caps, volumes, healthcheck
- [x] P4-06 `aegis.ps1 ssh`
- [x] P4-07 `brute-demo.ps1` + `unban` target
- [ ] P4-08 `docs/ssh.md`

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| Key login works | `.\aegis.ps1 ssh` running `id -un; id -u` | `ops`, `1000` |
| Password auth refused | `ssh -p 2222 -o PubkeyAuthentication=no -o PreferredAuthentications=password ops@localhost` | `Permission denied (publickey)` |
| Root refused | `ssh -p 2222 -i pki/out/id_ed25519 root@localhost` | `Permission denied (publickey)` |
| Effective config | `docker exec aegis-bastion sshd -T -f /etc/ssh/sshd_config` | `permitrootlogin no`, `passwordauthentication no`, `allowusers ops` |
| Brute force banned | `.\aegis.ps1 brute` then `docker exec aegis-bastion fail2ban-client status sshd` | `Currently banned: 1`, `Total banned: >=1` |
| Ban lifts | wait 300s or `.\aegis.ps1 unban` | `Currently banned: 0` |
| Bastion reaches app | in `aegis.ps1 ssh` shell: `wget -qO- http://app:3080/api/health` | JSON ok |
| Bastion has no internet | `wget -T2 -qO- https://example.com` in bastion | fails |

## Risks & Security

- **Locking yourself out of bastion** is recoverable here: the container is disposable, and
  `aegis.ps1 reset` recreates it with persisted host keys. Never copy this `authorized_keys`
  pattern to a real VPS without a console/break-glass user.
- **fail2ban iptables may fail** if the Docker Desktop kernel lacks xtables modules; the
  fallback action keeps the detection/ban record working and the docs say which one is active.
  The `aegis.ps1 status` output must print the active `banaction`.
- **Host IP is the ban source** for connections coming from Windows; banning may block the
  host's own SSH access to bastion for 300s. That is correct behavior; `unban` exists for demo
  convenience. Mention it in `brute-demo.ps1` output.
- **Lab key in `pki/out/`**: gitignored, never reuse outside the lab, never copy to a server.

## Next

Phase 5 (`audit`) can add an `ISO-*` check that runs `curl`/`wget` from inside the bastion.
Phase 6 records the fail2ban status as evidence in the report.
