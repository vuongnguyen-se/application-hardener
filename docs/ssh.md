# SSH bastion

The bastion (`aegis-bastion`) is the only SSH entry point into the stack. It sits on
`mgmt-net` (which carries the published port) and `app-net` (the private network where the
app lives). Admins log in here, then reach internal services from inside.

| What | Value |
|------|-------|
| Host port | `127.0.0.1:2222` (`BASTION_SSH_PORT` in `.env`), loopback only |
| User | `ops` (UID 1000), no usable password, no sudo |
| Auth | public key only (ed25519) |
| Ban rule | 3 failures in 5 minutes -> 5-minute ban (fail2ban) |
| Outbound | own networks only; internet and the Docker host are blocked |

## Connect

```powershell
.\aegis.ps1 keys            # once: lab keypair + authorized_keys in pki\out (up does this too)
.\aegis.ps1 up
.\aegis.ps1 ssh             # interactive shell as ops
.\aegis.ps1 ssh 'id -un'    # or one command; its exit code is passed through
```

`aegis.ps1 ssh` runs:

```powershell
ssh -i pki\out\id_ed25519 -p 2222 -o IdentitiesOnly=yes `
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=pki\out\known_hosts ops@127.0.0.1
```

Host keys are recorded in `pki\out\known_hosts`, never in your own `~\.ssh\known_hosts`.

From inside the bastion, the app is reachable by name:

```sh
wget -qO- http://app:3080/api/health      # {"status":"ok",...}
wget -T4 -qO- http://example.com          # fails: egress is blocked
```

## Verify the host fingerprint

The ed25519 host key is created on first start and kept in the `bastion-hostkeys` volume, so
the fingerprint survives rebuilds. Compare what `ssh` shows on first connect with:

```powershell
docker exec aegis-bastion ssh-keygen -lf /etc/ssh/keys/ssh_host_ed25519_key.pub
# 256 SHA256:...  aegis-bastion (ED25519)
```

It changes only after `.\aegis.ps1 reset` (which deletes volumes). Then delete
`pki\out\known_hosts` and connect again.

## Why key-only

Passwords can be guessed; a 256-bit ed25519 key cannot. With `PasswordAuthentication no` and
`KbdInteractiveAuthentication no` there is nothing to brute-force, and `AllowUsers ops` plus
`PermitRootLogin no` mean every other username is refused before any key is checked.
Check the effective config:

```powershell
docker exec aegis-bastion sshd -T -f /etc/ssh/sshd_config | Select-String 'permitrootlogin|passwordauthentication|allowusers'
```

Other limits in `bastion/sshd_config`: modern key exchange, ciphers and MACs only;
`MaxAuthTries 3`; no agent, TCP, X11 or tunnel forwarding; no SFTP.

## What gets banned

fail2ban watches `/var/log/auth.log` (volume `bastion-logs`) with the stock `sshd` filter in
`normal` mode. It counts lines such as:

```
sshd[185]: Invalid user nosuchuser from 172.18.0.1 port 54836
sshd[48]: User root from 172.18.0.1 not allowed because not listed in AllowUsers
```

Three of these from one IP within 300 s ban that IP for 300 s. Run the demo:

```powershell
.\aegis.ps1 brute     # 5 logins as 'nosuchuser', then the jail status
.\aegis.ps1 status    # shows the active banaction and current ban count
```

Connections from Windows reach the bastion through the Docker network gateway
(for example `172.18.0.1`), so **the ban also blocks your own `aegis.ps1 ssh`** until it
expires. That is the control working.

## Unban

```powershell
.\aegis.ps1 unban               # lift all bans
.\aegis.ps1 unban 172.18.0.1    # lift one IP
docker exec aegis-bastion fail2ban-client status sshd
```

## Ban action and fallback

`FAIL2BAN_BANACTION` (default `iptables-multiport`) selects how a ban is enforced:

| Action | Effect | When |
|--------|--------|------|
| `iptables-multiport` | REJECT rule for the IP on port 22 inside the bastion | default; needs `NET_ADMIN` and a kernel with iptables (works on Docker Desktop 29) |
| `aegis-log` | ban is **recorded** in `/var/lib/fail2ban/banned.txt`, not enforced | chosen automatically when iptables does not work, or set it in `.env` |

The entrypoint prints the choice at start (`docker compose logs bastion | Select-String banaction`)
and `.\aegis.ps1 status` repeats it.

## Outbound lock

`mgmt-net` cannot be an `internal` network: Docker does not publish ports from internal
networks. Instead, the entrypoint adds iptables `OUTPUT` rules: loopback, replies, and the
bastion's own subnets are allowed; the Docker host gateway and everything else are rejected.
`ops` is not root and cannot change them. See them with:

```powershell
docker exec aegis-bastion iptables -S OUTPUT
```

If iptables is unusable, the entrypoint logs `WARNING: ... egress is NOT restricted`.

## Logs

```powershell
.\aegis.ps1 logs bastion        # auth events mirrored to stdout
docker exec aegis-bastion tail -n 20 /var/log/auth.log
```

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Connection closed by 127.0.0.1 port 2222` | your IP is banned | `.\aegis.ps1 unban` |
| `Permission denied (publickey)` as `ops` | key missing or changed | `.\aegis.ps1 keys`, then `docker compose restart bastion` (keys are copied at start) |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | volumes were reset | delete `pki\out\known_hosts` |
| bastion exits: `authorized_keys missing, empty or without an ssh-ed25519 key` | `pki\out` was deleted | `.\aegis.ps1 keys` |
| `make up`/`certs`/`keys` stop: `pki/out is not writable` (Linux/WSL) | an older certificate run created `pki/out` as root | `sudo chown $(id -u):$(id -g) pki/out` (the directory only; the keys inside keep their owners), then rerun |
| `keys`/`up` stop: `authorized_keys is a directory` | Docker created a directory because the file was missing when the stack started | `Remove-Item -Recurse pki\out\authorized_keys` (Linux: `sudo rm -r pki/out/authorized_keys`), then `.\aegis.ps1 keys` |
| `keys`/`up` stop: `private key is missing` | `id_ed25519.pub` exists without `id_ed25519` | restore `id_ed25519` from backup, or delete `id_ed25519.pub` to create a new lab key |
| `keys`/`up` stop: `does not match` or `not a single ssh-ed25519 public key` | `id_ed25519.pub` was edited or replaced | delete `id_ed25519.pub`; the next `keys` recovers it from the private key |
| bastion `unhealthy` while SSH still answers | fail2ban's `sshd` jail is not running, so brute force is no longer banned | `docker compose logs bastion`, then `docker compose restart bastion` |

## Key files

`.\aegis.ps1 keys` and `make keys` (both run by `up` and `restart`) never delete or replace the
private key. A missing `id_ed25519.pub` is recovered from it. `authorized_keys` is written only
after the public key is checked against the private key (case-sensitive), and only when its
content changes. On Linux/WSL, `make` creates `pki/out` as you before the certificate container
runs, so the root-owned CA and edge keys sit in a directory you own.

Regression tests (each runs on scratch copies; the real `pki\out` is not touched):

```powershell
# Linux path: make + ensure-keys.sh, including the non-root and restart cases
docker run --rm -v "${PWD}:/src:ro" alpine:3.24 sh -c "apk add -q openssh-keygen make >/dev/null && sh /src/pki/test-ensure-keys.sh"
# Windows path: aegis.ps1 keys
powershell -ExecutionPolicy Bypass -File pki\test-keys.ps1
```

## Lab only

The key in `pki\out` is a lab key: never reuse it or copy this setup to a real server. On a
real VPS, keep a console or break-glass login before you disable password auth, or one
mistake locks you out for good (see `docs/VPS.md` in phase 8).
