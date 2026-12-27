# Architecture decisions

Short records of the choices that shape Aegis. Each one says what problem we had, what we
chose, and what that costs. Status is **Accepted** unless noted. Decisions 15-19 land with
Phase 4 (PR #7); 20 and 21 are planned for P7-10 and P8-05.

To change a decision, add a new entry that supersedes the old one; do not rewrite history.

| # | Decision | Area |
|---|----------|------|
| 1 | Unprivileged Nginx image | edge |
| 2 | Local CA instead of Let's Encrypt | TLS |
| 3 | Zero-dependency Node API | app |
| 4 | Bastion instead of SSH on the app | access |
| 5 | fail2ban on the bastion only | access |
| 6 | API token in an env var | secrets |
| 7 | No database | app |
| 8 | No WAF product | edge |
| 9 | App listens on 3080 | ports |
| 10 | Every published port binds to 127.0.0.1 | ports |
| 11 | HTTPS fixed at 8443 | ports |
| 12 | Redirect keeps `$host` | edge |
| 13 | `app-net` is internal with an isolated gateway | network |
| 14 | `TRUST_PROXY` trusts any `app-net` peer | app |
| 15 | Bastion egress locked with iptables | access |
| 16 | Bastion capabilities include `KILL` | access |
| 17 | `ops` password is `*`, not `!` | access |
| 18 | busybox `syslogd -S` for auth logs | logging |
| 19 | `authorized_keys` copied, not mounted in place | access |
| 20 | No Docker socket for observability | logging |
| 21 | Ansible role without a VPS | IaC |
| 22 | Merge `main` into feature branches, do not rebase | process |

---

## 1. Unprivileged Nginx image

- **Context:** the stock `nginx` image starts as root to bind ports 80/443.
- **Decision:** run the official `nginx` alpine-slim image as its `nginx` user (UID 101, set by
  `USER 101` in `edge/Dockerfile`) on ports 8080/8443, with the pid file and temp paths in
  `/tmp`, a read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, and memory/PID
  limits.
- **Consequences:** an Nginx exploit lands as an unprivileged user with no capabilities. Ports
  are 8080/8443 instead of 80/443 (fine for a lab; a real host maps 443 in front).
- **Changed (25 Dec 2026):** the edge first used `nginxinc/nginx-unprivileged`, which does the
  same thing in a separate image. That image was still on nginx 1.30.6 five weeks after the
  official image shipped the HTTP/2 security fixes in 1.30.7, so the edge now builds on the
  official image and sets the user itself.

## 2. Local CA instead of Let's Encrypt

- **Context:** the lab has no public DNS name, so ACME cannot issue a certificate.
- **Decision:** `pki/gen-certs.sh` creates a local CA (RSA 3072, 10 years) and an edge leaf
  (EC P-256, 90 days) for `aegis.local`, `localhost` and `127.0.0.1`. It runs in a container, so
  Windows needs no OpenSSL.
- **Consequences:** clients must trust `pki/out/ca.crt` (see `docs/tls.md`). Windows `curl.exe`
  needs `--ssl-no-revoke` because the lab CA has no CRL. A real host uses ACME instead.

## 3. Zero-dependency Node API

- **Context:** the app exists only to prove the proxy and isolation model.
- **Decision:** `app/server.js` uses only `node:*` built-ins; no `npm install`.
- **Consequences:** nothing to patch or scan in `node_modules`, and no supply-chain risk from
  packages. Routing, validation and limits are hand-written, so they carry their own tests
  (`app/test/`).

## 4. Bastion instead of SSH on the app

- **Context:** admins need a shell inside the private network.
- **Decision:** one bastion container is the only SSH entry point (`127.0.0.1:2222`). The app
  runs no SSH server.
- **Consequences:** one place to harden, log and ban. The app's attack surface stays HTTP only.

## 5. fail2ban on the bastion only

- **Context:** brute force targets SSH. HTTP abuse is already limited at the edge.
- **Decision:** fail2ban runs in the bastion, jail `sshd`, 3 failures in 5 minutes -> 5-minute
  ban. The edge uses Nginx `limit_req` / `limit_conn` (429) instead.
- **Consequences:** no fail2ban on HTTP logs. Connections from Windows arrive from the Docker
  gateway IP, so a ban also blocks the host's own SSH until it expires or `aegis.ps1 unban`.

## 6. API token in an env var

- **Context:** `POST /api/items` needs a secret; the lab has no secret store.
- **Decision:** `API_TOKEN` comes from the gitignored `.env`. The app refuses to start if the
  token is shorter than 32 characters, contains whitespace, or is the `.env.example`
  placeholder. Comparison is constant-time; the token is never logged.
- **Consequences:** the token is visible to anyone who can run `docker inspect`. Production
  should use Docker secrets or a vault.

## 7. No database

- **Context:** a database adds a service, a port, credentials and backups.
- **Decision:** items live in memory, capped at 500 (`MAX_ITEMS`).
- **Consequences:** data is lost on restart (by design). Adding a database is a follow-up,
  not a gate.

## 8. No WAF product

- **Context:** a WAF (ModSecurity, cloud WAF) is large and tuned per application.
- **Decision:** the edge uses explicit controls instead: method allowlist, dotfile and scanner
  path blocks, 1 MiB body cap, rate limits, security headers.
- **Consequences:** no generic payload inspection (SQLi/XSS signatures). Each control has an
  audit check, which a WAF ruleset would not give us.

## 9. App listens on 3080

- **Context:** host port 3000 belongs to another local stack.
- **Decision:** the app listens on 3080 inside `app-net`, and nothing on the host uses 3080.
- **Consequences:** "port 3080 is unreachable from the host" is unambiguous evidence; a probe
  of 3000 would hit the other stack and prove nothing.

## 10. Every published port binds to 127.0.0.1

- **Context:** Docker-published ports bypass host firewalls such as UFW (`docs/DOCKER-UFW.md`,
  P7-07).
- **Decision:** edge (8080, 8443) and bastion (2222) publish on `127.0.0.1` only.
- **Consequences:** nothing is reachable from the LAN, even with the host firewall off.
  Exposing the lab needs an explicit change.

## 11. HTTPS fixed at 8443

- **Context:** the HTTP redirect points to port 8443. Publishing HTTPS elsewhere would send
  clients to a closed port.
- **Decision:** 8443 is part of the port contract. `aegis.ps1` and `make` stop if
  `EDGE_HTTPS_PORT` is set to anything else.
- **Consequences:** HTTPS cannot be moved without changing the redirect, the compose file and
  the checks together.

## 12. Redirect keeps `$host`

- **Context:** the 308 redirect builds its target from the request's `Host` header.
- **Decision:** keep `https://$host:8443$request_uri` instead of an allowlist of hostnames.
- **Consequences:** a forged `Host` only redirects the sender's own request; there is no cache
  in front to poison. A production edge should pin `server_name` and reject unknown hosts.

## 13. `app-net` is internal with an isolated gateway

- **Context:** the app must not reach the internet, nor be reachable from the host.
- **Decision:** `app-net` has `internal: true` and
  `com.docker.network.bridge.gateway_mode_ipv4: isolated`.
- **Consequences:** needs Docker Engine 28 or later. Changing the option needs
  `docker compose down` to recreate the network.

## 14. `TRUST_PROXY` trusts any `app-net` peer

- **Context:** the app reads `X-Forwarded-For` when `TRUST_PROXY=1`. The edge overwrites the
  header, but the bastion is also on `app-net`.
- **Decision:** accepted risk. A bastion user can forge the `clientIp` that `/api/whoami`
  reports; the value is diagnostic only and drives no access decision.
- **Consequences:** to be recorded as residual risk in the threat model (`docs/THREAT-MODEL.md`,
  pending in PR #11, entries S4 and A4). If `clientIp` ever drives auth or rate limits, trust
  it only from the edge's address.

## 15. Bastion egress locked with iptables

- **Context:** the plan wanted `mgmt-net` internal, but Docker publishes no ports from an
  internal network (tested: port 2222 became unreachable).
- **Decision:** the bastion entrypoint adds iptables `OUTPUT` rules: loopback, replies and its
  own subnets are allowed; the Docker host gateway and everything else are rejected. `ops` is
  not root and cannot change them.
- **Consequences:** the lock depends on iptables working in the kernel. If it does not, the
  entrypoint logs `egress is NOT restricted`.

## 16. Bastion capabilities include `KILL`

- **Context:** with `cap_drop: ALL` plus the plan's list, sshd failed to end session children
  (`cleanup_exit: kill(...): Operation not permitted`).
- **Decision:** add `KILL`. Full set: `CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID,
  SYS_CHROOT, KILL, NET_ADMIN, NET_RAW`.
- **Consequences:** root in the bastion can signal any process in the container; it already
  could manage them via its other capabilities.

## 17. `ops` password is `*`, not `!`

- **Context:** Alpine's sshd has no PAM. It treats a `!`-locked account as locked and refuses
  even key logins.
- **Decision:** set the password hash to `*` (no password can match).
- **Consequences:** same effect as a lock for passwords, while key login works. Password auth
  is also off in `sshd_config`.

## 18. busybox `syslogd -S` for auth logs

- **Context:** the default busybox line (`host auth.info sshd[..]:`) does not match fail2ban's
  `sshd` filter, so nothing was ever banned.
- **Decision:** run `syslogd -S` (short lines without hostname and facility).
- **Consequences:** `auth.log` lines carry no hostname; the container name identifies the
  source in `docker compose logs` and in the log viewer's `job` label.

## 19. `authorized_keys` copied, not mounted in place

- **Context:** bind mounts from Windows are world-writable, which sshd `StrictModes` rejects.
- **Decision:** mount the file read-only at `/opt/aegis/authorized_keys`; the entrypoint copies
  it to a root-owned 0644 file and strips CR characters.
- **Consequences:** a changed key needs `docker compose restart bastion`.

## 20. No Docker socket for observability

- **Context:** log shippers often mount `/var/run/docker.sock`, which equals root on the host.
- **Decision:** Grafana Alloy reads the shared `edge-logs` and `bastion-logs` volumes,
  read-only, and sends them to Loki. The log viewer is its own Compose project (`aegis-obs`,
  started with `obs-up`), with Grafana on `127.0.0.1:3002` and Loki on `127.0.0.1:3100`.
  Promtail was planned, but Grafana stopped releasing it in 2026; Alloy replaces it. A separate
  project, not a `--profile obs` in the main project, keeps the audit's port check on the core
  stack: with the obs containers in project `aegis`, NET-01 failed on their two ports.
- **Consequences:** only services that write to those volumes are collected; the app logs to
  stdout only. The audit does not check the log viewer's two loopback ports.

## 21. Ansible role without a VPS

- **Context:** the plan includes a host path, but no VPS is available.
- **Decision:** ship the `hardened_web` role with `ansible-lint` and `--syntax-check` in CI.
  The run on a real host is deferred and recorded in the changelog.
- **Consequences:** the role's idempotence on a real host is unproven until a VPS exists.

## 22. Merge `main` into feature branches, do not rebase

- **Context:** phase branches are shared for review, and other phases merged into `main` while
  they were open.
- **Decision:** merge `main` into the open branch; never force-push a branch under review.
  PRs are squash-merged.
- **Consequences:** review comments keep pointing at real commits. Branch history has merge
  commits, but the squash keeps `main` linear.

## 23. Optional Cloudflare Tunnel for public access

- **Context:** the stack publishes on `127.0.0.1` only; the project has no public IP or domain
  yet, but needs to be reachable by other people.
- **Decision:** an opt-in `cloudflared` service in `compose.tunnel.yaml`, layered on the main
  project so it can join `edge-net` (and no other network). It has a fixed address,
  `10.89.250.10`, outside Docker's dynamic range on that network, and the edge trusts
  `CF-Connecting-IP` from that address only. Two modes: a quick tunnel for tests, a named
  tunnel with `CF_TUNNEL_TOKEN` for a real domain. It starts with `--no-deps`, so it never
  recreates the edge or the app.
- **Consequences:** rate limits and logs stay per visitor behind the tunnel. Cloudflare sees
  decrypted traffic while the tunnel runs (threat model A6). The audit's port check is
  unaffected because the tunnel publishes no port. The named tunnel is untested until a domain
  exists.
