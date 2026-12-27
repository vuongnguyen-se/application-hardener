# Threat model

STRIDE threat model for the Aegis lab stack: hardened Nginx edge, private Node API, SSH bastion.
Every threat maps to a control, to the audit check that proves the control
(`.\aegis.ps1 audit`, see [AUDIT.md](AUDIT.md)), and to the risk that remains.

| | |
|---|---|
| Scope | `compose.yaml` on `main` after Phase 5 (`edc498d`), hardened mode |
| Method | STRIDE per asset and trust boundary; each control checked against a real audit check ID |
| Verified on | Windows 11 + Docker Desktop, 23 Dec 2026: live stack, audit 34/34 PASS, plus the manual probes quoted in [Findings](#findings-from-this-review) |
| Owner | Dev A (P7-04). Update it in the same PR as any change to a control or check. |
| ADR numbers | Refer to [DECISIONS.md](DECISIONS.md) (PR #9) |

How to read a row: **threat -> control -> check -> residual risk**. A check column of
`none` means no automated proof yet. Each `none` is either **accepted** (with a reason) or
**proposed** (a new check is listed in [Proposed checks](#proposed-checks-for-the-audit)).

## Assets

| ID | Asset | Where it lives | Why it matters |
|---|---|---|---|
| AS1 | `API_TOKEN` | `.env` on the host, app container environment | Anyone holding it can write to the API |
| AS2 | App data (items) | App memory, max 500 items, lost on restart | Integrity of the only stateful API |
| AS3 | Lab CA private key | `pki/out/ca.key` on the host (git-ignored) | Can mint certificates every lab client trusts |
| AS4 | Edge TLS key | `pki/out/edge/edge.key`; the edge mounts only `pki/out/edge/`, read-only | Lets an attacker impersonate the edge |
| AS5 | `ops` SSH private key | `pki/out/id_ed25519` on the host | The only way into the bastion |
| AS6 | Bastion host key | `bastion-hostkeys` volume | Lets clients detect a fake bastion |
| AS7 | Logs | `edge-logs` and `bastion-logs` volumes | Evidence for incidents and for the audit |
| AS8 | Availability | The three containers and the host | A lab that's down proves nothing |

## Actors

| ID | Actor | Starting position | Goal |
|---|---|---|---|
| AC1 | Internet scanner | Can reach published ports (in this lab: only from the same host) | Find versions, dotfiles, admin pages, weak TLS |
| AC2 | API abuser | Can send HTTPS requests, no token | Write data, flood the API, leak errors |
| AC3 | Compromised app | Code execution as `node` inside `aegis-app` | Steal the token, reach the internet, move sideways |
| AC4 | Compromised edge | Code execution as UID 101 inside `aegis-edge` | Read keys, reach the app and the bastion |
| AC5 | Malicious insider | Holds the token or the `ops` key | Misuse access, then deny it |
| AC6 | Host compromise | Admin or `docker` group on the host | Everything. Out of scope (see A5) |
| AC7 | Internet visitor through the optional tunnel | HTTPS via Cloudflare to the edge, only while a tunnel runs ([TUNNEL.md](TUNNEL.md)) | As AC1 and AC2, from anywhere |

## Trust boundaries

| ID | Boundary | Crossed by | Enforced by |
|---|---|---|---|
| B1 | Host network -> edge | HTTP 8080, HTTPS 8443 on `127.0.0.1` | Loopback-only publish, TLS, rate limits, method allowlist |
| B2 | Edge -> app (`app-net`) | `proxy_pass` to `app:3080`, `/api/` only | App is never published; Bearer auth on writes |
| B3 | Host network -> bastion | SSH 2222 on `127.0.0.1` | Key-only sshd, `AllowUsers ops`, fail2ban |
| B4 | Bastion -> app (`app-net`) | Operator traffic to `app:3080` | Internal network, no other route |
| B5 | Containers -> internet | Outbound traffic | `app-net` is `internal: true` with an isolated gateway; bastion iptables egress lock |
| B6 | Container -> host | Kernel, mounts, Docker | Non-root users, `cap_drop: ALL`, `no-new-privileges`, read-only roots, resource limits |
| B7 | Cloudflare -> edge (optional tunnel) | `cloudflared` on `edge-net` to `edge:8443` | `cloudflared` on `edge-net` only, edge TLS checked against the lab CA, `CF-Connecting-IP` trusted only from the tunnel's fixed address |

## STRIDE table

### Spoofing

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| S1 | Man-in-the-middle pretends to be the edge | TLS 1.2/1.3 only, leaf signed by the lab CA with SANs `localhost` and `127.0.0.1`, HSTS | TLS-01, TLS-02 (old TLS refused), TLS-03, TLS-04, TLS-05, TLS-06, HDR-01 | Clients must trust the lab CA by hand (A2) |
| S2 | Downgrade to plain HTTP | 8080 answers only `308` to `https://$host:8443`; HSTS 2 years | HTTP-01, HDR-01 | The first request before HSTS is cached is plain; only reachable from the host |
| S3 | Caller forges API access | Bearer token, SHA-256 + `timingSafeEqual`; the app refuses to start with a short, blank or placeholder token | HTTP-06 (no token, invalid token, valid token) | One shared static token, no expiry or per-user identity (A1) |
| S4 | Client fakes its IP with `X-Forwarded-For` | Edge overwrites `X-Forwarded-For` with `$remote_addr`; app trusts the header only behind `TRUST_PROXY` | none: **accepted** (ADR 14) | Any `app-net` peer (edge, bastion) can set any client IP. Impact: wrong IP in app responses and logs only |
| S5 | Attacker logs in as `ops` | Key-only ed25519, `AllowUsers ops`, no root, no password, `MaxAuthTries 3`, fail2ban | NET-04 (SSH-2.0 banner), LOG-03 (jail active); key-only config: **proposed** NET-05 | Anyone who can read the `ops` private key gets in; the edge can no longer read it ([F1](#f1-the-edge-can-read-the-ops-ssh-private-key-high-on-windows-hosts), fixed) |
| S6 | Fake bastion collects operator sessions | Persistent ed25519 host key, pinned in `pki/out/known_hosts` by `aegis.ps1 ssh` | none: **accepted** | Operators who bypass `aegis.ps1 ssh` must check the fingerprint themselves ([ssh.md](ssh.md)) |

### Tampering

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| T1 | Requests changed in transit | TLS as in S1 | TLS-01, TLS-02, TLS-03, TLS-04, TLS-05 | As S1 |
| T2 | Attacker changes container files to persist | Read-only root filesystem on edge and app, writable `tmpfs` only, `no-new-privileges` | none: **proposed** ISO-04 | The bastion root filesystem is writable (sshd and fail2ban need it) |
| T3 | Hostile body crashes or confuses the app | Edge 1 MiB cap, app 4 KiB cap, strict JSON schema, unknown fields rejected | HTTP-07 (edge cap); the app cap is covered by app unit tests, not the audit | Low |
| T4 | Logs edited to hide an attack | Logs on named volumes written by the service user; `escape=json` stops log-line injection | LOG-01 | No integrity protection or off-host copy until the Loki stack (P7-10/P7-11); host root can edit them (A5) |
| T5 | Poisoned base image or package | Base tags pinned (`alpine:3.24`, `node:22-alpine`, `nginx:1.30-alpine-slim`), zero-dependency Node, `apk upgrade` at build, hadolint in CI | CI `misconfig` (trivy config, fails on HIGH/CRITICAL); CI `images` (trivy image scan, **advisory**: report only); weekly CI run rebuilds every image from current base images and opens an issue if `smoke` fails | Tags are not digests; apk versions are not pinned (`.hadolint.yaml`, DL3018); a new image CVE does not fail the build; trivy does not read `compose.yaml` |

### Repudiation

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| R1 | Caller denies an API write | Edge assigns `$request_id`, logs it as JSON, forwards it to the app and returns it in `X-Request-ID` | LOG-01 | The shared token (A1) means a write can't be tied to a person |
| R2 | Operator denies an SSH login or a brute force | sshd `LogLevel VERBOSE` to `/var/log/auth.log`, fail2ban log | LOG-03 | Logs stay on the bastion volume (T4) |

### Information disclosure

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| I1 | Version fingerprinting | `server_tokens off`, upstream `Server` and `X-Powered-By` hidden | HDR-08, HDR-09 | Low |
| I2 | Stack traces in errors | JSON error bodies only | HTTP-05, HTTP-09 | Low |
| I3 | Dotfiles and admin paths | `location ~ /\.` and scanner paths return 404; everything outside `/api/` and `/healthz` returns 404 | HTTP-02, HTTP-03 | Low |
| I4 | Token written to logs | The app never logs the header; the edge log format has no `Authorization` field | LOG-02 | Low |
| I5 | Token read from the container | none: env var by design | none: **accepted** (A1) | `docker inspect` and `/proc/1/environ` show it to host admins and to code running in the app |
| I6 | Browser leaks: sniffing, framing, referrer, cross-origin | Security headers snippet on every response | HDR-02, HDR-03, HDR-04, HDR-05, HDR-06, HDR-07 | Low: the API serves no HTML |
| I7 | Lab private keys exposed to a container | Both edges (hardened and baseline) mount only `pki/out/edge/`, which holds just `edge.crt` and `edge.key`; `pki/test-gen-certs.sh` checks that folder holds nothing else | none: **proposed** ISO-06 | Low: fixed, see [F1](#f1-the-edge-can-read-the-ops-ssh-private-key-high-on-windows-hosts) |
| I8 | Services reachable from outside the host | Every port published on `127.0.0.1`; app and datastores never published | NET-01, NET-02, NET-03 | Low |

### Denial of service

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| D1 | Request flood | `limit_req` 30 r/m per IP, burst 10; `limit_conn` 10 per IP | HTTP-08 (`limit_conn` has no check) | Per-IP limits act as one global limit: see [F2](#f2-every-client-shares-one-source-ip-medium) |
| D2 | Slow clients hold connections | 10 s header, body and send timeouts; 30 s keepalive | none: **accepted** (config review of `edge/nginx.conf`) | Low |
| D3 | Huge bodies | 1 MiB edge cap | HTTP-07 | Low |
| D4 | Token holder fills the item store | `MAX_ITEMS = 500`, then `409`; writes need the token | none: app unit tests only | A token holder can block writes until restart; each audit run adds one item (documented in [AUDIT.md](AUDIT.md)) |
| D5 | One container starves the host | `mem_limit: 128m`, `pids_limit: 64` on every service | none: **proposed** ISO-04 | Low |
| D6 | SSH brute force or connection flood | `MaxStartups 10:30:60`, `LoginGraceTime 20`, fail2ban bans 300 s after 3 failures in 300 s | LOG-03 | A ban hits Docker's gateway IP, so it locks out every local user (F2). With the `aegis-log` fallback, bans are only recorded |

### Elevation of privilege

| ID | Threat | Control | Check | Residual risk |
|---|---|---|---|---|
| E1 | Root or escape from the edge or app | Non-root (`101`, `node`), `cap_drop: ALL`, `no-new-privileges`, read-only root | none: **proposed** ISO-04 | Shared host kernel (A5) |
| E2 | Compromised app calls out to the internet | `app-net` is `internal: true` with `gateway_mode_ipv4: isolated` | ISO-02, NET-02; ISO-01 and ISO-03 prove the bastion-to-app and edge-to-app paths still work | The app can still reach the edge and the bastion's port 22 on `app-net` (verified); it holds no SSH key |
| E3 | Compromised edge moves to the bastion | Bastion is key-only; the edge cannot read the `ops` key | NET-04, LOG-03 | The edge can still reach `bastion:22` on `app-net`, but without a key ([F1](#f1-the-edge-can-read-the-ops-ssh-private-key-high-on-windows-hosts), fixed) |
| E4 | Bastion used as a route to the internet | iptables egress lock in `bastion/entrypoint.sh` | none: **proposed** ISO-05 | sshd and fail2ban run as root inside the container, with 9 capabilities including `NET_ADMIN` (ADR 16) |
| E5 | Dangerous HTTP methods | Only `GET`, `HEAD` and `POST` pass; the rest get 405 | HTTP-04 | Low |
| E6 | SSH forwarding turns the bastion into a tunnel | `AllowTcpForwarding no`, `AllowAgentForwarding no`, `PermitTunnel no`, `X11Forwarding no` | none: **proposed** NET-05 | Operators reach the app from a bastion shell, not through tunnels |

## Accepted risks

| ID | Risk | Why accepted | What production would do |
|---|---|---|---|
| A1 | API token in an environment variable, one shared token | Lab with one client; no secret store in scope (ADR 6) | Secret manager or Docker secrets, per-client tokens with expiry |
| A2 | Self-signed lab CA | Lab runs on `localhost`, so a public CA can't issue (ADR 2) | ACME (Let's Encrypt) certificates on a real domain |
| A3 | No WAF | The edge allowlists methods and paths, and the app accepts one strict schema (ADR 8) | WAF or a CDN in front of the edge |
| A4 | `TRUST_PROXY` trusts any `app-net` peer | Peers on `app-net` are our own containers (ADR 14) | Trust only the edge address |
| A5 | Host compromise or `docker` group access | Anyone in the `docker` group is root on the host; out of scope | Dedicated host, rootless Docker, audited admin access |
| A6 | Cloudflare decrypts tunnel traffic | Only while the optional tunnel runs; no other way to publish without a public IP (ADR 23) | Own public IP or VPS with ACME certificates, or Cloudflare with mTLS to the origin |

## Findings from this review

Found while cross-checking the controls on the live stack (23 Dec 2026). Both are Dev A's lane.

### F1. The edge can read the `ops` SSH private key (high on Windows hosts)

`compose.yaml` mounts the whole `pki/out` folder into the edge (`./pki/out:/etc/nginx/pki:ro`).
That folder also holds `id_ed25519`, the `ops` key. On Docker Desktop for Windows, bind-mounted
files show mode `0777`, so nginx (UID 101) can read the key:

```text
$ docker exec aegis-edge ls -l /etc/nginx/pki
-rw-------  root   root   ca.key          <- not readable by nginx: good
-rwxrwxrwx  root   root   id_ed25519      <- readable by nginx
$ docker exec aegis-edge sh -c 'nc -z -w 3 bastion 22 && echo open'
open                                       <- edge and bastion share app-net
```

Chain: compromised edge -> read `id_ed25519` -> SSH to `bastion:22` over `app-net` -> `ops` shell.
On Linux, the key is `0600` and owned by the host user, so UID 101 can't read it; the over-wide
mount is still a least-privilege violation there.

**Fixed (PR #12):** the edge's certificate and key now live in `pki/out/edge/`, and both the
hardened and the baseline edge mount only that folder (`./pki/out/edge:/etc/nginx/pki:ro`).
`gen-certs.sh` moves a leaf from the old place into the folder once, without rotating it. Still
open: sshd accepts connections from `app-net` as well as `mgmt-net`, and check ISO-06 is proposed.

### F2. Every client shares one source IP (medium)

Behind Docker's port publishing, nginx logs every host client as the `edge-net` gateway
(`remote_addr` = `172.22.0.1`), and sshd sees the `mgmt-net` gateway (`172.20.0.1`). Per-IP
controls therefore act as one global bucket:

- `limit_req` and `limit_conn`: one noisy client throttles everyone.
- fail2ban: one brute force bans the gateway, which locks out every operator until `unban`.

**Accepted for the lab**, because every port binds to `127.0.0.1`, so all clients are local
users of the same machine. A real deployment needs the real client IP before these controls
mean anything per client: run nginx and sshd with host networking, or use a load balancer that
sends the PROXY protocol, or disable Docker's userland proxy on Linux.

## Proposed checks for the audit

Controls above that have no automated proof yet. These are Lane B (Phase 5 code), suggested for
a follow-up PR. The IDs are placeholders until Dev B assigns them.

| Proposed ID | What it proves | How |
|---|---|---|
| ISO-04 | Edge and app run as non-root with a read-only root, `CapDrop: ALL`, `no-new-privileges`, memory and PID limits; the bastion adds only the 9 documented capabilities | `docker inspect` (T2, D5, E1) |
| ISO-05 | The bastion has no internet egress | Same pattern as ISO-02, run in `aegis-bastion` (E4) |
| NET-05 | sshd allows publickey only, no root, no forwarding | `docker exec aegis-bastion sshd -T` (S5, E6) |
| ISO-06 | No private key other than `edge.key` is readable inside the edge | `docker exec aegis-edge` read test on every `*.key` and `id_*` file (I7, F1) |

## Keeping this current

- A PR that adds, removes or weakens a control updates its row here.
- A PR that adds a check replaces `none` in the matching rows.
- Re-check F1 and F2 when they are fixed, and move them into the tables.
