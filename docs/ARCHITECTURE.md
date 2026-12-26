# Architecture

Aegis is three containers on one host: an Nginx edge that terminates TLS, a small Node API
behind it, and an SSH bastion for operators. `compose.yaml` is the source of truth. If this page
and `compose.yaml` disagree, `compose.yaml` wins and this page is the bug.

## Context

Who talks to the stack, and from where. Every published port binds to `127.0.0.1`, so all
clients are local users of the same machine ([DECISIONS.md](DECISIONS.md) decision 10).

```mermaid
flowchart LR
  user["Browser or curl<br/>(host user)"]
  op["Operator<br/>(host user, lab SSH key)"]
  auditor["aegis-audit<br/>(host)"]
  subgraph host["Docker host, 127.0.0.1 only"]
    aegis["Aegis stack"]
  end
  user -- "HTTP 8080 (308) / HTTPS 8443" --> aegis
  op -- "SSH 2222, key only" --> aegis
  auditor -- "HTTP, HTTPS, SSH probes + docker inspect" --> aegis
```

## Containers and networks

```mermaid
flowchart LR
  subgraph hostlo["Host loopback 127.0.0.1"]
    p8080(["8080"])
    p8443(["8443"])
    p2222(["2222"])
  end
  subgraph edgenet["edge-net (bridge)"]
    edge["edge<br/>nginx 1.30, UID 101<br/>read-only root"]
  end
  subgraph appnet["app-net (internal, isolated gateway)"]
    app["app<br/>Node 22, UID 1000<br/>read-only root, :3080"]
  end
  subgraph mgmtnet["mgmt-net (bridge)"]
    bastion["bastion<br/>OpenSSH + fail2ban<br/>egress locked"]
  end
  p8080 --> edge
  p8443 --> edge
  p2222 --> bastion
  edge -- "/api/ to app:3080" --> app
  bastion -. "ops can reach app:3080" .-> app
```

The edge and the bastion are each attached to `app-net` as well; the diagram shows each
container in its home network only.

| Network | Type | Members | Why |
|---|---|---|---|
| `edge-net` | bridge | edge | Carries the published edge ports |
| `app-net` | bridge, `internal: true`, gateway mode `isolated` | edge, app, bastion | No route to the internet and no host gateway on this bridge |
| `mgmt-net` | bridge | bastion | Carries the single SSH port |

| Host port | Container port | Service | Purpose |
|---|---|---|---|
| `127.0.0.1:8080` (`EDGE_HTTP_PORT`, default 8080) | 8080 | edge | HTTP: `/healthz` answers 204, everything else gets `308` to HTTPS |
| `127.0.0.1:8443` (fixed) | 8443 | edge | HTTPS with HTTP/2, TLS 1.2 and 1.3 only |
| `127.0.0.1:2222` (`BASTION_SSH_PORT`, default 2222) | 22 | bastion | SSH, public key only, user `ops` |
| none | 3080 | app | Reachable only on `app-net` |

| Volume or mount | Used by | Contents |
|---|---|---|
| `./pki/out/edge` (read-only) | edge | `edge.crt` and `edge.key` only ([tls.md](tls.md)) |
| `edge-logs` | edge | JSON access log (`access.log`); the error log goes to stderr |
| `./pki/out/authorized_keys` (read-only) | bastion | `ops` public key, copied in at start ([ssh.md](ssh.md)) |
| `bastion-hostkeys` | bastion | Persistent ed25519 host key |
| `bastion-logs` | bastion | `auth.log` and `fail2ban.log` |

## A request through the edge

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant E as edge (nginx)
  participant A as app (Node)
  C->>E: GET http://localhost:8080/api/items
  E-->>C: 308 to https://localhost:8443/api/items
  C->>E: TLS 1.2/1.3 handshake, then GET /api/items
  Note over E: method allowlist (GET, HEAD, POST), 30 req/min per IP<br/>with burst 10, 10 connections per IP, 1 MiB body cap,<br/>dotfiles and scanner paths get 404
  E->>A: proxy to app:3080, X-Forwarded-For = $remote_addr, X-Request-ID
  Note over A: 4 KiB body cap, strict JSON schema,<br/>Bearer token checked only for POST
  A-->>E: 200 JSON
  E-->>C: 200 plus security headers (HSTS, CSP, nosniff and more), no Server version
```

Anything outside `/api/` and `/healthz` gets `404` from the edge without reaching the app.
Endpoint details are in [api.md](api.md).

## Trust boundaries

| # | Boundary | What crosses it | Control at the boundary |
|---|---|---|---|
| B1 | Host to edge | HTTP and HTTPS from host users | Loopback-only publish; TLS 1.2/1.3; method, path, rate, connection and size limits; security headers |
| B2 | Edge to app | Proxied `/api/` requests | `app-net` is internal; the edge overwrites `X-Forwarded-For`; the app trusts it only behind `TRUST_PROXY` |
| B3 | Host to bastion | SSH from operators | Loopback-only publish; public key only, `AllowUsers ops`, `MaxAuthTries 3`; fail2ban; OpenSSH per-source penalties |
| B4 | Bastion to the outside | Anything the bastion starts | iptables `OUTPUT` allows only `lo`, replies and the bastion's own networks; the gateways are rejected |
| B5 | Host files to containers | Certificates and keys | The edge sees only `pki/out/edge`; the bastion sees only `authorized_keys`; the CA key and the lab SSH private key stay on the host |
| B6 | Host to container runtime | `docker` access | Out of scope: anyone in the `docker` group is root on the host ([THREAT-MODEL.md](THREAT-MODEL.md) A5) |

## Components

| Service | Image | Runs as | Hardening in `compose.yaml` | Health check |
|---|---|---|---|---|
| edge | `edge/Dockerfile`, from `nginx:1.30-alpine-slim` | UID 101 | `read_only`, tmpfs `/tmp` and `/var/cache/nginx`, `cap_drop: ALL`, `no-new-privileges`, 128 MiB, 64 PIDs | `wget http://127.0.0.1:8080/healthz` every 10 s |
| app | `app/Dockerfile`, from `node:22-alpine`, no npm dependencies | `node` (UID 1000) | `read_only`, tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`, 128 MiB, 64 PIDs | `fetch http://127.0.0.1:3080/api/health` every 10 s |
| bastion | `bastion/Dockerfile`, from `alpine:3.24` | root for sshd and fail2ban; logins as `ops` (UID 1000) | `cap_drop: ALL` plus 9 named capabilities, `no-new-privileges`, tmpfs `/run`, 128 MiB, 64 PIDs | SSH banner answers and the fail2ban `sshd` jail is up, every 30 s |

The bastion's root filesystem is writable because sshd and fail2ban write runtime files; why it
runs as root and which capabilities it keeps is in [DECISIONS.md](DECISIONS.md) decisions 15 to 18.

## Frozen contracts

Set in Phase 1. Changing one breaks the audit, the scripts or the docs, so change them only on
purpose and in the same PR as everything that depends on them.

- Compose project `aegis`; services `edge`, `app`, `bastion`; containers `aegis-edge`,
  `aegis-app`, `aegis-bastion`.
- Networks `edge-net`, `app-net`, `mgmt-net`, with the memberships above.
- Only the edge and the bastion publish ports, always on `127.0.0.1`. HTTPS is fixed at 8443
  because the HTTP redirect targets it (decision 11).
- The app listens on 3080 inside `app-net` (decision 9).
- Edge access log: one JSON object per line in `edge-logs` (`access.log`), with the keys
  `time`, `request_id`, `remote_addr`, `method`, `uri`, `protocol`, `status`, `bytes_sent`,
  `request_time`, `upstream_time`, `tls_protocol` and `user_agent` (`log_format aegis_json` in
  `edge/nginx.conf`).
- `API_TOKEN` comes from `.env` or the environment; the app refuses to start without a valid one.

## Failure modes

| What fails | What you see | What still works | Procedure |
|---|---|---|---|
| Edge config error | edge restarts in a loop; `nginx: [emerg]` in its logs | app and bastion | [RUNBOOK.md](RUNBOOK.md) 4 |
| Leaf certificate expired | TLS errors in clients; TLS-06 fails | HTTP 308 redirect, SSH | [RUNBOOK.md](RUNBOOK.md) 1 |
| App down or isolated | `502` on `/api/`; edge `/healthz` still 204 | edge, bastion | [RUNBOOK.md](RUNBOOK.md) 5 |
| Operator IP banned | `Connection reset` or `Connection closed` on port 2222 | web traffic | [RUNBOOK.md](RUNBOOK.md) 3 |
| Lab SSH key lost | `Permission denied (publickey)` | web traffic | [RUNBOOK.md](RUNBOOK.md) 2 |
| fail2ban jail stopped | bastion `unhealthy` while SSH still answers | SSH logins, without bans | [ssh.md](ssh.md) troubleshooting |
| Log volumes fill up | disk usage grows | everything, until the disk is full | [RUNBOOK.md](RUNBOOK.md) 7 |

All client addresses inside the stack are Docker gateway addresses, so per-IP limits and bans
act on all local clients at once ([THREAT-MODEL.md](THREAT-MODEL.md) F2).
