# Aegis - Hardened Web Server Edge

A reproducible, proof-carrying implementation of a hardened Linux web server edge:
Nginx (TLS 1.2/1.3, security headers, rate limits) in front of a private Node API,
a key-only SSH bastion with fail2ban, an automated audit that produces before/after
evidence, and an opt-in Loki/Promtail/Grafana observability profile.

Repo: <https://github.com/vuongnguyen-se/application-hardener> - Compose project: `aegis`

**Status: Phases 1-5 merged** - hardened HTTPS edge (TLS 1.2/1.3, security headers, rate
limits, read-only non-root container) in front of a hardened private API on an isolated
network, a key-only SSH bastion with fail2ban, and a 34-check audit (`.\aegis.ps1 audit`).
Baseline evidence lands in phase 6, docs and observability in phase 7, CI/release in phase 8.

## Quickstart (Windows)

Use [Docker Engine 28.0.0 or later](https://docs.docker.com/engine/release-notes/28/)
for the internal bridge gateway mode `isolated`. We verified host isolation and
edge-to-app connectivity on Linux Engine 29.1.3 in WSL Ubuntu. The internal `app-net` bridge has no host IPv4 gateway. If upgrading
an existing stack, recreate its network in a maintenance window with
`docker compose down` followed by `docker compose up -d --build`.
This restarts the app and discards its in-memory items.

```powershell
Copy-Item .env.example .env    # then set API_TOKEN (see comment in .env.example)
.\aegis.ps1 up
curl.exe --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/api/health
.\aegis.ps1 ssh               # shell on the bastion as ops (lab key in pki\out)
.\aegis.ps1 status
.\aegis.ps1 down
```

If script execution is blocked by policy:
`powershell -ExecutionPolicy Bypass -File .\aegis.ps1 up`

Linux/WSL: `make up`, `make ps`, `make logs SVC=edge`, `make down` (mirror of `aegis.ps1`).

## What is running now

| Container | Published on host | Notes |
|-----------|-------------------|-------|
| `aegis-edge` | `127.0.0.1:8080`, `127.0.0.1:8443` | Nginx as non-root UID 101; 8080 only redirects (308) to HTTPS 8443, which proxies `/api/` to `app:3080` |
| `aegis-app` | - (internal only) | `node:22-alpine`, non-root, `/api/health` |
| `aegis-bastion` | `127.0.0.1:2222` | OpenSSH key-only login as `ops`; fail2ban bans brute force; no internet egress |

Host ports `3000` etc. belong to another local stack and are never used by Aegis.

`up` generates a local lab CA and edge certificate in `pki/out/` on first run. How to trust,
verify and rotate them: [`docs/tls.md`](./docs/tls.md). It also creates the lab SSH key; how to
connect, run the brute-force demo and lift bans: [`docs/ssh.md`](./docs/ssh.md).

## Evidence: baseline vs hardened

The same 34-check audit runs against a deliberately insecure baseline stack
([`docs/BASELINE.md`](./docs/BASELINE.md)) and then the hardened stack (`.\aegis.ps1 evidence`).

| | Baseline | Hardened |
|---|---|---|
| Audit score (weighted) | **33** / 100, FAIL | **100** / 100, PASS (34/34) |
| TLS 1.0 / 1.1 | accepted | refused (protocol-version alert) |
| Security headers (HSTS, CSP, nosniff, XFO, Referrer, Permissions, COOP/CORP) | 1 of 9 checks pass | 9 of 9 pass |
| Nginx version in `Server` header | `nginx/1.27.5` | `nginx` |
| App port from the host | `127.0.0.1:3001` reachable | not published |
| `/.env`, `TRACE`, plain HTTP | 200, 200, no redirect | 404, 405, 308 to HTTPS |
| Rate limit (25-request burst) | no 429 | 429 from request 7 |
| fail2ban `sshd` jail | no bastion | active |

Recorded on 24 Dec 2026 from commit `279457d`, on a clean Linux host (Docker Engine 29.10.2,
non-root user). The baseline score depends on the host: local datastores on 5432/3306 lower it.
The improvement was **67 percentage points** against a target of 40.
See [`reports/score.md`](./reports/score.md), [`reports/after.md`](./reports/after.md),
[`reports/before.md`](./reports/before.md).

## Operating it

- How the pieces fit: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- What to do when something breaks: [`docs/RUNBOOK.md`](./docs/RUNBOOK.md)
- Why published ports skip UFW, and how Aegis avoids it: [`docs/DOCKER-UFW.md`](./docs/DOCKER-UFW.md)
- Threats and the check that covers each: [`docs/THREAT-MODEL.md`](./docs/THREAT-MODEL.md)

## Plan

- Plan index: [`plans/261220-0605-aegis-hardened-edge/plan.md`](./plans/261220-0605-aegis-hardened-edge/plan.md)
- Task board for 2 developers: [`plans/261220-0605-aegis-hardened-edge/TASKS.md`](./plans/261220-0605-aegis-hardened-edge/TASKS.md)
- Phases: `plans/261220-0605-aegis-hardened-edge/phase-01-start.md` ... `phase-08-ci-iac-release.md`
- Contribution rules: [`docs/CONTRIBUTING.md`](./docs/CONTRIBUTING.md)
