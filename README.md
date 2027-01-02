# Aegis - Hardened Web Server Edge

A reproducible, proof-carrying implementation of a hardened Linux web server edge:
Nginx (TLS 1.2/1.3, security headers, rate limits) in front of a private Node API,
a key-only SSH bastion with fail2ban, an automated audit that produces before/after
evidence, and an opt-in Loki/Alloy/Grafana log viewer.

Repo: <https://github.com/vuongnguyen-se/application-hardener> - Compose project: `aegis`

**Status: Phases 1 to 7 merged, Phase 8 in progress.** CI checks every pull request and
`main`: lint, unit tests, secret and config scans, and a smoke job that starts the stack and
fails unless the audit scores 100/100. Left before `v0.1.0`: the Ansible role, a weekly audit
run, the demo script and the release.

## Why

The audit runs the same 34 checks against a deliberately insecure baseline and the
hardened stack. The results below show which checks changed. The threat model also
identifies controls covered by separate tests and checks proposed for future audits.

## Quickstart

Run from the repository root with Docker Engine 28.0.0 or later, Docker Compose v2,
Python 3.12 or later, curl and `ssh-keygen` (Windows OpenSSH Client or Linux
`openssh-client`). Linux and WSL also need `make`. On Windows, use `py -3` in
place of `python` if you use the Python launcher.

The first command creates `.env` with a random token and the default lab settings.
Skip it if you already have a configured `.env`. To keep custom ports or enable
Grafana, see [the example settings](./.env.example).

Windows (PowerShell):

```powershell
python -c "import secrets; open('.env', 'x', encoding='ascii').write('API_TOKEN=' + secrets.token_hex(32) + '\n')"
.\aegis.ps1 up                   # builds and starts edge, app and bastion; creates the lab CA and SSH key
curl.exe --fail --retry 5 --retry-connrefused --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/api/health
.\aegis.ps1 audit                # 34 checks, writes reports/after.md
.\aegis.ps1 status               # health, certificate days left, fail2ban, last audit
```

Linux / WSL:

```sh
python3 -c "import secrets; open('.env', 'x', encoding='ascii').write('API_TOKEN=' + secrets.token_hex(32) + '\n')"
make up
curl --fail --retry 5 --retry-connrefused --cacert pki/out/ca.crt https://localhost:8443/api/health
make audit
make status
```

`.\aegis.ps1 down` / `make down` stops it; `help` lists every command. If script execution is
blocked by policy: `powershell -ExecutionPolicy Bypass -File .\aegis.ps1 up`.

**Published images.** From the first release after v0.1.0, every release publishes the edge, app
and bastion images to ghcr.io. Each image is audited at 34/34 and signed with cosign, and carries
an SBOM and build provenance. `.\aegis.ps1 up-release` / `make up-release` pulls them instead of
building locally. Set `AEGIS_VERSION=v0.1.1` (in `.env` or the shell) to pin a release; the
default is `latest`. How releases are made: [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md#releases-cd).

Upgrading a stack created before the internal network used the `isolated` gateway mode:
recreate its networks with `down` then `up` in a maintenance window. This restarts the app and
discards its in-memory items.

## What runs

```mermaid
flowchart LR
    client["Client on this machine"] -->|"127.0.0.1:8443 HTTPS<br/>127.0.0.1:8080 redirect"| edge
    operator["Operator"] -->|"127.0.0.1:2222 SSH, key only"| bastion
    subgraph host["Docker host"]
        edge["aegis-edge<br/>nginx, UID 101"]
        app["aegis-app<br/>Node API, port 3080"]
        bastion["aegis-bastion<br/>OpenSSH + fail2ban"]
        edge -->|"app-net (internal)"| app
        bastion -->|"app-net (internal)"| app
    end
```

| Container | Published on host | What it does |
|-----------|-------------------|--------------|
| `aegis-edge` | `127.0.0.1:8080`, `127.0.0.1:8443` | TLS 1.2/1.3, security headers, method allowlist, rate and size limits. Port 8080 returns 204 for `/healthz` and redirects other requests to 8443 (308). HTTPS proxies `/api/` to the app. Non-root, read-only root filesystem, no capabilities |
| `aegis-app` | nothing | Private Node API (`/api/health`, `/api/items`), Bearer token for POST, on an internal network with no internet route |
| `aegis-bastion` | `127.0.0.1:2222` | Key-only SSH as `ops`, fail2ban monitors failed logins, no internet egress |

Every published port is on 127.0.0.1 only. `up` creates a lab CA and edge certificate in
`pki/out/` and a lab SSH key: see [`docs/tls.md`](./docs/tls.md) and [`docs/ssh.md`](./docs/ssh.md).
An optional log viewer (Loki, Alloy, Grafana on `127.0.0.1:3002`) starts with `obs-up`:
see [`docs/OBSERVABILITY.md`](./docs/OBSERVABILITY.md). To let people reach the edge from the
internet without opening a port, an optional Cloudflare Tunnel starts with `tunnel-quick` (test
address) or `tunnel-up` (your domain): see [`docs/TUNNEL.md`](./docs/TUNNEL.md). Full diagrams, networks and trust
boundaries: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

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

## Threat model in short

The full STRIDE table lists controls, audit coverage and residual risks:
[`docs/THREAT-MODEL.md`](./docs/THREAT-MODEL.md). The main points:

- **Web scanning.** The lab listens on loopback. The edge serves HTTPS over TLS 1.2/1.3. Dotfiles and common scanner paths
  return 404, unused methods 405, floods 429, large bodies 413. The app is never published.
- **Compromised app.** It runs non-root with a read-only filesystem and no capabilities, on a
  network with no internet route and no host gateway, and it cannot read any lab key.
- **SSH access.** Only `ops` can log in with a key. SSH allows three authentication
  attempts per connection. Fail2ban tracks three failures in five minutes and blocks
  through iptables when available. The `aegis-log` fallback only records bans.
  Run `status` to see the active action. Anyone holding the private key can log in.
- **Accepted for a lab:** one shared API token in an environment variable, a self-signed CA,
  no WAF, `TRUST_PROXY` trusting the internal network, and anyone in the `docker` group being
  root on the host.

## Operating it

| Task | Where |
|---|---|
| See what the edge is doing: `status`, `traffic`, the log viewer | [`docs/OBSERVABILITY.md`](./docs/OBSERVABILITY.md) |
| Fix something that broke: expired certificate, lost key, banned IP, unhealthy edge, compromised app, leaked token, full disk, rebuild | [`docs/RUNBOOK.md`](./docs/RUNBOOK.md) |
| Make the edge reachable from the internet through Cloudflare Tunnel | [`docs/TUNNEL.md`](./docs/TUNNEL.md) |
| Understand why published ports skip UFW, and how Aegis avoids it | [`docs/DOCKER-UFW.md`](./docs/DOCKER-UFW.md) |
| Run and extend the audit | [`docs/AUDIT.md`](./docs/AUDIT.md) |
| Use the API | [`docs/api.md`](./docs/api.md) |
| Read why things are built this way | [`docs/DECISIONS.md`](./docs/DECISIONS.md) |
| Report a vulnerability | [`SECURITY.md`](./SECURITY.md) |

## What production would add

This is a lab on `localhost`. On a real server, in rough order:

1. **Real certificates** from ACME (Let's Encrypt) on a real domain instead of the lab CA.
2. **Secrets** from a secret store or Docker secrets, with per-client tokens that expire.
3. **fail2ban on the edge** with the jail in [`docs/OBSERVABILITY.md`](./docs/OBSERVABILITY.md),
   banning in the `DOCKER-USER` chain. Off in the lab, where every client shares one address.
4. **Images pinned by digest** and a build that fails on new HIGH or CRITICAL CVEs (today the
   image scan only reports).
5. **Host hardening** with the Ansible role (firewall, sshd, updates), run on the real host,
   and rootless Docker or a dedicated host.
6. **Logs shipped off the host** with backups and alerting, and the edge trusting only a known
   proxy if one sits in front.
7. **A WAF or CDN** in front of the edge if the API grows beyond one strict schema.


## Plan

- Plan index: [`plans/261220-0605-aegis-hardened-edge/plan.md`](./plans/261220-0605-aegis-hardened-edge/plan.md)
- Task board for 2 developers: [`plans/261220-0605-aegis-hardened-edge/TASKS.md`](./plans/261220-0605-aegis-hardened-edge/TASKS.md)
- Phases: `plans/261220-0605-aegis-hardened-edge/phase-01-start.md` ... `phase-08-ci-iac-release.md`
- Contribution rules: [`docs/CONTRIBUTING.md`](./docs/CONTRIBUTING.md)
