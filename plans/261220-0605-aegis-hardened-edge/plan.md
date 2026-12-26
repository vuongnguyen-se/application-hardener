---
title: "Aegis - Hardened Web Server Edge"
description: "Reproducible hardened reverse-proxy edge (Nginx + TLS + limits) in front of a private Node API, plus a bastion, an automated compliance audit, and before/after evidence."
status: pending
priority: P1
effort: 45h
branch: main
tags: [infra, security, docker, docs]
blockedBy: []
blocks: []
created: 2026-12-20
---

# Aegis - Hardened Web Server Edge

## Overview

Aegis is a lab-grade but production-shaped implementation of the "hardened web server"
project from the reference video. One Nginx edge terminates TLS, enforces security
headers and rate limits, and is the only container published to the host. A zero-dependency
Node API runs on an `internal: true` network with no published port. A bastion container
is the only SSH entry point into that private network. Every hardening claim is backed by a
machine-checkable audit that produces `reports/before.json` (unhardened baseline) and
`reports/after.json` (hardened edge), plus a Markdown evidence report.

The point is not "install Nginx". The point is **prove the server is hard**: each control
has a failing test that catches its regression.

## Outcome Contract (Done means)

| # | Outcome | Proof artifact |
|---|---------|----------------|
| 1 | `aegis.ps1 up` brings the whole stack up on a clean machine | `docker compose ps` all healthy |
| 2 | Only `8080`, `8443`, `2222` are reachable on the host | `reports/after.json` -> `NET-*` pass |
| 3 | TLS 1.0/1.1 refused, 1.2/1.3 accepted, cert valid for `aegis.local` | `TLS-*` pass |
| 4 | Security headers present on every response, no version leak | `HDR-*` pass |
| 5 | App is unreachable from host, reachable from edge and bastion | `ISO-*` pass |
| 6 | Brute force against bastion gets banned and recorded | `fail2ban-client status sshd` |
| 7 | Baseline vs hardened score is quantified | `reports/score.md` |
| 8 | A second developer can clone, run `up` + `audit`, and get the same result | fresh-clone run in CI |
| 9 | Docs explain every control, threat and recovery step | `docs/` complete |

## Non-goals

- No real product features. The Node API exists only to prove the proxy/isolation model.
- No public internet exposure. Lab only; never run the baseline profile on a public host.
- No Kubernetes, no cloud IaC, no WAF product. Ansible path targets one VPS at most.
- No HA, no clustering, no database. Adding a DB is a follow-up, not a gate.

## Architecture

```
                    host (Windows + Docker Desktop)
                    | 8080   | 8443    | 2222
                    v        v         v
              +-------------------+  +------------------+
              | edge (nginx)      |  | bastion (sshd)   |
              | non-root, RO fs   |  | key-only, f2b    |
              | TLS + headers     |  | mgmt-net + app   |
              | rate limit        |  +--------+---------+
              +-------+-----------+           |
        edge-net      |      app-net (internal: true)
        (bridge)      |      +----------------+---------+
                      +----->| app (node, no ports)     |
                             | non-root, RO fs, cap=[]  |
                             +--------------------------+
```

| Network | Type | Members | Why |
|---------|------|---------|-----|
| `edge-net` | bridge | edge | Only network with published ports |
| `app-net` | internal | edge, app, bastion | App has no route to the internet |
| `mgmt-net` | bridge | bastion | Carries the single SSH port |

| Host port | Container | Purpose |
|-----------|-----------|---------|
| 8080 | edge:8080 | HTTP -> 308 redirect to HTTPS |
| 8443 | edge:8443 | HTTPS (self-signed local CA) |
| 2222 | bastion:22 | SSH, publickey only |

Host `3000` (halora-api), `5173`, `5433`, `8025` are already used by another local stack. Aegis
must never publish them. To keep the "app is not reachable from the host" evidence unambiguous,
the app listens on **3080** inside its own network namespace, and nothing on this host uses 3080.

## Phases

| # | Phase | Owner | Est. | Status |
|---|-------|-------|------|--------|
| 1 | [Foundation & Contracts](./phase-01-start.md) | Dev A | 4h | Done |
| 2 | [Hardened Edge & TLS](./phase-02-edge-hardening.md) | Dev A | 6h | Done (PR #1) |
| 3 | [App Behind Proxy](./phase-03-app-behind-proxy.md) | Dev B | 4h | Done (PR #3) |
| 4 | [Bastion & SSH](./phase-04-bastion-ssh.md) | Dev A | 5h | Done (PR #7) |
| 5 | [Audit Harness](./phase-05-audit-harness.md) | Dev B | 8h | Done (PR #6) |
| 6 | [Baseline vs Hardened Evidence](./phase-06-baseline-evidence.md) | Dev B | 5h | Done (PR #16) |
| 7 | [Observability, Threat Model & Runbook](./phase-07-observability-docs.md) | Dev A | 7h | Done (PRs #9, #11, #21, #22, #23 and the README pass) |
| 8 | [CI, Ansible Path & Release](./phase-08-ci-iac-release.md) | Both | 6h | In progress (PRs #15, #17, #20 merged) |

Dependency order: `1 -> 2`, `1 -> 3`, `2 + 3 -> 5`, `1 -> 4`, `4 + 5 -> 6`, `2..6 -> 7`, `7 -> 8`.
Phases 2 and 3 run in parallel. Phases 4 and 5 run in parallel.

## Two-developer workflow

- **File ownership is strict.** Each phase lists the files it owns. Do not edit files owned by
  the other developer; request a change in the PR instead. This is the main conflict guard.
- **Branches**: `dev-a/feat/p<NN>-<slug>` and `dev-b/feat/p<NN>-<slug>`, one branch per phase.
- **Merge rule**: PR + 1 review from the other developer + CI green + `aegis.ps1 audit` passing.
  No direct pushes to `main`.
- **Task IDs** (`P2-03`, ...) come from `TASKS.md`. Put the ID in the commit subject.
- **Daily sync**: tick checkboxes in `TASKS.md` and the phase `## Todo`; update phase `status`.
- **Shared contract freeze**: `compose.yaml` service names, ports, env var names, and report
  JSON schema are frozen after phase 1. Changes need both developers to agree in the PR.

## Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Docker Desktop port publish bypasses host firewall expectations | False sense of isolation | Only edge/bastion publish; `ISO-*` checks assert app is unreachable; documented in `docs/DOCKER-UFW.md` |
| `fail2ban` cannot use iptables on Docker Desktop kernel | Ban demo fails | `cap_add: NET_ADMIN`; fallback `banaction = aegis-log` writing `banned.txt`; both recorded in phase 4 |
| Nginx `add_header` inheritance silently drops headers in nested locations | Audit fails late | Headers live in one `snippets/security-headers.conf` included in every location; `HDR-*` checks run per path |
| Self-signed cert breaks Python `ssl` verification in audit | Audit unusable | Audit trusts `pki/out/ca.crt` explicitly; baseline uses `--insecure` with a warning |
| Two developers edit `compose.yaml` concurrently | Merge pain | Phase 1 lands the full compose skeleton; later phases only touch their own service block |
| Windows lacks `make`, `nmap`, `openssl` on PATH | Onboarding friction | `aegis.ps1` is the primary CLI; certs generated in a container; audit is stdlib Python |

## Resolved decisions (2026-12-20)

| # | Question | Decision |
|---|----------|----------|
| 1 | GitHub remote | `https://github.com/vuongnguyen-se/application-hardener.git` (private, empty, owner `vuongnguyen-se`). Default branch `main`. Repo name is `application-hardener`; `Aegis` stays the project codename inside it, compose project is still `name: aegis`. |
| 2 | Observability stack | **In scope** as the opt-in `--profile obs` stack (Loki + Promtail + Grafana). *26 Dec: built with Alloy instead of Promtail (end of life in 2026) and as its own Compose project `aegis-obs` so the audit keeps checking only the core stack; see docs/DECISIONS.md 20.* Promtail reads the shared `edge-logs` and `bastion-logs` named volumes only - **no Docker socket**. Grafana is bound to `127.0.0.1:3002` (host `3000` is taken by another stack). |
| 3 | Ansible path | Role + docs + CI lint/syntax-check now. **No VPS yet**, so runtime idempotence on a real host is deferred follow-up, not a release blocker. |
