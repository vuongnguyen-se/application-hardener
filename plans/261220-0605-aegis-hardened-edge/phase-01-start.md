---
title: "Phase 1: Foundation & Contracts"
status: done
---

# Phase 1: Foundation & Contracts

**Owner**: Dev A Â· **Estimate**: 4h Â· **Depends on**: nothing Â· **Blocks**: every phase

## Overview

Create the repository, the runnable skeleton, and freeze every contract the two developers
share: compose project name, service names, networks, ports, env var names, report JSON schema,
and the runner CLI. After this phase, `aegis.ps1 up` starts an **unhardened but working**
edge â†’ app stack, so phases 2â€“5 have something real to build against.

## Requirements

- Repo initialized on Windows with `main` protected by workflow discipline (no direct pushes).
- All Docker objects are prefixed `aegis` (project name) so they never collide with the
  existing local stacks (`halora`, `kind`, `minikube`).
- Primary CLI is `.\aegis.ps1 <command>` (PowerShell 5.1 compatible). A `Makefile` mirrors it
  for WSL/Linux. `make` is NOT installed on this Windows host.
- Only three host ports are published: `8080`, `8443`, `2222` (overridable in `.env`).
- Secrets live in `.env` (gitignored); `.env.example` is committed.
- Contracts frozen here: service names `edge`, `app`, `bastion` (fail2ban runs as a process inside
  the bastion, not a separate service); networks `edge-net`, `app-net`, `mgmt-net`; env vars
  listed in `.env.example`; report schema
  `{target, mode, generatedAt, results:[{id,title,severity,status,evidence}], summary}`.
- Container names are explicitly `aegis-edge`, `aegis-app`, `aegis-bastion` (commands depend on them).

## Files to create

| Path | Purpose |
|------|---------|
| `aegis/.gitignore` | ignore `.env`, `pki/out/`, `reports/*.json` (keep `reports/.gitkeep`), `*.log` |
| `aegis/.env.example` | documented env vars (ports, `API_TOKEN`, `CERT_MODE`, `FAIL2BAN_BANACTION`) |
| `aegis/compose.yaml` | initial 3-service skeleton: edge (plain nginx), app (hello), networks |
| `aegis/aegis.ps1` | CLI: `up`, `down`, `restart`, `ps`, `logs`, `audit`, `report`, `keys`, `certs`, `ssh`, `status`, `reset` |
| `aegis/Makefile` | mirror of `aegis.ps1` for Linux/WSL |
| `aegis/edge/Dockerfile` | `nginxinc/nginx-unprivileged:1.27-alpine`, config copy only |
| `aegis/edge/nginx.conf` | minimal working config (hardening comes in phase 2) |
| `aegis/app/Dockerfile` | `node:22-alpine`, non-root, `server.js` copy |
| `aegis/app/server.js` | `GET /` â†’ 200 "aegis ok" (real API comes in phase 3) |
| `aegis/reports/.gitkeep` | report output dir |
| `aegis/README.md` | 15-line stub: what it is, how to run, link to plan |

## Implementation Steps

1. `git init -b main` inside `C:\Users\nghia\Downloads\aegis`; add `.gitignore` first.
2. Write `.env.example` + copy to `.env` with a generated `API_TOKEN` (`-join ((48..57)+(97..102) | Get-Random -Count 32 | % {[char]$_})`).
3. Write `compose.yaml` skeleton with `name: aegis`, `edge-net`, `app-net` (`internal: true`),
   `mgmt-net`; services `edge` (publishes `8080:8080`) and `app` (no `ports:`).
4. Write `edge/` and `app/` minimal Dockerfiles; confirm `nginx -t` passes in the build.
5. Write `aegis.ps1` with error handling (`$ErrorActionPreference = 'Stop'`), `docker compose`
   invocation helper, `-f compose.yaml` plus optional overlays, and a `help` command.
6. Write `Makefile` with the same targets.
7. `.\aegis.ps1 up` â†’ `curl http://localhost:8080` returns `aegis ok` through the proxy.
8. `git add` + first commit; open `dev-b/feat/p1-foundation` follow-up only if Dev B wants to
   add the `Makefile`.

## Todo

- [x] P1-01 `git init`, `.gitignore`, branch strategy documented in `docs/CONTRIBUTING.md` stub
- [x] P1-02 `.env.example` + `.env` with generated token; no real secret committed
- [x] P1-03 `compose.yaml` skeleton with fixed service/network/port names
- [x] P1-04 `edge/` + `app/` minimal images, both non-root
- [x] P1-05 `aegis.ps1` CLI with `up/down/ps/logs/help`
- [x] P1-06 `Makefile` parity targets
- [x] P1-07 Smoke: `http://localhost:8080` â†’ 200 `aegis ok`
- [x] P1-08 Commit + tag `v0.0.1-skeleton`

## Success Criteria

- Fresh clone + `Copy-Item .env.example .env` + fill `API_TOKEN` + `.\aegis.ps1 up` results in
  2 healthy containers in under 60s.
- `docker ps --filter name=aegis` shows only `8080` published (plus nothing for `app`).
- `git status` clean after `up` (all runtime files ignored).
- `.\aegis.ps1 down` removes containers and networks but keeps named volumes.
- The frozen contract table above is copied verbatim into `docs/ARCHITECTURE.md`.

## Risks & Security

- **Port collision**: host `3000` is taken by `halora-api`. Never publish `3000`. The app listens
  on `3080` internally so that a host probe of the app port is an unambiguous "closed" signal.
- **Docker context**: Docker Desktop must be running; `aegis.ps1` prints a clear error otherwise.
- **PowerShell 5.1**: no `??`, no ternary; use `if/else`. Test on `powershell.exe`, not only `pwsh`.

## Next

Phase 2 (edge hardening) and phase 4 (bastion) are unblocked; phase 3 (app) is unblocked.
