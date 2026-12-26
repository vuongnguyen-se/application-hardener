# AEGIS - Shared Task Board (2 developers)

> Working board for `plan.md`. Check a box only when its **Done when** is true and the
> **Verify** command ran on your machine. Put the task ID in the commit subject, e.g.
> `P2-04: add shared security headers snippet`.
>
> **Owners**: `A` = Dev A (edge / bastion / docs / CI-infra), `B` = Dev B (app / audit / evidence / release).
> Do not edit files owned by the other lane - open a PR comment/request instead.
>
> **Repo**: https://github.com/vuongnguyen-se/application-hardener (private, default branch `main`)
> **Decisions 2026-12-20**: Obs stack (Loki+Promtail+Grafana) is in scope, opt-in via `--profile obs`,
> no Docker socket. Ansible role + docs only - no VPS yet, host run deferred.

## Critical path

```
P1 (A, everyone blocked)
 +-> P2 (A) -+
 +-> P3 (B) -+-> P5 (B) -+
 +-> P4 (A) -+           +-> P6 (B) -> P7 (A) -> P8 (A+B)
                         |
   P2+P3+P4 -------------+
```

- **Lane A** (serial): P1 -> P2 -> P4 -> P7 -> P8-infra
- **Lane B** (serial): P1 -> P3 -> P5 -> P6 -> P8-release
- P2 and P3 can start the same day P1 merges. P4 can run while B is on P5.

## Suggested schedule (~ 22h each, part-time)

| Slot | Dev A | Dev B |
|------|-------|-------|
| Day 1 | P1-01...P1-08 | Pair-review P1; prepare P3 tests locally |
| Day 2-3 | P2-01...P2-09 | P3-01...P3-08 |
| Day 4-5 | P4-01...P4-08 | P5-01...P5-05 |
| Day 6-7 | P7-01...P7-04 (docs) | P5-06...P5-09 -> P6-01...P6-06 |
| Day 8 | P7-05...P7-10, README pass | P6-07...P6-08, start P8-01...P8-04 |
| Day 9 | P8-05, P8-06 | P8-07, P8-08, P8-09 |
| Day 10 | P8-09 release review | Final fresh-clone verification |

## Board

### Phase 1 - Foundation & Contracts (Dev A, 4h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P1-01 | `git init`, `.gitignore`, `CONTRIBUTING.md` stub | 0.5h | - | `main` exists, ignores `.env`, `pki/out/`, `reports/*.json` | `git status --short` clean after `up` |
| [x] | P1-02 | `.env.example` + local `.env` with generated `API_TOKEN` | 0.5h | P1-01 | Example is documented, no real secret committed | `git ls-files \| findstr .env` -> only `.env.example` |
| [x] | P1-03 | `compose.yaml` skeleton, `name: aegis`, 3 networks | 1h | P1-01 | Service/network/port names match plan contract | `docker compose config --quiet` exits 0 |
| [x] | P1-04 | Minimal `edge/` + `app/` Dockerfiles, non-root | 1h | P1-03 | `aegis.ps1 up` serves `aegis ok` on `:8080` | `curl.exe -s http://localhost:8080` -> `aegis ok` |
| [x] | P1-05 | `aegis.ps1` CLI: `up/down/ps/logs/help` | 1h | P1-03 | PowerShell 5.1 compatible, clear Docker-down error | `powershell -File .\aegis.ps1 help` |
| [x] | P1-06 | `Makefile` parity targets | 0.25h | P1-05 | Targets mirror `aegis.ps1` | `make help` (WSL) |
| [x] | P1-07 | Smoke: host port map | 0.25h | P1-04 | Only `8080` published; app port `3080` not published (host `3000` belongs to another stack and is never used by Aegis) | `docker ps --filter name=aegis` |
| [x] | P1-08 | Commit + tag `v0.0.1-skeleton` | 0.25h | P1-01...07 | Tag pushed, CI file placeholder present | `git tag` |

### Phase 2 - Hardened Edge & TLS (Dev A, 6h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P2-01 | `pki/gen-certs.sh` + `certs` target | 1h | P1-05 | CA + leaf for `aegis.local`/`localhost`/`127.0.0.1` in `pki/out/` | `openssl verify -CAfile pki/out/ca.crt pki/out/edge.crt` |
| [x] | P2-02 | Hardened `nginx.conf`: TLS1.2/1.3, cipher list, limits, JSON log | 1.5h | P2-01 | `nginx -t` OK, TLS1.0/1.1 refused | `openssl s_client -connect localhost:8443 -tls1` fails |
| [x] | P2-03 | HTTP 8080 -> HTTPS 8443 (308) | 0.5h | P2-02 | Redirect preserves path | `curl.exe -sI http://localhost:8080/x` -> `308` |
| [x] | P2-04 | Header snippet included in every location | 1h | P2-02 | All 9 header checks pass, no `add_header` outside snippet | `grep -n add_header edge/` |
| [x] | P2-05 | Method allowlist, dotfile/scanner blocks, 1 MiB body cap | 1h | P2-02 | `/.env` 404, `TRACE` 405, 2 MiB body 413 | `curl.exe` matrix |
| [x] | P2-06 | Proxy to `app:3080` with `X-Forwarded-*`, `X-Request-ID`, hide upstream headers | 0.5h | P2-02 | `/api/health` 200 through edge; `X-Powered-By` absent | `curl -sk -D - https://localhost:8443/api/health` |
| [x] | P2-07 | Container hardening: read-only, tmpfs, cap_drop, limits, healthcheck | 0.5h | P2-06 | Container healthy, non-root | `docker exec aegis-edge id -u` -> `101` |
| [x] | P2-08 | `docs/tls.md` (trust CA, s_client, rotation) | 0.5h | P2-01 | Doc has real commands | review |
| [x] | P2-09 | Manual curl matrix in PR description | 0.25h | P2-03...07 | Table pasted with actual outputs | PR |

### Phase 3 - App Behind the Proxy (Dev B, 4h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P3-01 | `createServer` + routing + JSON helpers | 0.75h | P1-03 | 5 routes implemented, export + main split | `node app/server.js` starts |
| [x] | P3-02 | Bearer auth, `timingSafeEqual`, token never logged | 0.75h | P3-01 | 401 without token, 201 with token | `node --test` auth cases |
| [x] | P3-03 | 4 KiB body cap, validation, JSON-only errors | 0.75h | P3-01 | 400/413 correct, no stack traces | `node --test` validation cases |
| [x] | P3-04 | `X-Request-ID` / `X-Forwarded-For` behind `TRUST_PROXY` | 0.5h | P3-01 | `/api/whoami` IP and request IDs verified through Nginx (T8, loopback) | curl through edge |
| [x] | P3-05 | `app/test/server.test.js` >= 10 cases | 0.75h | P3-02...04 | Ubuntu 53 passed, Windows 44 passed with 9 POSIX skips | `cd app; node --test` |
| [x] | P3-06 | Hardened Dockerfile (USER node, healthcheck) | 0.25h | P3-01 | Image built, healthy, UID 1000 (T35) | `docker exec aegis-app id -u` |
| [x] | P3-07 | Compose `app` block: `expose` only, `app-net` only, read-only | 0.25h | P3-06 | Runtime limits and isolated IPv4 bridge verified (T35/T43) | Host TCP 3080 fails on loopback and app IP, edge health returns 200 |
| [x] | P3-08 | `docs/api.md` | 0.25h | P3-05 | HTTPS examples verified with PR #1 on PowerShell 5.1 (401/201 and GET) | T33/T36 |

### Phase 4 - Bastion & SSH (Dev A, 5h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P4-01 | `keys` target: ed25519 lab keypair + `authorized_keys` | 0.5h | P1-05 | Key generated once, LF endings | `Get-Content pki/out/authorized_keys` |
| [x] | P4-02 | `sshd_config`: key-only, no root, `AllowUsers ops`, modern crypto | 1h | P4-01 | Effective config correct | `docker exec aegis-bastion sshd -T` |
| [x] | P4-03 | `entrypoint.sh`: host key persistence, syslogd, tail, fail2ban, sshd | 1.25h | P4-02 | Logs reach stdout and `/var/log/auth.log` | `docker compose logs bastion` |
| [x] | P4-04 | `jail.local` + `aegis-log` fallback action | 0.75h | P4-03 | Jail active; fallback starts if iptables fails | `fail2ban-client status sshd` |
| [x] | P4-05 | Compose `bastion`: 2222, networks, caps, volumes, healthcheck | 0.5h | P4-03 | Healthy, reachable on 2222 | `ssh -p 2222 ... ops@localhost` |
| [x] | P4-06 | `aegis.ps1 ssh` | 0.25h | P4-05 | One command opens shell as `ops` | `.\aegis.ps1 ssh` -> `id -un` = `ops` |
| [x] | P4-07 | `brute-demo.ps1` + `unban` + status prints active banaction | 0.5h | P4-04 | After 5 invalid-user attempts, banned list >= 1 | `.\aegis.ps1 brute` |
| [x] | P4-08 | `docs/ssh.md` | 0.25h | P4-06 | Commands real, fallback explained | review |

### Phase 5 - Audit Harness (Dev B, 8h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P5-01 | Registry, `Check` model, JSON schema, exit codes | 1h | P3-05 | Schema matches plan, `--out/--md` | `python audit/aegis_audit.py --help` |
| [x] | P5-02 | NET-01...04 | 0.75h | P5-01 | Correct on hardened stack | `audit` output |
| [x] | P5-03 | TLS-01...06 incl. legacy-SECLEVEL refusal probes | 1.5h | P5-01 | TLS1.0/1.1 fail, 1.2/1.3 pass, cert verifies | `audit` output |
| [x] | P5-04 | HDR-01...09 pure header functions | 0.75h | P5-01 | Unit tests pass on synthetic header maps | `python -m unittest` |
| [x] | P5-05 | HTTP-01...09 | 1.5h | P3-05 | redirect, 404s, 405, 401/201, 413, 429, no traces | `audit` output |
| [x] | P5-06 | ISO-01...03 + LOG-01...03 via Docker CLI, skip-safe | 1h | P4-05, P5-01 | Skip when container missing, never silent pass | stop bastion -> `skip` |
| [x] | P5-07 | Scoring + Markdown report with remediation hints | 1h | P5-02...06 | `reports/after.md` readable, verdict rule exact | open report |
| [x] | P5-08 | `audit/test_audit.py` | 0.5h | P5-04, P5-07 | `unittest` green, >= 12 tests | `python -m unittest discover -s audit -p "test_*.py"` |
| [x] | P5-09 | `docs/AUDIT.md` | 0.5h | P5-08 | How to add a check, how to read results | review |

### Phase 6 - Baseline vs Hardened Evidence (Dev B, 5h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P6-01 | Deliberately insecure `edge-baseline/` config | 1h | P2-09 | Every insecure line labelled with the audit ID it trips | review |
| [x] | P6-02 | `compose.baseline.yaml` isolated project + ports 3001 app | 0.75h | P6-01 | `docker ps` shows `aegis-baseline-*` only while running | `up -f compose.baseline.yaml` |
| [x] | P6-03 | Baseline-mode expectation tables in audit | 0.5h | P5-07 | Same catalogue, baseline fails intended IDs | `before.json` |
| [x] | P6-04 | `aegis.ps1 baseline` with guaranteed teardown | 0.75h | P6-02 | Failure path still tears baseline down | break a check, run, `docker ps` |
| [x] | P6-05 | `reports/before.json` captured | 0.5h | P6-03, P6-04 | HDR-01, TLS-01/02, NET-02, HTTP-01/04, HDR-08 fail | inspect JSON |
| [x] | P6-06 | `reports/after.json` verdict PASS | 0.25h | P5-07 | No critical/high failure | inspect JSON |
| [x] | P6-07 | `audit/compare.py` -> `reports/score.md` deterministic | 0.5h | P6-05, P6-06 | Two runs differ only by timestamp | `git diff` |
| [x] | P6-08 | README evidence block + `docs/BASELINE.md` | 0.5h | P6-07 | Numbers copied from generated report, lab-only warning | review |

### Phase 7 - Observability, Threat Model & Runbook (Dev A, 7h)

| Done | ID | Task | Est | Deps | Done when | Verify |
|------|----|------|-----|------|-----------|--------|
| [x] | P7-01 | `audit/logwatch.py` -> `reports/traffic.md` | 1h | P6-06 | 6 sections with non-zero data, no PII claim | `.\aegis.ps1 traffic` |
| [x] | P7-02 | `aegis.ps1 traffic` + enriched `status` | 0.5h | P7-01 | One screen: health, cert days, banaction, last verdict | `.\aegis.ps1 status` |
| [x] | P7-03 | `docs/ARCHITECTURE.md` + Mermaid + trust boundaries | 1h | P6-08 | Renders clean, matches compose exactly | Mermaid render |
| [x] | P7-04 | `docs/THREAT-MODEL.md` STRIDE -> control -> check ID | 1h | P5-06 | Every control has check ID or "accepted" + residual risk | grep check IDs |
| [x] | P7-05 | `docs/RUNBOOK.md` with 8 **executed** procedures | 1.25h | P4-08, P6-06 | Real outputs pasted, no TBD | review |
| [x] | P7-06 | `docs/DECISIONS.md` ADRs | 0.5h | - | 8 decisions with consequences | review |
| [x] | P7-07 | `docs/DOCKER-UFW.md` gotcha + local proof | 0.5h | P6-06 | Explains `DOCKER-USER`, shows only-edge-publishes evidence | review |
| [x] | P7-08 | `SECURITY.md` + `CONTRIBUTING.md` | 0.25h | - | Ownership matrix, PR checklist, lab disclaimer | review |
| [x] | P7-09 | README final pass | 0.5h | P7-03...08 | 5-command quickstart works from clean clone | fresh clone test |
| [x] | P7-10 | `compose.observability.yaml`: Loki + Alloy (replaces end-of-life Promtail; volume-only, no socket) + Grafana provisioning + dashboard, `--profile obs` | 1h | P7-01 | Loki healthy; no `docker.sock` mount | `docker compose --profile obs config -q` |
| [x] | P7-11 | `aegis.ps1 obs-up/obs-down/obs-status` + smoke the stack | 0.5h | P7-10 | Loki query returns nginx lines; "Aegis edge" dashboard shows the 429 spike | `http://127.0.0.1:3002` + Loki API |

### Phase 8 - CI, Ansible Path & Release (Both, 6h)

| Done | ID | Task | Est | Deps | Owner | Done when | Verify |
|------|----|------|-----|------|-------|-----------|--------|
| [x] | P8-01 | `.hadolint.yaml` + CI lint jobs (hadolint, nginx -t, shellcheck, py) | 1h | P7-09 | A | CI green | Actions log |
| [x] | P8-02 | CI `smoke`: compose up -> audit -> artifact upload -> verdict gate | 1h | P8-01 | A | Failure on removed HSTS; artifacts always uploaded | test PR |
| [x] | P8-03 | `gitleaks` config + fixture allowlist scoped to path | 0.5h | P8-01 | B | 0 findings, allowlist reviewed | `gitleaks detect --no-git -v` |
| [x] | P8-04 | `trivy config` gate HIGH/CRITICAL | 0.5h | P8-01 | B | Gate passes, image scan advisory | Actions log |
| [x] | P8-05 | Ansible role `hardened_web` (ufw, sshd, nginx, tls, sysctl, updates, fail2ban) | 1.5h | P7-09 | A | `ansible-lint` + `--syntax-check` pass | CI `ansible` job |
| [x] | P8-06 | Ansible lint + syntax-check evidence + `docs/VPS.md` (host run **deferred**, no VPS yet) | 0.5h | P8-05 | A | `ansible-lint` + `--syntax-check` exit 0; break-glass warning present; deferral recorded in CHANGELOG | CI `ansible` job |
| [x] | P8-07 | `docs/DEMO.md` + screenshots/GIF | 0.5h | P7-09 | B | 3-min demo run end-to-end | run it |
| [ ] | P8-08 | `CHANGELOG.md`, tag `v0.1.0`, release notes | 0.25h | P8-02...07 | B | Release published | GitHub Release |
| [x] | P8-09 | Weekly scheduled audit run + fresh-clone final check | 0.25h | P8-02 | A | Schedule enabled; fresh clone audit PASS | Actions + new dir |

## Definition of Done (every task)

1. Code/config committed on the owner's `feat/pNN-*` branch, PR open with the task ID in the title.
2. **Verify** command above ran locally; paste actual output in the PR.
3. Other developer reviewed and approved; CI green.
4. `TASKS.md` checkbox + phase `## Todo` checkbox ticked, phase `status` updated in frontmatter.
5. Any new secret, port, file path, or env var is reflected in `.env.example` and `docs/`.
6. No change to shared contracts (service names, networks, ports, report schema) without both
   developers agreeing in the PR thread.

## PR checklist (paste into every PR)

```
- [ ] Task ID in title (e.g. P2-04: ...)
- [ ] Only files owned by this phase/lane changed (or owner approved)
- [ ] Local verify output pasted
- [ ] `.\aegis.ps1 audit` still PASS (or expected new fails explained)
- [ ] Docs touched if ports/env/files/schema changed
- [ ] No secret value in diff, logs, or screenshots
- [ ] Reviewed by the other developer
```
