---
title: "Phase 8: CI, Ansible Path & Release"
status: in-progress
---

# Phase 8: CI, Ansible Path & Release

**Owner**: Both (Dev A: CI + Ansible, Dev B: release + demo) - **Estimate**: 6h - **Depends on**: phase 7

## Overview

Make the project self-verifying and portable. GitHub Actions lints the configs, scans for
secrets and misconfigurations, boots the stack, runs the audit, and fails the build if hardening
regresses. An Ansible role carries the same controls to a real VPS. Then tag and publish the
release with a demo script and screenshots.

## Requirements

### CI (`.github/workflows/ci.yml`)

- Repo: `https://github.com/vuongnguyen-se/application-hardener` (private, owner `vuongnguyen-se`,
  default branch `main`). CI runs on GitHub-hosted `ubuntu-latest` runners with Docker available.

| Job | Tool | Blocking |
|-----|------|----------|
| `lint-docker` | `hadolint` on all Dockerfiles | yes |
| `lint-nginx` | `docker run nginx:alpine nginx -t` against both configs (rendered) | yes |
| `lint-sh` | `shellcheck` on `*.sh` and entrypoints | yes |
| `lint-py` | `python -m compileall audit/` + `python -m unittest discover -s audit -p "test_*.py"` | yes |
| `secrets` | `gitleaks detect` on full history | yes |
| `misconfig` | `trivy config .` (Dockerfile/compose), fail on HIGH/CRITICAL | yes |
| `smoke` | `cp .env.example .env` (with dummy token), `docker compose up -d --build`, wait for health, `python audit/aegis_audit.py`, upload `reports/` | yes |
| `ansible` | `ansible-lint ansible/` + `ansible-playbook --syntax-check` | yes |
| `images` | `trivy image aegis-edge aegis-app` | advisory (allow failure, report only) |

- CI must not need a real domain or internet-facing host. Certificates are generated in CI with
  `pki/gen-certs.sh`; the audit trusts `pki/out/ca.crt`.
- Upload `reports/after.json`, `reports/after.md`, `reports/score.md` as artifacts on every run
  (even on failure) so regressions are inspectable.
- Add a weekly `schedule` run (Monday 03:00 UTC) to catch base-image drift; open an issue on
  failure (or at minimum keep the run red).
- Pin action versions by SHA or major tag; no `@master`.

### Ansible path (`ansible/`)

- `roles/hardened_web/` with tasks tagged per control group so a learner can run a subset:
  `ufw`, `sshd`, `nginx`, `tls`, `sysctl`, `updates`, `fail2ban`, `audit`.
- Idempotent: second run reports `changed=0` (prove with `--check --diff` output in the PR).
- Templates mirror the container configs; the role's README states which container-only controls
  do not apply on a VM (read-only rootfs, cap_drop) and what replaces them (AppArmor profile,
  systemd hardening for the nginx unit).
- `inventory.example` with `ansible_host`, `ansible_user`, `domain`, `letsencrypt_email`.
- **Never run against a real host in CI.** `--syntax-check` + `ansible-lint` only.
- **No VPS yet (confirmed 2026-12-20)**: the role is written and linted, `docs/VPS.md` is ready,
  and real-host execution + idempotence proof (`changed=0`) are an explicit **deferred follow-up**
  (tracked in `CHANGELOG.md` -> Unreleased / a marker task), not a release blocker.
- `docs/VPS.md`: step-by-step for a fresh Ubuntu 24.04 VPS - including the console/break-glass
  warning before SSH changes, and the `DOCKER-USER`/UFW note.

### Release

- `CHANGELOG.md` (Keep a Changelog format), version `v0.1.0`.
- `docs/DEMO.md`: a 3-minute script - `up`, curl headers, TLS refusal, blocked dotfile, 429,
  `ssh` into bastion, brute force -> banned, `audit` -> PASS, `evidence` -> score table.
- Screenshots/GIF of `aegis.ps1 status`, `reports/after.md`, `fail2ban-client status`.
- GitHub release notes: what it is, what is proven, what is deliberately out of scope.
- Decide repo visibility (see open question in `plan.md`).

## Files owned by this phase

- `.github/workflows/ci.yml`
- `ansible/ansible.cfg`, `ansible/requirements.yml`, `ansible/inventory.example`,
  `ansible/roles/hardened_web/**`, `ansible/README.md`
- `docs/VPS.md`, `docs/DEMO.md`, `CHANGELOG.md`
- `README.md` badges + quickstart (coordinate with Dev A's phase 7 README pass)

## Implementation Steps

1. Add `hadolint` config `.hadolint.yaml` (ignore only justified rules, each with a comment).
2. Write `ci.yml` with `concurrency` cancel-in-progress, `permissions: contents: read`, and a
   job-level timeout (smoke <= 10 min).
3. Make `nginx -t` CI-friendly: render templates with dummy env vars into a temp dir and run
   the unprivileged image with `-t`.
4. Smoke job: `docker compose up -d --build`; poll `http://localhost:8080/healthz` up to 60s;
   run the audit with `--no-fail` first to always upload artifacts, then assert verdict with a
   second step so the log shows the report before the failure.
5. Add `gitleaks` config allowing the fake baseline `.env` fixture explicitly (path-scoped
   allowlist) - otherwise the fixture trips the scanner.
6. Ansible role: start from `ufw` + `sshd` + `nginx` (the three that matter), then add
   `sysctl`, `updates`, `fail2ban`, `tls` (certbot). Keep handlers for `reload nginx` and
   `restart sshd` with `validate: sshd -t -f %s` on the sshd template.
7. Role authoring proof without a host: `ansible-lint ansible/` and
   `ansible-playbook --syntax-check -i ansible/inventory.example ansible/site.yml` in CI. A local
   check-mode run against a throwaway `ubuntu:24.04` container is optional evidence only - it is
   NOT equivalent to a real systemd host and must not be reported as "idempotence verified".
8. `docs/VPS.md`, `docs/DEMO.md`, `CHANGELOG.md`; tag `v0.1.0`; publish release with
   "Deferred: real-VPS idempotence run" noted.

## Todo

- [x] P8-01 `.hadolint.yaml` + `ci.yml` lint jobs
- [x] P8-02 `smoke` job with audit + artifact upload + verdict gate
- [x] P8-03 `gitleaks` config with justified fixture allowlist
- [x] P8-04 `trivy config` gate (HIGH/CRITICAL)
- [ ] P8-05 Ansible role `hardened_web` (ufw, sshd, nginx, tls, sysctl, updates, fail2ban)
- [ ] P8-06 Ansible lint + syntax-check evidence, `docs/VPS.md` (real-host run deferred, no VPS yet)
- [ ] P8-07 `docs/DEMO.md` + screenshots/GIF
- [ ] P8-08 `CHANGELOG.md` + tag `v0.1.0` + release notes
- [x] P8-09 Weekly scheduled audit run

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| CI green on `main` | GitHub Actions | all blocking jobs pass |
| Regression is caught | PR that removes HSTS | `smoke` fails with HDR-01 evidence |
| Artifacts available | Actions run page | `reports/after.json`, `after.md`, `score.md` |
| Obs profile validates | `docker compose -f compose.yaml -f compose.observability.yaml --profile obs config -q` | exit 0 (not started in CI) |
| No secret leak | `gitleaks detect --no-git -v` | 0 findings |
| Ansible valid | `ansible-lint ansible/` + `ansible-playbook --syntax-check ...` | exit 0; host run explicitly deferred (no VPS yet) |
| Fresh clone works | new dir, clone, 5 commands from README | audit PASS |
| Release exists | GitHub releases | `v0.1.0` with notes + demo link + deferred items |

## Risks & Security

- **CI running the baseline stack** would publish an insecure service on the runner; the
  baseline job is intentionally absent from CI, or bound to `127.0.0.1` only.
- **Gitleaks allowlist for the fixture** is a real bypass path if too broad. Scope it to the
  exact file path and a clearly fake value; review it in the PR.
- **Ansible against the wrong inventory** can lock a real host. Require `-i` explicitly, no
  default inventory, and keep `--limit` in the docs. The sshd template must use
  `validate: 'sshd -t -f %s'`.
- **Base image drift** can silently reintroduce a CVE; the weekly run exists for that, and
  Dependabot (or a pinned digest + manual bump) is the follow-up.

## Next

After release: pick one follow-up from `docs/` "what I would do next" (edge fail2ban, WAF rules,
DB with least privilege, mTLS between edge and app) and open a new plan.
