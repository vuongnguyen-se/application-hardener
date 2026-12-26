---
title: "Phase 6: Baseline vs Hardened Evidence"
status: done
---

# Phase 6: Baseline vs Hardened Evidence

**Owner**: Dev B - **Estimate**: 5h - **Depends on**: phases 2, 3, 4, 5 - **Blocks**: phases 7, 8

## Overview

Produce the before/after story. An intentionally unhardened baseline stack (plain Nginx, old
TLS, verbose banners, exposed app port) is scanned with the same audit tool, then torn down and
replaced by the hardened stack. The two JSON results are compared into `reports/score.md`, and
the README gets a short evidence table. This is the main portfolio artifact.

## Requirements

- **Baseline stack** is isolated: compose project `aegis-baseline`, its own network `baseline-net`,
  its own ports so it never collides with the hardened stack. It must never be reachable from
  the internet and is documented as "deliberately insecure, lab-only".
- **Baseline edge** (`edge-baseline/`): stock `nginx:1.27-alpine` running as root, serving a
  plain HTTP server on `8080` (no redirect), HTTPS on `8443` with `TLSv1 TLSv1.1 TLSv1.2
  TLSv1.3`, DEFAULT cipher list, `server_tokens on`, `autoindex on`, no security headers,
  directory listing enabled, a `.env` fixture exposed (`/srv/.env` -> 200), `TRACE` allowed.
- **Baseline app exposure**: the hardened app image is published directly on `3001:3080`,
  showing why "app should not be published" matters. No bastion in baseline.
- **Certs**: reuse `pki/out/edge/edge.crt` and `pki/out/edge/edge.key` (same leaf, so the diff is about TLS config, not
  cert identity). Audit baseline with `--insecure` / `--mode baseline`.
- **Mode expectations**: `--mode baseline` knows the baseline port set (8080 plain, 8443 weak,
  3001 published) and marks the hardened-only checks (SSH, redirect, headers, isolation) as
  failures against the same catalogue, so scores are directly comparable.
- **Runner**: `aegis.ps1 baseline` -> stops hardened stack, `docker compose -p aegis-baseline -f
  compose.baseline.yaml up -d --build`, waits for health, runs audit `--mode baseline` ->
  `reports/before.json` + `reports/before.md`, tears baseline down. `aegis.ps1 audit` -> hardened
  -> `reports/after.json` + `reports/after.md`. `aegis.ps1 evidence` runs both in order and then
  generates `reports/score.md`.
- **`reports/score.md`** generation: `audit/compare.py` reads `before.json`/`after.json` and writes
  a per-category table (pass/total before -> after, delta), the overall score delta, and the list
  of checks that flipped fail->pass. Deterministic output (stable ordering) so git diffs are clean.
- **README evidence block**: a 10-15 line table (score before/after, TLS, headers, exposure,
  brute-force ban) with links to `reports/after.md` and `reports/score.md`. Generated numbers
  only - no hand-waving.

## Files owned by this phase

- `compose.baseline.yaml`, `edge-baseline/Dockerfile`, `edge-baseline/nginx.conf`,
  `edge-baseline/site/index.html`, `edge-baseline/site/.env` (fake fixture, no real secret)
- `audit/compare.py`, `audit/checks_*.py` baseline-mode branches (coordinate with phase 5)
- `aegis.ps1`: `baseline`, `evidence`; `Makefile` mirrors
- `reports/score.md` (generated), `README.md` evidence section (shared with phase 7 - Dev B drafts,
  Dev A edits docs)
- `docs/BASELINE.md`

## Implementation Steps

1. `edge-baseline/nginx.conf`: mirror the hardened layout but with every control deliberately
   off; enable `autoindex on;`, `server_tokens on;`, TLS `TLSv1 TLSv1.1 TLSv1.2 TLSv1.3`,
   default ciphers; `location /` root `/srv`; document each "insecure on purpose" line with a
   comment and the audit ID it should trip.
2. `compose.baseline.yaml`: `name: aegis-baseline`; services `edge-baseline` (ports 8080, 8443),
   `app` (build `./app`, ports 3001:3080, env `API_TOKEN` from `.env`); network `baseline-net`.
   Add a bright `BASELINE` marker in the served page.
3. Add `--mode baseline` port/expectation tables to the audit (only the table, not new checks).
4. `aegis.ps1 baseline` with strict sequencing and a `finally`-style teardown so a failed audit
   never leaves the baseline stack running. Verify `docker ps --filter name=aegis` after.
5. Run `baseline` -> inspect `reports/before.json`: every intended control must show `fail`
   (if HDR-01 passes on the baseline, the check is broken, not the baseline).
6. Run hardened `audit` -> `reports/after.json` must be `PASS`.
7. Write `audit/compare.py` + `reports/score.md`; make output deterministic.
8. Fill the README evidence block from generated numbers; add `docs/BASELINE.md` with the
   "why we show an insecure stack" caveat and exact teardown proof.

## Todo

- [x] P6-01 `edge-baseline/` deliberately insecure config with control-by-control comments
- [x] P6-02 `compose.baseline.yaml` isolated project + ports 8080/8443/3001
- [x] P6-03 Audit `--mode baseline` expectations
- [x] P6-04 `aegis.ps1 baseline` with guaranteed teardown
- [x] P6-05 `reports/before.json` shows the expected failures
- [x] P6-06 `reports/after.json` verdict PASS
- [x] P6-07 `audit/compare.py` -> `reports/score.md` (deterministic)
- [x] P6-08 README evidence block + `docs/BASELINE.md`

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| Before score lower | `reports/score.md` | hardened score > baseline score by >= 40 points |
| Baseline fails the right checks | before.json | HDR-01, TLS-01/02, NET-02, HTTP-01, HTTP-04, HDR-08 are `fail` |
| Hardened passes all critical/high | after.json | verdict `PASS` |
| No baseline leftovers | `docker ps -a --filter name=aegis-baseline` and `docker network ls` | empty |
| Ports released | `Test-NetConnection localhost -Port 3001` | false after teardown |
| Deterministic | run `evidence` twice, `git diff reports/score.md` | only timestamp lines differ |
| No real secrets in fixture | grep fixture | fake values only |

## Risks & Security

- **Accidentally leaving the baseline running** on a public host would be a real exposure.
  It only binds localhost on this dev machine; `aegis.ps1 baseline` tears it down in a `finally`
  block, and `docs/BASELINE.md` says never to deploy `compose.baseline.yaml` to a server.
- **Port conflicts with hardened stack**: baseline uses 8080/8443 too, so hardened must be
  stopped first; the runner enforces order and fails loudly if hardened is still up.
- **Check "passes" on baseline** because of environment quirks (e.g. proxy intercepting 8443):
  inspect evidence strings, not just statuses.
- **Rate-limit-burst test on baseline** may not trip 429 (that is a pass only for hardened);
  baseline-mode treats HTTP-08 as fail with evidence "no rate limit configured".

## Next

Phase 7 reuses `reports/after.md` in the README and ARCHITECTURE docs; phase 8 uploads all three
report files as CI artifacts and asserts `reports/after.json` verdict is PASS.
