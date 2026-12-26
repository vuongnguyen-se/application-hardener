---
title: "Phase 7: Observability, Threat Model & Runbook"
status: in-progress
---

# Phase 7: Observability, Threat Model & Runbook

**Owner**: Dev A - **Estimate**: 7h - **Depends on**: phases 2-6 - **Blocks**: phase 8

## Overview

Close the loop between "configured" and "operated". Add lightweight traffic analysis over the
edge access log, then write the three documents that make this a credible project rather than a
config dump: architecture with trust boundaries, a STRIDE threat model that maps every threat to
a control and a check ID, and a runbook for the failures that actually happen (expired cert,
banned IP, lost key, suspected compromise).

## Requirements

- **`audit/logwatch.py`** (stdlib only): reads the edge access log via
  `docker compose exec -T edge cat /var/log/nginx/access.log` (fallback `--file`), parses JSON
  lines, and writes `reports/traffic.md` with:
  - request volume by hour, status-class distribution (2xx/3xx/4xx/5xx)
  - top 10 client IPs, top 10 paths, top user agents
  - counts of `401`, `405`, `413`, `429` (the controls firing)
  - scanner/bot fingerprint hits (path or UA matching the blocked list)
  - a "what this means" line per section, and an explicit "no PII is extracted" note
- **`aegis.ps1 traffic`** target wraps it; `docs/OBSERVABILITY.md` explains the signal-to-action
  path and states plainly that fail2ban on the edge is the production next step, with the exact
  jail config (not enabled in the lab to avoid banning the auditor).
- **Observability stack** (in scope, confirmed) - `compose.observability.yaml`, opt-in via
  `docker compose --profile obs`. Three services, all on a dedicated `obs-net` bridge:
  - `loki` (`grafana/loki:3.x`, single-binary, filesystem storage in named volume `loki-data`,
    `127.0.0.1:3100` bound, 14-day retention)
  - `promtail` (`grafana/promtail:3.x`, **no Docker socket**): mounts `edge-logs` and
    `bastion-logs` read-only and ships them by static scrape config (`__path__`), JSON pipeline
    parses nginx access-log fields (phase 2 defines the JSON keys; freeze them here:
    `ts`, `request_id`, `remote_addr`, `method`, `uri`, `status`, `upstream_time`, `ua`)
  - `grafana` (`grafana/grafana-oss:11.x`, `127.0.0.1:3002` because host `3000` is taken by
    `halora-api`, admin password from `GRAFANA_ADMIN_PASSWORD` in `.env`, anonymous access off,
    provisioned Loki datasource + one "Aegis edge" dashboard JSON: 4xx/5xx rate, 429/401/405
    counters, top paths, top UAs)
  - `aegis.ps1 obs-up` / `obs-down` / `obs-status` wrap `--profile obs`; `docs/OBSERVABILITY.md`
    shows the signal->action table, how to open Grafana, the dashboard, and the explicit note
    that logs contain client IPs and request paths (lab data only, retention 14d).
- **`docs/ARCHITECTURE.md`**: Mermaid diagrams (context, container, request sequence), trust
  boundaries table, component responsibilities, port/network tables, failure modes, and the
  frozen contracts from phase 1. Must match `compose.yaml` exactly.
- **`docs/THREAT-MODEL.md`**: assets (token, app data, host keys, CA key), actors (internet
  scanner, compromised app, malicious insider, host compromise), trust boundaries, and a STRIDE
  table where every row has: threat -> control -> check ID (or "accepted") -> residual risk.
  Include the three accepted risks: token in env, self-signed CA, no WAF.
- **`docs/RUNBOOK.md`**: numbered procedures with exact commands for:
  1. certificate expiring / expired (regenerate leaf, reload edge, verify)
  2. lost or rotated SSH key (`keys --force`, update `authorized_keys`, verify old key fails)
  3. your IP banned by fail2ban (unban, verify, root-cause)
  4. edge unhealthy (logs, `nginx -t`, config rollback, restart)
  5. suspected app compromise (isolate: `docker network disconnect`, capture logs, rebuild)
  6. secret rotation (`API_TOKEN` change, restart app, re-run audit)
  7. disk/log growth (volume usage, truncate, rotation plan)
  8. full rebuild from zero (the "clean machine" test)
- **`docs/DECISIONS.md`**: ADR entries (context/decision/consequences) for: unprivileged Nginx;
  local CA instead of Let's Encrypt; zero-dependency Node; bastion instead of exposing app SSH;
  fail2ban on bastion only; token in env; no database; no WAF.
- **`docs/DOCKER-UFW.md`**: the classic gotcha - published container ports bypass host UFW
  because Docker inserts rules in `DOCKER-USER`/nat before UFW's chain. Include the local proof
  (only edge publishes; app unreachable) and the production fix (explicit `DOCKER-USER` rules,
  `ufw-docker`, or bind published ports to `127.0.0.1`).
- **`SECURITY.md`** (scope, reporting, lab-only disclaimer) and **`CONTRIBUTING.md`** (branch
  naming, task IDs, PR checklist, ownership matrix, review rules).

## Files owned by this phase

- `audit/logwatch.py`, `docs/OBSERVABILITY.md`, `docs/ARCHITECTURE.md`, `docs/THREAT-MODEL.md`,
  `docs/RUNBOOK.md`, `docs/DECISIONS.md`, `docs/DOCKER-UFW.md`, `SECURITY.md`, `CONTRIBUTING.md`
- `compose.observability.yaml`, `observability/loki/loki-config.yml`,
  `observability/promtail/promtail-config.yml`, `observability/grafana/provisioning/**`,
  `observability/grafana/dashboards/aegis-edge.json`
- `aegis.ps1`: `traffic`, `obs-up`, `obs-down`, `obs-status`, `status` enrichment (cert days
  left, active banaction, score from `reports/after.json` if present)
- `compose.yaml`: declare named volumes `edge-logs`, `bastion-logs` if not already declared in
  phase 4 (coordinate - phase 4 owns the volume names)
- `.env.example`: `GRAFANA_ADMIN_PASSWORD`, `GRAFANA_PORT`
- `README.md`: final structure (Dev B owns the evidence block; coordinate)

## Implementation Steps

1. `audit/logwatch.py` with `--file` and `--docker` sources, tolerant JSON parsing (skip
   non-JSON lines with a count), deterministic Markdown output, and a `--since` filter.
2. Wire `aegis.ps1 traffic`; generate a real `reports/traffic.md` from a session that includes
   the audit burst so 429/405 rows exist.
3. Write `ARCHITECTURE.md` diagrams in Mermaid; validate by rendering (VS Code preview or
   `docker run --rm -v ${PWD}:/w minlag/mermaid-cli`), keep the source in the file.
4. Write `THREAT-MODEL.md`; cross-check every control against a real check ID from phase 5.
   Any control without a check gets either a check (raise to Dev B) or an explicit "accepted".
5. Write `RUNBOOK.md`; **execute each procedure once** and paste the actual output as evidence.
   A runbook step that was never run is a liability.
6. Write `DECISIONS.md`, `DOCKER-UFW.md`, `SECURITY.md`, `CONTRIBUTING.md`.
7. Enrich `aegis.ps1 status`: container health, cert days remaining (openssl in container),
   active banaction, last audit verdict.
8. Build the `obs` profile: `compose.observability.yaml` (`loki`, `promtail`, `grafana` on
   `obs-net`, volumes `loki-data`, `edge-logs:ro`, `bastion-logs:ro`), Loki config (filesystem,
   retention 336h, `auth_enabled: false` on loopback publish), Promtail static scrape of
   `/var/log/nginx/access.log` (JSON pipeline -> labels `job=nginx`, keep `status`, `path`,
   `request_id`, `remote_addr` in structured metadata - do not make high-cardinality labels such
   as IP or request_id into Loki index labels), Grafana provisioning of the Loki datasource +
   dashboard JSON, and `aegis.ps1 obs-up/obs-down/obs-status`.
9. Verify: `--profile obs` up, generate traffic (`audit` burst + a few dotfile probes), query
   Loki HTTP API (`/loki/api/v1/query_range?query={job="nginx"}`) -> lines returned; open
   `http://127.0.0.1:3002` and confirm the dashboard shows the 429 spike. No Docker socket is
   mounted anywhere (`docker inspect` grep `docker.sock` -> empty).
10. Final README pass: what/why, quickstart (5 commands), architecture image, evidence table,
    threat model summary, "what I would do next" (production gaps).

## Todo

- [x] P7-01 `audit/logwatch.py` + `reports/traffic.md`
- [x] P7-02 `aegis.ps1 traffic` + `status` enrichment
- [x] P7-03 `docs/ARCHITECTURE.md` with Mermaid + trust boundaries
- [x] P7-04 `docs/THREAT-MODEL.md` STRIDE -> control -> check ID
- [x] P7-05 `docs/RUNBOOK.md` with 8 executed procedures
- [x] P7-06 `docs/DECISIONS.md` ADRs
- [x] P7-07 `docs/DOCKER-UFW.md` gotcha + local proof
- [x] P7-08 `SECURITY.md` + `CONTRIBUTING.md`
- [ ] P7-09 README final pass
- [x] P7-10 `compose.observability.yaml`: Loki + Alloy (replaces end-of-life Promtail) (volume-only, no socket) + Grafana provisioning + dashboard, behind `--profile obs`
- [x] P7-11 `aegis.ps1 obs-up/obs-down/obs-status` + verify dashboard shows the 429 spike and Loki returns nginx lines

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| Traffic report | `.\aegis.ps1 traffic` | `reports/traffic.md` with all 6 sections, non-zero data |
| Diagrams valid | Mermaid render | no syntax error |
| Every control mapped | grep `docs/THREAT-MODEL.md` for check IDs | every `HDR-`/`TLS-`/`HTTP-`/`ISO-` control has an ID or "accepted" |
| Runbook executed | each procedure | actual command output pasted, no TBD |
| Status useful | `.\aegis.ps1 status` | health + cert days + banaction + last verdict in one screen |
| Docs links | `grep -r "](" docs README.md` | no broken relative links (manual pass) |
| Obs profile healthy | `.\aegis.ps1 obs-up; .\aegis.ps1 obs-status` | loki, promtail, grafana healthy |
| Logs reach Loki | `curl "http://127.0.0.1:3100/loki/api/v1/query_range?query=%7Bjob%3D%22nginx%22%7D&limit=5"` | `success` and >= 1 line |
| Dashboard provisioned | open `http://127.0.0.1:3002` as admin | "Aegis edge" dashboard shows panels with data |
| No socket mount | `docker inspect` on obs containers | no `docker.sock` |
| Default stays light | `docker compose ps` without `--profile obs` | only edge/app/bastion (no obs) |

## Risks & Security

- **Docs drift from compose**: any port/network change must update `ARCHITECTURE.md` in the same
  PR. Phase 8 CI greps the port table against `compose.yaml` as a cheap guard.
- **Observability stack expands attack surface**, but the design avoids the worst part: Promtail
  reads log volumes directly, so **no Docker socket is mounted**. Still opt-in, Grafana bound to
  `127.0.0.1:3002`, anonymous access off, and the obs profile is not enabled by default in CI
  (only `--profile obs config -q` validation runs).
- **Loki label cardinality**: never put `remote_addr`/`request_id` in index labels; use structured
  metadata or line fields. High-cardinality labels are the classic way to melt Loki.
- **Log content**: access logs contain client IPs and paths. Lab-only data, 14-day retention,
  documented in `docs/OBSERVABILITY.md`.
- **Threat model theater**: a STRIDE table with no check IDs is decoration. The gate above
  ("every control mapped") exists to prevent that.

## Next

Phase 8 wires CI around these commands and publishes the release.
