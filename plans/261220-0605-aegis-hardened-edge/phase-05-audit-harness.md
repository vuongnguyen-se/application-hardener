---
title: "Phase 5: Audit Harness (Compliance as Code)"
status: todo
---

# Phase 5: Audit Harness (Compliance as Code)

**Owner**: Dev B - **Estimate**: 8h - **Depends on**: phases 2, 3 (and 4 for SSH/LOG checks) - **Blocks**: phases 6, 7, 8

## Overview

Build the proof engine. `audit/aegis_audit.py` probes the running stack from the outside,
evaluates every hardening claim as a named check, and emits both JSON (for CI and diffs) and a
Markdown report (for humans). Python 3.12 **standard library only** - no nmap, no pip, no
network pulls. Each check has a stable ID, a severity, a pass/fail status and an evidence string.

This is the artifact that turns "I configured Nginx" into "I can prove the server is hard".

## Report schema (frozen in phase 1, restated here)

```json
{
  "target": "localhost",
  "mode": "hardened",
  "generatedAt": "2026-12-20T06:30:00Z",
  "tool": {"name": "aegis-audit", "version": "0.1.0"},
  "summary": {"total": 34, "pass": 33, "fail": 1, "skip": 0, "score": 97, "verdict": "PASS"},
  "results": [
    {"id": "TLS-01", "title": "TLS 1.0 is refused", "category": "TLS",
     "severity": "high", "status": "pass", "evidence": "handshake failed: protocol version"}
  ]
}
```

`verdict` is `PASS` only when no `critical` or `high` check failed.

## Check catalogue

| ID | Severity | Asserts |
|----|----------|---------|
| NET-01 | critical | Only expected host ports are reachable (80/443/8080/8443/2222 per mode) |
| NET-02 | critical | App port 3080 is NOT reachable from the host (3080 is free on the host, so a refusal is real evidence) |
| NET-03 | high | Common datastore ports closed on host: 5432, 3306, 6379, 27017, 9200, 11211 |
| NET-04 | high | SSH port reachable (hardened) / absent (baseline) |
| TLS-01 | high | TLS 1.0 handshake refused |
| TLS-02 | high | TLS 1.1 handshake refused |
| TLS-03 | critical | TLS 1.2 handshake succeeds |
| TLS-04 | high | TLS 1.3 handshake succeeds |
| TLS-05 | high | Certificate verifies against the provided CA and matches `localhost`/`aegis.local` |
| TLS-06 | medium | Certificate has >= 14 days validity and key >= 2048-bit RSA or EC |
| HDR-01 | high | `Strict-Transport-Security` >= 6 months |
| HDR-02 | high | `Content-Security-Policy` present and restrictive (`default-src 'none'`) |
| HDR-03 | medium | `X-Content-Type-Options: nosniff` |
| HDR-04 | medium | `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'` |
| HDR-05 | medium | `Referrer-Policy: no-referrer` |
| HDR-06 | low | `Permissions-Policy` present |
| HDR-07 | low | `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` |
| HDR-08 | high | `Server` header contains no version number |
| HDR-09 | medium | No `X-Powered-By` |
| HTTP-01 | high | Plain HTTP returns 308 redirect to `https://` |
| HTTP-02 | high | `/.env`, `/.git/config` return 404 |
| HTTP-03 | medium | `/wp-login.php`, `/phpmyadmin`, `/xmlrpc.php` return 404 |
| HTTP-04 | high | `TRACE`, `PUT`, `DELETE` return 405 |
| HTTP-05 | low | Unknown route returns JSON 404 without stack trace |
| HTTP-06 | high | `POST /api/items` without token returns 401 |
| HTTP-07 | medium | Body > 1 MiB returns 413 |
| HTTP-08 | high | Burst over the rate limit returns 429 |
| HTTP-09 | medium | Error bodies do not contain stack traces (`Traceback`, `at Object`, `Error:`) |
| ISO-01 | critical | From bastion: `GET http://app:3080/api/health` succeeds |
| ISO-02 | critical | App container has no internet egress (fetch `https://example.com` fails) |
| ISO-03 | high | From edge: `GET http://app:3080/api/health` succeeds |
| LOG-01 | medium | Edge access log has >= 1 line and parses as JSON with `request_id` |
| LOG-02 | high | Access log never contains the `API_TOKEN` value |
| LOG-03 | medium | Bastion fail2ban is running and its sshd jail is active |

Checks that cannot run (e.g. Docker CLI unavailable, baseline mode without bastion) return
`status: "skip"` with a reason, never a silent pass. Checks that touch the Docker network
(`ISO-*`, `LOG-03`) use `docker exec`/`docker compose exec -T` with a 10s timeout.

## Files owned by this phase

- `audit/aegis_audit.py` (CLI + runner + scoring + JSON/MD emission)
- `audit/checks_net.py`, `audit/checks_tls.py`, `audit/checks_headers.py`,
  `audit/checks_http.py`, `audit/checks_isolation.py`, `audit/checks_logs.py`
- `audit/test_audit.py` (unit tests for header evaluation, scoring, JSON schema)
- `aegis.ps1` + `Makefile`: `audit`, `audit:baseline` placeholder targets
- `docs/AUDIT.md` (how checks work, how to add a check, how to interpret results)

## Implementation Steps

1. Define `Check` dataclass and a decorator-based registry; each check returns
   `(status, evidence)` and catches its own exceptions -> `fail` or `skip` with the error text.
2. **Net**: `socket.create_connection((host, port), timeout=1.5)`; expected open/closed table per
   mode; only probe a fixed port list (no slow full range scan).
3. **TLS**: `ssl.SSLContext` with `minimum_version`/`maximum_version` per probe; for the
   verify check use `create_default_context(cafile=ca)` and `check_hostname`; for refusal checks
   use `SECLEVEL=0` legacy ciphers to attempt TLS 1.0/1.1 so "refused" is a real negotiation
   failure, not a Python-side block. Read cert via `getpeercert()` for expiry/key size.
4. **Headers**: one HTTPS GET to `/api/health`, lowercase header map; each HDR check is a pure
   function over the map (unit-testable without a network).
5. **HTTP**: `http.client` with `HTTPSConnection(context)`; raw `PUT`/`TRACE`; 1.1 MiB body
   generated in memory; burst of `RATE_LIMIT_BURST` (default 25) requests with a tiny delay to
   trigger 429 within the 10-request burst window; ensure the app token from `--token`/env is
   used for the positive control in HTTP-06 (`401` without, `201` with).
6. **Isolation**: `docker exec aegis-bastion wget -T3 -qO- http://app:3080/api/health` etc.;
   egress check `docker exec aegis-app node -e "fetch('https://example.com')..."` expecting
   non-zero. Skip cleanly if container is absent.
7. **Logs**: `docker compose exec -T edge cat /var/log/nginx/access.log`; parse JSON; search the
   literal token value from env for LOG-02; `docker exec aegis-bastion fail2ban-client status sshd`.
8. Scoring: weights critical=5, high=3, medium=2, low=1; `score = round(100 * earned / possible)`
   with skipped checks excluded from both sides; verdict rule above.
9. Markdown report: header (target, mode, date, version), score block, failures first with
   evidence and a one-line remediation hint, then full table grouped by category.
10. `--out` JSON path, `--md` Markdown path; exit 0 only if verdict PASS (configurable
    `--no-fail`). Unit tests with synthetic header maps and result lists.

## Todo

- [ ] P5-01 Registry, Check model, JSON schema, exit codes
- [ ] P5-02 NET-01..04
- [ ] P5-03 TLS-01..06 (incl. real TLS 1.0/1.1 refusal with legacy SECLEVEL)
- [ ] P5-04 HDR-01..09 pure header functions
- [ ] P5-05 HTTP-01..09 (redirect, blocked paths, methods, 401/201, 413, 429, no stack traces)
- [ ] P5-06 ISO-01..03 + LOG-01..03 via Docker CLI with skip handling
- [ ] P5-07 Score + Markdown report with remediation hints
- [ ] P5-08 `audit/test_audit.py` green (`python -m unittest discover -s audit -p "test_*.py"`)
- [ ] P5-09 `docs/AUDIT.md`

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| Unit tests | `python -m unittest discover -s audit -p "test_*.py"` | OK, 0 failures |
| Runs hardened | `.\aegis.ps1 audit` | exit 0, verdict PASS, `reports/after.json` written |
| Schema stable | open JSON | keys match the schema above exactly |
| Regression caught | manually add `add_header X-Frame-Options SAMEORIGIN` to one location or comment out HSTS, re-run | verdict FAIL, HDR-01/HDR-04 reported with evidence |
| Tokens never printed | search report for token value | no match |
| Missing container is safe | stop bastion, re-run | ISO/LOG checks `skip`, exit code reflects only real failures |

## Risks & Security

- **False confidence** if a check passes for the wrong reason (e.g. connection refused counted
  as "TLS 1.0 refused"). Mitigation: TLS-03/04 positive controls must pass, otherwise TLS-01/02
  fail with `cannot confirm: TLS 1.2 endpoint unreachable`.
- **Rate-limit check leaves you throttled** for a few seconds; the audit runs near the end and
  waits for the burst window before final checks; documented in `docs/AUDIT.md`.
- **Fail2ban could ban the auditor** if it watches edge limits. It does not (it watches bastion
  sshd only), so HTTP bursts are safe. If that ever changes, add the host IP to `ignoreip`.
- **Token in `--token` argument** can appear in process listings; prefer the env var path and
  never echo the token in output.

## Next

Phase 6 uses the `--mode baseline` expectations; phase 8 runs the same command in CI.
