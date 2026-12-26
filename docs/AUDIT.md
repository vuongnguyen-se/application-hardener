# Aegis Audit Harness

`audit/aegis_audit.py` evaluates 34 hardening checks against the local Aegis loopback lab
using Python standard library modules only (target runtime: Python 3.12; kept compatible with
Python 3.11+ and zero `pip` packages).

## Scope and safety

- Targets are restricted to loopback lab addresses: `localhost`, `127.0.0.1`, and `::1`.
- For `localhost`, TCP connects to `127.0.0.1` while HTTP Host and TLS SNI retain `localhost`.
- Fixed port checks only (no wide port scans or network discovery).
- `--insecure` is rejected in `hardened` mode; ordinary HTTPS certificate verification stays on.
- `--out` and `--md` must resolve to distinct paths (rejected with exit `2` before overwriting).
- `API_TOKEN` is read from the environment first so secrets do not appear in process listings.
  `--token` is accepted for compatibility, and CLI error messages never echo raw argument values.
  Evidence and reports redact the literal token and any `Bearer <value>` substring.
- Reports are written atomically via temporary sibling files and `os.replace`.

## Setup

1. Ensure Python 3.12 is installed (sign-off requires a Python 3.12 run; check with `python --version`).
2. Copy `.env.example` to `.env` and set a real 32+ character `API_TOKEN`.
3. Generate the lab CA (`pki/out/ca.crt`) and bring up the integrated stack (edge, app, bastion).

## Commands

Offline checks (no Docker stack required):

```powershell
python -m compileall audit
python -m unittest discover -s audit -p "test_*.py"
python audit/aegis_audit.py --help
```

Hardened audit run:

```powershell
.\aegis.ps1 audit
```

Linux/WSL equivalent:

```sh
make audit
```

Direct CLI example:

```powershell
$env:API_TOKEN = "<your-lab-token>"
python audit/aegis_audit.py --mode hardened --out reports/after.json --md reports/after.md
```

`audit:baseline` is a placeholder that exits `2` until Phase 6 adds `compose.baseline.yaml`
and baseline stack orchestration.

### CLI flags

| Flag | Default | Description |
| --- | --- | --- |
| `--target` | `localhost` | Loopback target (`localhost`, `127.0.0.1`, `::1`). |
| `--mode` | `hardened` | Expectation profile (`hardened` or `baseline`). |
| `--ca` | `pki/out/ca.crt` | Required file in hardened mode. A missing CA exits with code 2. |
| `--token` | env `API_TOKEN` | Bearer token for `HTTP-06` and `LOG-02` (prefer env var). |
| `--insecure` | off | Allow unverified TLS probes (`--mode baseline` only). |
| `--out` | `reports/after.json` (`before.json` in baseline) | JSON report path. |
| `--md` | `reports/after.md` (`before.md` in baseline) | Markdown report path. |
| `--no-fail` | off | Exit `0` even when verdict is `FAIL` (fatal errors still exit `2`). |
| `--http-port` | env `EDGE_HTTP_PORT` or `8080` | Edge HTTP port override (1-65535). |
| `--https-port` | env `EDGE_HTTPS_PORT` or `8443` | Fixed at 8443. Other values are rejected. |
| `--ssh-port` | env `BASTION_SSH_PORT` or `2222` | Bastion SSH port override (1-65535). |
| `--rate-limit-burst` | env `RATE_LIMIT_BURST` or `25` | Requests sent by `HTTP-08` (1-200). |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Verdict `PASS`, or valid run with `--no-fail`. |
| `1` | Verdict `FAIL` (any critical skip, critical/high failure, or all checks skipped). |
| `2` | Invalid configuration, unsafe target, invalid `--insecure`, registry error, unexpected runner exception, or write error. |

## Side effects

- Before the burst, the first explicit API 429 triggers one 22-second wait and one retry.
  The entire run shares this wait. A remaining 429 skips the affected check and records
  the request label and status. A throttled health control skips HTTP-04 through HTTP-08.
  Independent failures still count. Burst requests and ambiguous POST errors never retry.
  LOG-02 still checks for token leaks even when HTTP-06 lacks a confirmed 201.
- `HTTP-06` requires 401 for both missing and random invalid credentials, then sends one authorized `POST /api/items` with `{"title":"aegis-audit-probe"}` when
  `API_TOKEN` is set. Run against disposable lab data; if the 500-item store is full, `HTTP-06`
  fails with an explicit HTTP `409` diagnostic. Each successful run consumes one slot.
  The lab starts with two items and exposes no delete endpoint. Use a fresh disposable stack
  for repeated acceptance runs. The audit never resets application data.
- `HTTP-08` runs last and sends up to `RATE_LIMIT_BURST` requests (default 25) to `/api/health`.
  Your loopback client can remain rate-limited briefly afterward; allow the burst window to
  recover before repeating the audit. If the very first burst request returns `429`, `HTTP-08`
  returns `skip` rather than a false result.
- Fail2ban watches bastion SSH only, not edge HTTP bursts.

## Report schema and scoring

Top-level JSON keys: `target`, `mode`, `generatedAt` (UTC ISO-8601 `Z`), `tool`
(`{"name": "aegis-audit", "version": "0.1.0"}`), `summary`, and `results`.

Weights: `critical=5`, `high=3`, `medium=2`, `low=1` across 34 checks
(5 critical, 16 high, 10 medium, 3 low = **96 possible points** before skips).

```text
score = round_half_up(100 * passed_weight / evaluated_weight)
```

Skipped checks are excluded from both numerator and denominator. A critical skip forces FAIL even at 100 points. Ties round up (62.5 becomes 63). Unexpected exceptions in critical or high checks count as failures.

- 1 `high` failure (93 / 96): `score = 97`, `verdict = "FAIL"`.
- 1 `medium` failure (94 / 96): `score = 98`, `verdict = "PASS"`.
- All checks skipped (0 / 0): `score = null`, `verdict = "FAIL"` (no fabricated percentage).

`PASS` requires all critical checks to pass and no high check to fail. Unexplained skips of mandatory checks
should still be treated as incomplete evidence during manual review.

## Modules and check order

| Order | Module | IDs | Notes |
| --- | --- | --- | --- |
| 1 | `audit/checks_net.py` | `NET-01..04` | 3s TCP probes on fixed ports; requires explicit `refused` (timeouts `skip`), checks loopback Docker bindings, container health, bastion ownership and the SSH-2.0 banner. |
| 2 | `audit/checks_tls.py` | `TLS-01..06` | Modern controls first; `SECLEVEL=0` legacy probes (EOF/unrecognized errors `skip`, only protocol alerts `pass`); pure-stdlib DER leaf SPKI check. |
| 3 | `audit/checks_http.py` | `HTTP-01..09` | No redirect following; `HTTP-07` rejects upstream `413` and verifies edge log `upstream_time`; `HTTP-08` requires `200 ok` control before/at burst start. |
| 4 | `audit/checks_headers.py` | `HDR-01..09` | Pure functions aggregated across all observed HTTPS responses; `HDR-04` uses `X-Frame-Options: DENY` OR CSP `frame-ancestors 'none'`. |
| 5 | `audit/checks_isolation.py` | `ISO-01..03` | 10s Docker timeout; `ISO-01/03` require HTTP `200` + `status=ok`; `ISO-02` separates TLS/timeout/tool errors and runs an external `https://example.com` control. |
| 6 | `audit/checks_logs.py` | `LOG-01..03` | Correlates current `request_id` (no stale pass); `LOG-02` flags token leaks immediately and requires matched `201` auth POST `request_id` to pass. |

## Adding a check

1. Choose the category module and add a pure helper plus check function taking `AuditContext`
   and returning `(status, evidence)` where `status` is `pass`, `fail`, or `skip`.
2. Register the check inside that module's `register(registry)` function with
   `registry.check(id, title, category, severity, remediation=...)`.
3. Update `EXPECTED_CHECK_IDS` in `audit/aegis_audit.py` so catalogue validation enforces exact
   coverage and rejects missing or duplicate IDs.
4. Add unit tests in `audit/test_audit.py` covering pass, fail, and unavailable/skip cases.
5. Never import `aegis_audit` at module import time or perform I/O during import.

## Troubleshooting

- **`TLS-01`/`TLS-02` report `skip`**: Local OpenSSL/Python refused to construct a TLS 1.0/1.1
  client context with `DEFAULT:@SECLEVEL=0`, or the handshake returned EOF / an unrecognized SSL
  error instead of an explicit server protocol-version alert.
- **`HDR-04` OR semantics**: Passes when `X-Frame-Options: DENY` OR CSP `frame-ancestors 'none'`
  is present (noting any weaker `X-Frame-Options` overridden by CSP). Adding `add_header
  X-Frame-Options SAMEORIGIN` inside an Nginx location still fails because Nginx drops inherited
  CSP and HSTS headers.
- **`HTTP-07` edge log corroboration**: Rejects upstream app `413` JSON responses and checks the
  matching edge access log row has empty `upstream_time`; if the log or `X-Request-ID` is absent,
  `HTTP-07` returns `skip`.
- **`ISO-02` external control**: Checks `https://example.com` from the auditor host so an offline
  host or DNS outage produces `skip` instead of falsely proving container isolation.
  A timed-out fetch counts as blocked only with explicit local health success, internal-only
  Docker networks and a successful external control. Docker execution timeouts still skip.
- TLS-06 may read a rejected leaf in a separate metadata-only handshake. This sends no HTTP
  request or credentials and cannot satisfy TLS-01 through TLS-05.
- HDR-06 checks the three disabled features in the shared Edge snippet. HDR-07 requires
  both COOP and CORP to be `same-origin`.
- **`TLS-01`/`TLS-02` report `cannot confirm: TLS 1.2/1.3 endpoint unreachable`**: Start the edge
  and verify `EDGE_HTTPS_PORT` before re-running.
- **`TLS-06` leaf key parsing**: Reads the served leaf DER `SubjectPublicKeyInfo` directly
  (EC P-256/384/521, Ed25519/Ed448, or RSA >= 2048-bit). It never infers key size from the
  negotiated cipher or the CA certificate.
- **`HTTP-08` reports `skip`**: Wait for the rate-limit burst window to drain and re-run.
- **`NET-01`/`NET-03` report a host collision**: Inspect whether another local service holds
  port 80/443 or a datastore port; the probe reports non-Aegis listeners without attributing
  them to Aegis.
- **`ISO-*`/`LOG-*` report `skip`**: Docker CLI is unavailable, the daemon is stopped, or the
  target container (`aegis-edge`, `aegis-app`, `aegis-bastion`) is missing/stopped.
- **`HTTP-06` reports `409`**: Reset the disposable lab app container (`POST /api/items` store
  limit is 500 items).
- **`--insecure` rejected**: Expected in `hardened` mode; only valid with `--mode baseline`.
- **Mode semantics note**: `NET-04` currently reports an absent bastion SSH listener as `fail`
  in `baseline` mode so Phase 6 before/after scores remain directly comparable. Confirm final
  baseline skip/fail rules with Dev A before freezing Phase 6.

## Evidence handling

- Do not commit `reports/*.json` generated from real tokens or local collisions without review.
- Keep fixtures separate from real `reports/after.json` and `reports/after.md` outputs.
- Always check `generatedAt` and container state in CI so a stale `PASS` file is never reused
  after a fatal error.
