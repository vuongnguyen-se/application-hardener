# Aegis Baseline Lab (Deliberately Insecure, Lab-Only)

> **WARNING: DO NOT DEPLOY `compose.baseline.yaml` OR `edge-baseline/` TO A PUBLIC, SHARED, OR PRODUCTION HOST.**
>
> This configuration disables TLS, header, method, rate-limit, dotfile, and network-isolation
> controls on purpose so Phase 6 can compare an unhardened baseline against the hardened Aegis
> edge using the same application source and leaf certificate. All bindings stay on loopback
> (`127.0.0.1`), and all fixture data is synthetic with no real secrets.
>
> **Token isolation:** `compose.baseline.yaml` requires a dedicated disposable
> `BASELINE_API_TOKEN` (mapped into `app`'s `API_TOKEN` inside the container) and refuses to
> fall back to hardened `API_TOKEN`. The runner (`audit/evidence_runner.py`) supplies
> that same one-time `BASELINE_API_TOKEN` to the baseline audit client subprocess without logging
> or persisting it in `.env`, reports, or snapshots.

## 1. 34-ID Comparison Matrix

> **Design expectation only — NOT measured data.** See the [generated score report](../reports/score.md)
> for measured results and the [README](../README.md#evidence-baseline-vs-hardened) for the host.

Catalogue parity matches `audit/aegis_audit.py` exactly: **34 unique IDs**, total weight **96**
(`critical`=5 × 5 = 25, `high`=3 × 16 = 48, `medium`=2 × 10 = 20, `low`=1 × 3 = 3).
No severity is changed and no ID is added or removed.

The **7 mandatory baseline `fail` IDs** required for acceptance are marked **`mandatory`**:
`NET-02`, `TLS-01`, `TLS-02`, `HDR-01`, `HDR-08`, `HTTP-01`, `HTTP-04`. None of these 7 accepts
a `skip` for final sign-off.

| ID | Category | Severity | Related Config | Expected Baseline (before) | Expected Hardened (after) | Allowed Skip Reason |
| --- | --- | --- | --- | --- | --- | --- |
| NET-01 | NET | critical | `compose.baseline.yaml` vs `compose.yaml` (`ports`) | `fail`: app port `3001` is published alongside `8080` and `8443` | Only `8080`, `8443`, `2222` on `127.0.0.1` | Probe timeout/os_error or Docker metadata unavailable (critical skip makes the verdict `FAIL`) |
| NET-02 | NET | critical | `compose.baseline.yaml` `127.0.0.1:3001:3080` vs `compose.yaml` `expose: 3080` | **mandatory** `fail`: host reaches app on `127.0.0.1:3001` | `pass`: port `3080` refused and `aegis-app` healthy without host binding | None for baseline sign-off (**mandatory**); hardened requires running healthy app metadata |
| NET-03 | NET | high | Host loopback datastore ports (`5432`, `3306`, `6379`, `27017`, `9200`, `11211`) | `pass` if no unrelated local listener collides | `pass` if all datastore ports refused | Inconclusive non-refused TCP probe (e.g., timeout) |
| NET-04 | NET | high | `bastion` omitted in baseline vs `compose.yaml` `127.0.0.1:2222:22` | `fail`: bastion SSH absent (`2222` refused; baseline rule) | `pass`: `aegis-bastion` owns `127.0.0.1:2222->22/tcp` with `SSH-2.0-` banner | Inconclusive TCP probe or Docker unavailable to confirm owner |
| TLS-01 | TLS | high | `edge-baseline/nginx.conf` `ssl_protocols` + `DEFAULT:@SECLEVEL=0` vs `edge/nginx.conf` `TLSv1.2 TLSv1.3` | **mandatory** `fail`: TLS 1.0 handshake accepted | `pass`: TLS 1.0 refused with protocol-version alert | None for baseline sign-off (**mandatory**); OpenSSL client unsupported/EOF skips only in non-mandatory diagnostics |
| TLS-02 | TLS | high | `edge-baseline/nginx.conf` `ssl_protocols` + `DEFAULT:@SECLEVEL=0` vs `edge/nginx.conf` `TLSv1.2 TLSv1.3` | **mandatory** `fail`: TLS 1.1 handshake accepted | `pass`: TLS 1.1 refused with protocol-version alert | None for baseline sign-off (**mandatory**); OpenSSL client unsupported/EOF skips only in non-mandatory diagnostics |
| TLS-03 | TLS | critical | Both mount `pki/out/edge.crt` and `edge.key` read-only | `pass`: TLS 1.2 handshake succeeds (same leaf) | `pass`: TLS 1.2 handshake succeeds with ECDHE AEAD cipher | Client lacks TLS 1.2 support (critical skip makes the verdict `FAIL`) |
| TLS-04 | TLS | high | Both enable `TLSv1.3` with the same leaf | `pass`: TLS 1.3 handshake succeeds (same leaf) | `pass`: TLS 1.3 handshake succeeds | Client lacks TLS 1.3 support |
| TLS-05 | TLS | high | Shared `pki/out/edge.crt` + `pki/out/ca.crt` | `pass`: verifies against lab CA for `localhost` and `aegis.local` | `pass`: verifies against lab CA for `localhost` and `aegis.local` | Missing CA file |
| TLS-06 | TLS | medium | Shared leaf SPKI and expiry in `pki/out/edge.crt` | `pass`: same leaf validity (>= 14d) and key strength | `pass`: same leaf validity (>= 14d) and key strength | No leaf certificate DER captured |
| HDR-01 | HDR | high | `edge-baseline/nginx.conf` (omits HSTS) vs `edge/snippets/security-headers.conf` | **mandatory** `fail`: `Strict-Transport-Security` absent | `pass`: `max-age>=15552000` on every HTTPS response | None for baseline sign-off (**mandatory**); missing HTTPS observations in offline runs |
| HDR-02 | HDR | high | `edge-baseline/nginx.conf` (omits CSP) vs `security-headers.conf` | `fail`: `Content-Security-Policy` absent | `pass`: `default-src 'none'` on every HTTPS response | No HTTPS responses collected |
| HDR-03 | HDR | medium | `edge-baseline/nginx.conf` (no `nosniff`) vs `security-headers.conf` | `fail`: non-API static responses lack `X-Content-Type-Options: nosniff` | `pass`: `nosniff` on every HTTPS response (upstream duplicate hidden) | No HTTPS responses collected |
| HDR-04 | HDR | medium | `edge-baseline/nginx.conf` (omits XFO/CSP) vs `security-headers.conf` | `fail`: lacks `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` | `pass`: `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'` | No HTTPS responses collected |
| HDR-05 | HDR | medium | `edge-baseline/nginx.conf` (omits Referrer-Policy) vs `security-headers.conf` | `fail`: `Referrer-Policy` absent | `pass`: `no-referrer` on every HTTPS response | No HTTPS responses collected |
| HDR-06 | HDR | low | `edge-baseline/nginx.conf` (omits Permissions-Policy) vs `security-headers.conf` | `fail`: `Permissions-Policy` absent | `pass`: camera, geolocation, microphone disabled | No HTTPS responses collected |
| HDR-07 | HDR | low | `edge-baseline/nginx.conf` (omits COOP/CORP) vs `security-headers.conf` | `fail`: COOP and CORP absent | `pass`: COOP and CORP both `same-origin` | No HTTPS responses collected |
| HDR-08 | HDR | high | `edge-baseline/nginx.conf` `server_tokens on;` vs `edge/nginx.conf` `server_tokens off;` | **mandatory** `fail`: `Server` header exposes Nginx version | `pass`: `Server` header exposes no version number | None for baseline sign-off (**mandatory**); no HTTPS responses collected |
| HDR-09 | HDR | medium | `app/server.js` (no `X-Powered-By`) + `edge/conf.d/aegis.conf` `proxy_hide_header` | `pass`: shared app does not emit `X-Powered-By` (not artificially faked) | `pass`: `X-Powered-By` absent | No HTTPS responses collected |
| HTTP-01 | HTTP | high | `edge-baseline/nginx.conf` `listen 8080` serves `/srv` vs `edge/conf.d/aegis.conf` `return 308` | **mandatory** `fail`: plain HTTP does not return `308` redirect to `https://...:8443` | `pass`: `308` redirect preserving path and query to `https://...:8443` | None for baseline sign-off (**mandatory**) |
| HTTP-02 | HTTP | high | `edge-baseline/site/env.fixture` copied to `/srv/.env` vs dotfile `location ~ /\.` `404` | `fail`: `/.env` returns `200` with synthetic fixture | `pass`: `/.env` and `/.git/config` return `404` | None expected when edge reachable |
| HTTP-03 | HTTP | medium | `edge-baseline/nginx.conf` (no scanner block) vs `edge/conf.d/aegis.conf` `404` block | `pass` if static paths absent (`404`); check actual response in Sprint C | `pass`: `/wp-login.php`, `/phpmyadmin`, `/xmlrpc.php` return `404` | None expected when edge reachable |
| HTTP-04 | HTTP | high | `edge-baseline/nginx.conf` allows `TRACE` vs `edge/conf.d/aegis.conf` method allowlist `405` | **mandatory** `fail`: `TRACE /api/health` returns `200` (not `405`) | `pass`: `TRACE`, `PUT`, `DELETE` all return `405` | None for baseline sign-off (**mandatory**); hardened may skip only if rate-limited after shared wait |
| HTTP-05 | HTTP | low | Shared `app/server.js` proxied under `/api/` | `pass`: unknown `/api/` route returns JSON `404` without stack trace | `pass`: unknown `/api/` route returns JSON `404` without stack trace | Rate-limited (`429`) after shared recovery wait |
| HTTP-06 | HTTP | high | Shared `app/server.js` bearer auth on `POST /api/items` | `pass` when `API_TOKEN` is valid (shared app enforces 401/201) | `pass`: `401` missing/invalid token, `201` valid token | Missing `API_TOKEN` or persistent `429` after shared recovery wait |
| HTTP-07 | HTTP | medium | `edge-baseline/nginx.conf` (stock default body size, plain-text log) vs `client_max_body_size 1m` + JSON log | `skip` (no JSON `request_id` edge log to verify edge origin) or `fail` if proxied upstream | `pass`: edge rejects 1.1 MiB with `413` and empty `upstream_time` in JSON log | Missing edge JSON log, missing `X-Request-ID`, or persistent `429` |
| HTTP-08 | HTTP | high | `edge-baseline/nginx.conf` (no `limit_req`/`limit_conn`) vs `edge/nginx.conf` `30r/m burst=10` | `fail`: burst of 25 requests triggers no `429` | `pass`: `200 ok` control followed by `429` during burst | Health probe unavailable or `burst_1` already `429` |
| HTTP-09 | HTTP | medium | Shared `app/server.js` and stock Nginx error bodies | `pass` if no stack-trace markers appear in observed `>= 400` responses | `pass`: no stack-trace markers in error bodies | No error responses (`>= 400`) observed |
| ISO-01 | ISO | critical | `bastion` omitted in `compose.baseline.yaml` vs `compose.yaml` `bastion` on `app-net` | `skip`: bastion container absent in baseline (not converted to `fail`) | `pass`: bastion reaches `http://app:3080/api/health` (`200 ok`) | Container missing/stopped/unavailable or Docker timeout (critical skip makes the verdict `FAIL`) |
| ISO-02 | ISO | critical | `compose.baseline.yaml` `baseline-net` (non-internal bridge) vs `compose.yaml` `app-net` (`internal: true`) | `fail`: `app` attached to non-internal `baseline-net` | `pass`: egress blocked, external control ok, internal-only network | Docker/node unavailable, local health control failed, or external control offline |
| ISO-03 | ISO | high | `edge-baseline` + `app` on `baseline-net` vs `edge` + `app` on `app-net` | `pass`: `edge-baseline` reaches `http://app:3080/api/health` (`200 ok`) | `pass`: `edge` reaches `http://app:3080/api/health` (`200 ok`) | Container missing/stopped/unavailable or Docker timeout |
| LOG-01 | LOG | medium | `edge-baseline/nginx.conf` plain-text `main` format vs `edge/nginx.conf` `aegis_json` | `fail`: plain-text access log fails JSON parsing | `pass`: JSON access log parses and correlates current `request_id` | Container/log unavailable or no current `request_id` captured |
| LOG-02 | LOG | high | Neither `main` nor `aegis_json` logs `Authorization` | `fail`: plain-text log has no JSON `request_id`, so the authenticated POST cannot be correlated even though the inspected log contains no token | `pass`: `API_TOKEN` absent and auth POST `request_id` correlated | Missing `API_TOKEN`, missing log, or no confirmed `201` auth POST `request_id` |
| LOG-03 | LOG | medium | `bastion` omitted in `compose.baseline.yaml` vs `bastion` fail2ban `sshd` jail | `skip`: bastion container absent in baseline (not converted to `fail`) | `pass`: fail2ban `sshd` jail active | Container missing/stopped/unavailable or Docker timeout |

Baseline skips (`ISO-01`, `LOG-03`, and any unobservable `LOG-02`/`HTTP-07`) remain `skip` with an
explicit reason and are never relabelled `fail` to inflate the score delta. Likewise, `HDR-09`,
`TLS-03..06`, and `HTTP-05/06/09` reflect the shared application and leaf certificate rather than
synthetic regressions.

## 2. Clean-Checkout Preparation

No ignored file is required in Git. From a clean checkout on a **private loopback-only lab host**:

1. **Prerequisites**: Python 3.12+ (stdlib only), Docker Engine 28+ with Compose v2, and OpenSSH
   (`ssh-keygen`). Never run this lab on a public, shared, or production host.
2. **Environment file**: copy `.env.example` to `.env` and set a random 32+ char `API_TOKEN` for
   the **hardened** stack only. Do **not** store `BASELINE_API_TOKEN` in `.env` — the runner
   generates a fresh disposable token in memory for every baseline run and never writes it to disk.
3. **Lab PKI and SSH keys**:
   - Windows: `.\aegis.ps1 certs` then `.\aegis.ps1 keys`
   - Linux/WSL: `make certs` then `make keys`
   Confirm `pki/out/ca.crt`, `pki/out/edge.crt`, `pki/out/edge.key`, and `pki/out/authorized_keys`
   are all **regular files** (not directories created by Docker).
4. **Synthetic baseline fixture**: `edge-baseline/site/env.fixture` is tracked in Git and copied
   to `/srv/.env` inside the image during `docker build`. Do not create a real
   `edge-baseline/site/.env` file.
5. **Ports**: ensure `127.0.0.1:3001` is free, and ports `8080`, `8443`, and `2222` are either
   free or owned by the local Compose project `aegis`.

## 3. Commands, Side Effects, and Exit Codes

| Windows (`aegis.ps1`) | Linux/WSL (`Makefile`) | Behavior |
| --- | --- | --- |
| `.\aegis.ps1 baseline` | `make baseline` | Runs preflight (rejects conflicting `COMPOSE_PROJECT_NAME`/`COMPOSE_FILE`), pins `-p aegis` and `-p aegis-baseline`, stops hardened only if running and owned, builds/runs `aegis-baseline`, verifies binding + leaf + non-empty `app` image + real protocol evidence for all 7 mandatory fails, cleans up in `finally` (requiring TCP `refused` on `3001`), restores hardened **only if it was originally running** (and cleanup succeeded), and writes `reports/before.{json,md}` plus `reports/run.json` (`kind: "baseline_only"`, invalidating any stale pair) and `reports/runs/<run_id>/`. The next verified `evidence` run retires the restore tag once unused. |
| `.\aegis.ps1 audit:baseline` | `make audit:baseline` | Alias for `baseline` (has the same stack stop/start side effects). |
| `.\aegis.ps1 evidence` | `make evidence` | Runs the baseline phase, verifies clean teardown, starts hardened `aegis` (all 3 services healthy, exact bindings, matching `app` image ID and leaf SHA-256), runs hardened audit, validates via `audit/compare.py`, and atomically publishes all 6 files (`before.{json,md}`, `after.{json,md}`, `score.md`, `run.json` with `kind: "evidence_pair"`) to both `reports/` and `reports/runs/<run_id>/` with byte-exact rollback on failure. On any baseline failure or `KeyboardInterrupt` after stopping hardened (and once cleanup succeeds), restores hardened without running `after` or overwriting reports. |
| `python audit/compare.py <run_dir>` | `python3 audit/compare.py <run_dir>` | Validates `run.json` SHA-256 receipt (`evidence_pair` only, parity fields when present) plus both JSON reports (including real protocol evidence for all 7 mandatory fails) and writes `score.md` when delta >= 40. Works on both `reports/` and `reports/runs/<run_id>/`. The next verified `evidence` run retires the restore tag once unused. |

### Side effects

- Stops and restarts the hardened `aegis` stack (in-memory items in `app` are discarded; named
  volumes are **never** removed — `-v` is never used).
- `HTTP-06` inserts one probe item per successful audit into the 500-item in-memory store.
- `HTTP-08` briefly exhausts the edge rate-limit burst window (wait ~22s before repeating).
- `compose.baseline.yaml` temporarily binds `127.0.0.1:8080`, `8443`, and `3001->3080` while the
  baseline audit runs, then removes all containers and networks in `finally`.
- Never commit `reports/*.json` or `reports/runs/` into Git.

If the hardened audit returns exit 1, the runner prints the score, verdict, counts
and failed or skipped check IDs from the validated temporary report. It discards
the failed run and preserves the published pair. For a NET-03 failure, check for
local database listeners on ports 5432, 3306, 6379, 27017, 9200 and 11211.

### Exit codes

| Tool / Command | `0` | `1` | `2` / `130` |
| --- | --- | --- | --- |
| `audit/aegis_audit.py` | Verdict `PASS` (or `--no-fail`) | Verdict `FAIL` (expected for valid baseline) | `2`: invalid config, unsafe target, missing CA (hardened), crash, or write error |
| `audit/compare.py` | Valid pair and delta >= 40 (`score.md` written) | Valid pair but delta < 40 (existing `score.md` kept) | `2`: missing/corrupt JSON, duplicate key, bad/standalone receipt, swapped mode, missing or non-conclusive mandatory fail, critical/high skip, or I/O error |
| `baseline` / `audit:baseline` | Valid baseline `FAIL` (all 7 mandatory IDs with protocol evidence) + verified cleanup (+ restore if originally running) | Baseline completed without expected `FAIL` / mandatory evidence | `2`: preflight, lock, Docker, cleanup, or restore failure; `130`: `KeyboardInterrupt` (after cleanup/safe restore) |
| `evidence` | Valid baseline + verified cleanup + hardened `PASS` (matching `app` image & leaf, no critical/high skip) + delta >= 40 + all 6 files published | Audit, coverage, evidence, or delta gate failed (existing reports kept) | `2`: preflight, lock, Docker, cleanup, image/leaf mismatch, publish/UTF-8, or I/O failure; `130`: `KeyboardInterrupt` (after cleanup/safe restore) |

## 4. Teardown Proof and Recovery After an Interrupted Run

Verify no baseline container, network, or port binding remains:

```powershell
docker ps -a --filter "label=com.docker.compose.project=aegis-baseline" --format "{{.Names}}"
docker network ls --filter "label=com.docker.compose.project=aegis-baseline" --format "{{.Name}}"
docker ps -a --filter "name=aegis-baseline" --format "{{.Names}}"
Test-NetConnection 127.0.0.1 -Port 3001 -InformationLevel Quiet
docker compose ps
```

If a previous runner process was force-killed or Docker dropped mid-run, the next invocation
stops in preflight when it detects leftover `aegis-baseline` resources or a stale lock file
`reports/.aegis-evidence.lock`. Inspect ownership first — **never delete unrelated projects** —
then remove only the lab's baseline leftovers:

```powershell
docker compose -p aegis-baseline -f compose.baseline.yaml down --remove-orphans
# Only after verifying no runner PID is active:
Remove-Item reports\.aegis-evidence.lock
```

Before stopping a running hardened project, the runner pins its app image ID under
`aegis-app-restore:<run-id>`. If the stop result is uncertain, it rechecks project
ownership, bindings and ports. An intact healthy stack needs no restart. Recovery
uses the pinned tag with `--no-build --pull never` and checks the healthy app's ID.
A successful evidence pair still uses the new shared build.

If cleanup or restore fails, keep the recovery tag printed by the runner. Verify
that baseline resources are gone, surviving hardened containers belong to this
lab and no unrelated process owns the configured ports. Compare
`docker image inspect --format '{{.Id}}' <recovery-tag>` with the expected ID
in the error. Stop if they differ. Otherwise set `APP_IMAGE` to that tag in a
temporary shell and run `docker compose -p aegis -f compose.yaml up -d --no-build --pull never`.
Check all three services, bindings and `docker inspect --format '{{.Image}}' aegis-app`
before considering removal of the recovery tag. Keep it while any container still
references it. A forced process kill may require manual recovery.

### Runner image retention

A normal evidence run retains one current `aegis-app-run:<run-id>` tag and no
historical builds. A standalone restore can instead leave the current container
using `aegis-app-restore:<run-id>`. The next verified replacement retires unused
aliases, including when several run tags resolve to the same image ID. Archives
retain image IDs for comparison and do not pin Docker images.

- The runner checks that generated tags are free before building or tagging.
  Under the workflow lock it records eligible tag/ID pairs in the local user's
  `~/.aegis/image-tags/<scope>.json`. The scope covers daemon ID, checkout,
  reports directory and project. Keep this file private and local. A different
  user, Windows/WSL home, checkout or daemon has independent ownership records.
- Only after verified hardened readiness or recovery may the runner retire
  historical tags. Otherwise it considers only disposable tags from this run.
  Unresolved recovery tags stay outside automatic collection until an operator
  verifies recovery and removes the unreferenced tag manually.
- All projects' running and stopped container image references are checked.
  Only an exact recorded tag still resolving to the recorded ID is eligible.
  Removal uses the tag with `docker image rm --no-prune`. It never forces
  removal or deletes by image ID. The runner atomically drops each missing
  or reassigned tag from the ledger immediately, and each removal candidate
  before invoking Docker. A later timeout or interrupt cannot revive a prior
  entry. Recreating the same name and ID does not restore ownership.
- Only an explicit daemon conflict with no partial output and a fresh match of the
  original image ID qualifies for retry. An ambiguous removal, interrupted
  command or failed recheck leaves the tag outside automatic collection.
- Unknown tags, including tags created before ownership tracking, are never adopted by name. Missing or
  invalid records, interrupted builds without a matching ID and unavailable
  Docker checks can leave tags behind. Failed removals warn on stderr without
  changing workflow results. Recorded candidates are retried on a later verified
  run. Avoid concurrent external retagging or container creation in the lab
  because Docker checks and removal are separate operations.

## 5. Offline Verification

```powershell
python -m compileall audit
python -m unittest discover -s audit -p "test_*.py" -v
python audit/aegis_audit.py --help
python audit/compare.py --help
python audit/evidence_runner.py --help
.\aegis.ps1 help
```
