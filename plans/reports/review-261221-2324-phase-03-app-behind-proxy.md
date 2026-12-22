# Review: Phase 3 (App Behind the Proxy), branch `NguyenTrung1375/phase-3` @ `30a98cb`

Reviewer: Dev A. Date: 2026-12-21. No PR open yet; reviewed the branch diff against `main`.

## Verdict

**Approve after fixes 1, 2 and 5.** No critical or high-severity vulnerability. The core security
work is strong. Two medium issues let a weak or leaked token do more damage than it should, and one
test fails at random on Linux, which will break CI in Phase 8.

## How it was checked

- Read `app/server.js`, `app/Dockerfile`, `app/package.json`, `docs/api.md`, and the
  `compose.yaml` / `README.md` / `edge/nginx.conf` changes.
- Test suite: Windows Node 24: 42 pass, 9 skipped (POSIX). Linux `node:22-alpine` (the image's
  runtime): 51 tests, **T6 failed in 2 of 4 runs**.
- Runtime probes against an image built from the branch on a throwaway Docker network.
- Integration through the Phase 2 edge (PR #1): spoofed `X-Forwarded-For`/`X-Request-ID` are
  replaced by the edge; app `requestId` equals the edge `X-Request-ID`; POST without token -> 401.

## Findings

| # | Severity | Area | Finding | Evidence | Suggested fix |
|---|---|---|---|---|---|
| 1 | Medium | `server.js` startup | Any non-empty `API_TOKEN` is accepted, including the public placeholder in `.env.example` and a 1-character token. Compose `:?` only rejects unset/empty. Someone who copies `.env.example` and forgets to edit it has a write API anyone can use. | App started with `change-me-to-a-32-char-hex-token`: POST with that token -> `201`. With `API_TOKEN=a`: POST -> `201`. | Refuse to start unless the token is at least 32 chars and not the placeholder (e.g. require `/^[0-9a-f]{32,}$/`), log a fixed error without the value, exit 1. Add a test. |
| 2 | Medium | `server.js` storage | `items` grows without limit and `GET /api/items` (no auth) returns the whole list. A token holder can exhaust the 128 MiB container; every anonymous GET then returns megabytes. Edge rate limit (30 r/m) slows but does not stop it. | 20,000 POSTs accepted; `GET /api/items` = 3,609,211 bytes; RSS 10.8 -> 38.8 MiB. | Cap stored items (e.g. 500) and return `409`/`507` or drop the oldest; optionally cap GET output. Document the limit in `docs/api.md`. |
| 3 | Low | `TRUST_PROXY` | With `TRUST_PROXY=1` the app trusts `X-Forwarded-For` from **any** peer on `app-net`, not only the edge. Phase 4 adds the bastion to `app-net`, so a bastion user can pick their own `clientIp`. | Probe from another container on the app network: `X-Forwarded-For: 10.6.6.6` -> `"clientIp":"10.6.6.6"`. | Trust the header only when `req.socket.remoteAddress` is the edge (configured CIDR/IP), or accept and record as residual risk in the Phase 7 threat model. |
| 4 | Low | Edge <-> app integration | App `keepAliveTimeout` is 5 s; nginx upstream keepalive default is 60 s (nginx 1.27.5). If the app closes an idle pooled connection as nginx reuses it, a non-idempotent POST gets a 502 (nginx does not retry POST). Rare race. | Config comparison; not reproduced. | **Fixed by Dev A** in PR #1: `keepalive_timeout 4s;` in `upstream aegis_app`. No app change needed. |
| 5 | Medium (CI) | `test/signals.test.js` T6 | Flaky on Linux. `shutdown()` logs `shutting down` (line 383) **before** `server.close()` (line 384); the test treats the log line as "listener closed" and probes immediately, so it sometimes connects or gets `ECONNRESET`. | `node:22-alpine`, 4 runs: 2 failures (`expected new TCP connection to be refused`, `got ECONNRESET`). | Call `server.close(...)` before logging, or have the test retry the probe until `ECONNREFUSED` with a short deadline. |
| 6 | Low | `docs/api.md` | After PR #1 merges, the "Phase 1, HTTP 8080" examples return `308`. The HTTPS examples omit `--ssl-no-revoke`, so Windows `curl.exe` fails with `schannel: the revocation status is unknown`. | Phase 2 matrix; `docs/tls.md`. | Drop the HTTP section; use `curl.exe --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/...`. |
| 7 | Nit | `server.js` auth | Bearer scheme match is case-sensitive (`Bearer` only); RFC 7235 says auth schemes are case-insensitive. Fails closed, so not a vulnerability. | Code read, line 60. | Compare `parts[0].toLowerCase() === 'bearer'`. |
| 8 | Nit | `Dockerfile` | `node:22-alpine` is a moving tag and ships npm/yarn the app never uses. | Code read. | Pin a digest or minor (`node:22.x-alpine3.20`); optional multi-stage or remove npm. Trivy in P8-04 will flag it anyway. |
| 9 | Nit | `server.js` API | `_inFlightBySocket` test hook is part of the exported production `createServer` options. | Code read, line 153. | Keep, or inject via a test-only factory. |

## Process notes (CONTRIBUTING.md)

- Branch should be `dev-b/feat/p03-<slug>`; one commit is in Vietnamese without a task ID;
  one commit cites `P2-06` (Lane A).
- `edge/nginx.conf` is Lane A. Its `X-Forwarded-For $remote_addr` change is correct and is
  already in PR #1 (`edge/conf.d/aegis.conf`), so please drop that hunk; it is the only merge
  conflict between the two branches.
- `app-net` `gateway_mode_ipv4: isolated` is a shared-contract change. Verified it works on Docker
  Desktop 29.6.2 (network created, `internal=true`, option applied). **Agreed** from Lane A; please
  note the minimum Docker Engine version in the README.

## Done well

- Token check: SHA-256 both sides then `timingSafeEqual`; empty token fails closed; token never logged.
- Auth is checked **before** the body is read, so unauthenticated clients cannot make the app buffer data.
- Strict input: 4 KiB cap (Content-Length and streamed), fatal UTF-8 decoding, object-only JSON,
  unknown keys rejected (this also rejects `__proto__`), title length in code points.
- Errors are fixed JSON codes; logs carry only `err.name`; no stack traces.
- Timeouts (`headersTimeout`, `requestTimeout`, `keepAliveTimeout`) and a careful graceful shutdown.
- Image copies only `package.json` and `server.js`; runs as `node` (1000); compose adds read-only
  rootfs, `cap_drop: ALL`, `no-new-privileges`, memory and PID limits; port 3080 unreachable from host.
