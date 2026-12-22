---
title: "Phase 3: App Behind the Proxy"
status: in-review
---

# Phase 3: App Behind the Proxy

**Owner**: Dev B - **Estimate**: 4h - **Depends on**: phase 1 - **Blocks**: phases 5, 6

## Overview

Replace the hello skeleton with a small, dependency-free Node HTTP API that exists to prove
the reverse-proxy model works: it is reachable only from the edge and bastion, trusts
proxy headers only because nothing else can reach it, requires a bearer token for writes, and
leaks nothing in headers or errors.

## Requirements

- **Zero npm dependencies** (`node:http` + `node:crypto` only). No `npm install` step; no lockfile.
- **Listen** `0.0.0.0:3080` inside the container; **no published port** on the host.
- **Endpoints**:

  | Method | Path | Auth | Response |
  |--------|------|------|----------|
  | GET | `/api/health` | no | `200 {status:"ok", uptime, requestId}` |
  | GET | `/api/items` | no | `200 {items:[...]}` (in-memory, seeded) |
  | POST | `/api/items` | Bearer token | `201 {item}` or `401`/`400`/`413` |
  | GET | `/api/whoami` | no | `200 {clientIp, requestId, forwardedFor}` - proves proxy chain |
  | any | other | - | `404 {error:"not_found"}` (JSON only) |
  | - | wrong method on known path | - | `405 {error:"method_not_allowed"}` |

- **Auth**: `Authorization: Bearer <API_TOKEN>`; compare with `crypto.timingSafeEqual` over
  equal-length buffers; token comes from env, never logged, never echoed.
- **Input limits**: body <= 4 KiB (respond `413`), JSON parse errors -> `400 {error:"invalid_json"}`,
  `title` string <= 120 chars required; reject unknown fields.
- **Headers**: `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`. Never send `X-Powered-By`. Do not send stack traces.
- **Proxy awareness**: `clientIp` = first entry of `X-Forwarded-For` when `TRUST_PROXY=1`
  (default in compose), else socket address; `requestId` = `X-Request-ID` or generated UUID.
- **Resilience**: `server.headersTimeout = 10_000`, `requestTimeout = 15_000`,
  `keepAliveTimeout = 5_000`; graceful `SIGTERM` shutdown; `unhandledRejection` logged and exits 1.
- **Tests**: `node --test` with built-in `node:test` + `fetch`, starting the server on port 0.
- **Container**: `node:22-alpine`, `USER node`, `read_only: true`, tmpfs `/tmp`, `cap_drop: [ALL]`,
  `security_opt: [no-new-privileges:true]`, `mem_limit: 128m`, `pids_limit: 64`, healthcheck.

## Files owned by this phase

- `app/server.js`, `app/package.json`, `app/test/server.test.js`, `app/Dockerfile`
- `compose.yaml`: `app` service block only
- `.env.example`: `API_TOKEN`, `TRUST_PROXY` (coordinate with Dev A before editing)
- `docs/api.md`

## Implementation Steps

1. `app/package.json`: `{"name":"aegis-app","private":true,"type":"commonjs","scripts":{"start":"node server.js","test":"node --test"}}`.
2. `app/server.js`: export `createServer({token, trustProxy})`; listen only when `require.main === module`.
3. Implement routing table, JSON helper, body reader with hard cap (destroy socket on overflow
   and reply 413), constant-time bearer compare, request-id propagation.
4. Write tests: health, list, whoami with XFF, create 401 without token, create 201, create 400
   on bad JSON, 400 on missing title, 413 on huge body, 404 unknown, 405 wrong method, no
   `X-Powered-By` header, token never appears in response.
5. `Dockerfile`: `FROM node:22-alpine`, `WORKDIR /app`, copy `package.json` + `server.js`,
   `USER node`, `EXPOSE 3080`, `CMD ["node","server.js"]`, healthcheck via `node -e fetch(...)`.
6. Compose `app` block: `expose: ["3080"]` (documentation only, not `ports`), networks
   `[app-net]` only, env `API_TOKEN=${API_TOKEN}`, `TRUST_PROXY=1`, depends_on nothing,
   read-only/tmpfs/caps, healthcheck.
7. Confirm from host: `curl http://localhost:3080` fails (connection refused/not routable).
   Confirm from edge: `docker exec aegis-edge wget -qO- http://app:3080/api/health`.
8. `docs/api.md` with the contract table and one curl example through the edge.

## Todo

- [x] P3-01 `createServer` + routing + JSON helpers
- [x] P3-02 Bearer auth with constant-time compare; token never logged
- [x] P3-03 Body cap 4 KiB + input validation + JSON-only errors
- [x] P3-04 X-Request-ID / X-Forwarded-For handling behind `TRUST_PROXY` (T8 verified through real Nginx on loopback)
- [x] P3-05 `node --test` suite (>= 10 cases incl. no `X-Powered-By`) (Ubuntu 53 passed, Windows 44 passed with 9 POSIX skips)
- [x] P3-06 Hardened Dockerfile (non-root, read-only, cap_drop, healthcheck) (T35 passed)
- [x] P3-07 Compose `app` block: `expose` only, `app-net` only (T35 passed)
- [x] P3-08 `docs/api.md` (T36 passed with PR #1 on PowerShell 5.1)

## Review evidence for R20-R25 (21 December 2026)

| Check | Observed result |
|---|---|
| T31, HTTP expectations | Before the fix the 417 lacked Content-Type. Afterward it returned JSON with the expected security and request-ID headers. A valid ID was preserved and an absent ID produced a UUID. A 100-continue POST created one item and health remained 200. Other errors generated by the HTTP parser were outside this check. |
| T32, unhandled rejection | The real app exited with code 1 and no signal. Its only stderr event was `{"msg":"unhandled_rejection"}`. Neither stream exposed the test token, error message, custom name or stack. |
| T27/T29, watchdog | The direct fixture PID matched the managed PID. Windows Node 22.13.0 reported PID 28248, timedOut=true, code=null, SIGKILL, 2023 ms. Ubuntu Node 22.22.1 reported PID 590, timedOut=true, code=null, SIGKILL, 2012 ms. In the Ubuntu control with only the watchdog kill removed, PID 478 reported timedOut=true, code=2, signal=null, 6132 ms and the test failed. T17/T26 exited with code 1 before watchdog intervention. |
| T33, HTTP examples | PowerShell 5.1 sent ASCII JSON through stdin to Nginx 1.28.3 on port 8080. Missing token returned 401, authorized POST returned 201, and GET included item 3 with title `from edge`. |
| T8, proxy | Standalone Nginx used the repository proxy directives with a loopback upstream and temporary runtime paths. Health returned 200 and `p3-health` in header and body. Both whoami requests returned 200, IDs `p3-who-1` and `p3-who-2` matched in header and body, and both IP fields matched the access-log peer 127.0.0.1, including with client XFF 203.0.113.9. |
| T35, container runtime | Built commit `0113303` on WSL Ubuntu with Engine 29.1.3, Compose 2.40.3 and Buildx 0.30.1. App image `51c7a36e413a` and edge image `be13112b51c2` both healthy. App UID 1000. Edge GET to app:3080/api/health returned 200 and status ok. Port 3080/tcp had no host binding and loopback connections failed from Windows and WSL. App joined only app-net, inspected Internal=true. Outbound HTTPS to example.com timed out after 5 s and direct IPv4 HTTP to 1.1.1.1 failed with ENETUNREACH. Inspect confirmed read-only root, tmpfs /tmp, CapDrop ALL, no-new-privileges:true, Memory=134217728 and PidsLimit=64. Removed the isolated Compose project after verification. |
| T30/T34 | First SIGINT drained a partial POST with 201 and exit 0 on Ubuntu. Removing only the app SIGINT handler in a temporary copy caused the test to fail at the shutdown-log stage. A fresh app process returned the original two seeded items after an item had been created and read in the previous process. |
| T36, HTTPS | Passed on 22 December in a temporary integration with PR #1 at `95cd01c`. Both services were healthy. Host port 18080 mapped to edge 8080 and returned 308 to HTTPS 8443. With the project CA, health and whoami returned 200 with matching edge-generated header and body IDs. Ubuntu curl and PowerShell 5.1 both returned 401 then 201 and GET included the created item. |

## Follow-up verification for R26-R32 (21 December 2026)

The original T35 loopback check missed direct access from the WSL host to
the app IP. The follow-up used a temporary Compose project with separate
container names and edge bound to 127.0.0.1:18973 instead of 8080.

| Check | Observed result |
|---|---|
| T37-T42 | Invalid and mixed expectations returned 417 with Connection: close, including POSTs with a withheld body. No IDs consumed. Case-insensitive 100-Continue succeeded, 4097 bytes returned 413, and SIGTERM after interim 100 allowed the POST to finish with 201 and exit 0 on Ubuntu. |
| T43 | Docker Engine 29.1.3 on WSL Ubuntu. Direct host GET to app IP previously returned 200. With isolated IPv4 gateway mode both 127.0.0.1:3080 and app IP 172.19.0.1:3080 refused the connection. Edge reached app health, both containers were healthy, outbound IPv4 reported ENETUNREACH. |
| T44-T46 | Through Compose Nginx, anonymous POST returned 401, authenticated POST returned 201 with ID 3, GET showed the new item. Health and both whoami request IDs matched headers and bodies. Both IP fields matched the access-log peer 172.18.0.1 with and without client XFF. |
| T47 | After restarting only the app container, health recovered and GET through edge returned 200 with only seed IDs 1 and 2. |
| T48 | HTTP checks and the T36 integration run passed. Merge the P2 edge before deploying P3. |

## Issue #2 verification

The startup test rejects empty, short and sample tokens with a fixed error and
exit 1. A 32-character token starts the server. Two concurrent writes at 499
items returned 201 and 409, leaving exactly 500 items. T6 passed 20 consecutive
runs on `node:22-alpine` with the listener closed before the shutdown log.

## Success Criteria (mechanical)

| Check | Command | Expected |
|-------|---------|----------|
| Tests pass | `cd app; node --test` | all pass, exit 0 |
| No host exposure | From the Docker host, test TCP 3080 on both loopback and the current app IP from Docker inspect. Verify edge health separately. | Both host connections fail, edge succeeds |
| Reachable from edge | `docker exec aegis-edge wget -qO- http://app:3080/api/health` | JSON `"status":"ok"` |
| Auth enforced | `PowerShell HTTPS stdin POST in docs/api.md` | `401` |
| Auth works | same + `-H "Authorization: Bearer $env:API_TOKEN"` | `201` |
| No noise headers | `curl -sI ...` | no `X-Powered-By`, no `Server` from app |
| App is non-root | `docker exec aegis-app id -u` | `1000` |
| No internet egress | `docker exec aegis-app node -e "fetch('https://example.com').then(()=>process.exit(0)).catch(()=>process.exit(1))"` | exits non-zero (internal net) |

## Risks & Security

- **Token in compose env** is visible via `docker inspect`; acceptable for a lab, documented in
  `docs/DECISIONS.md` as "use Docker secrets / Vault in production".
- **In-memory data** resets on restart; explicitly out of scope (no DB phase).
- **Trusting X-Forwarded-For** requires the edge to overwrite client values and all peers on
  `app-net` to be trusted. Isolated IPv4 gateway mode prevents ordinary host routing over
  this bridge. Accepted risk for the Phase 7 threat model (issue #2): a compromised
  app-net peer, including a future bastion, could spoof the reported client IP by
  contacting the app directly. Use the edge access log for attribution and keep
  write authorization independent of forwarded addresses.

## Next

Phase 5 (`audit`) can start against the app endpoints as soon as `POST /api/items` and
`GET /api/health` are merged.
