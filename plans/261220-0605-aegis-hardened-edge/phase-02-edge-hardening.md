---
title: "Phase 2: Hardened Edge & TLS"
status: in-progress
---

# Phase 2: Hardened Edge & TLS

**Owner**: Dev A - **Estimate**: 6h - **Depends on**: phase 1 - **Blocks**: phases 5, 6, 7

## Overview

Turn the skeleton Nginx into the hardened edge: local CA + leaf certificate, TLS 1.2/1.3 only,
HTTP->HTTPS redirect, security headers on every path, request/body/connection limits, method
allowlist, dotfile and scanner-path blocking, version hiding, non-root read-only container.
This is the core of the video's "Hardened Web Server" project.

## Requirements

- **PKI**: `pki/gen-certs.sh` runs in an `alpine:3.20` container (openssl installed there).
  Outputs `pki/out/ca.crt`, `ca.key`, `edge.crt`, `edge.key` for SANs `aegis.local`,
  `localhost`, `127.0.0.1`. CA key never leaves `pki/out/` (gitignored).
- **TLS**: protocols `TLSv1.2 TLSv1.3`; modern cipher list (ECDHE + AES-GCM/CHACHA20, no CBC,
  no RSA-kex); `ssl_session_tickets off`; `ssl_prefer_server_ciphers off`; session cache 10m.
- **Redirect**: port 8080 server block returns `308` to `https://$host:8443$request_uri`.
- **Headers** (one snippet included in *every* `location` because of `add_header` inheritance):
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains`
  - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`
  - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), camera=(), microphone=()`
  - `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`
  - `X-Request-ID: $request_id` (passed upstream)
- **Limits**: `limit_req_zone` 30 r/m per IP, `burst=10 nodelay`, `limit_req_status 429`;
  `limit_conn_zone` 10 per IP; `client_max_body_size 1m`; 10s header/body timeouts; keepalive 30s.
- **Allowlist**: GET, HEAD, POST only; everything else `405`. `TRACE` in particular.
- **Blocked paths**: anything starting with `.` (`/.env`, `/.git/config`), `wp-login.php`,
  `wp-admin`, `phpmyadmin`, `xmlrpc.php` -> `404` (not `403`, to avoid confirming existence).
- **Leak prevention**: `server_tokens off`, `autoindex off`, `proxy_hide_header Server`,
  `proxy_hide_header X-Powered-By`, no error stack traces in responses.
- **Container**: non-root user (image default UID 101), `read_only: true`, tmpfs for `/tmp` and
  `/var/cache/nginx`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`,
  `mem_limit: 128m`, `pids_limit: 64`.
- **Logs**: JSON-escaped access log line including `$request_id`, status, upstream time, UA,
  written to `/var/log/nginx/access.log` (named volume `edge-logs`) and stdout.

## Key Insights

- `add_header` in a `location` replaces inherited headers. Use `include snippets/security-headers.conf`
  inside every location that has its own `add_header` (or none at all).
- `nginx-unprivileged` listens on `8080`/`8443` internally. Host `8443` -> container `8443` is fine.
- HSTS on a self-signed lab cert is fine in curl; browsers will warn until the CA is trusted.
  Document how to trust `pki/out/ca.crt` or use `curl --cacert`.
- Do not use `more_clear_headers` (needs `headers-more` module). `server_tokens off` leaves
  `Server: nginx`, which is acceptable; full removal is a documented stretch item.

## Files owned by this phase

- `edge/Dockerfile`, `edge/nginx.conf`, `edge/conf.d/aegis.conf.template`,
  `edge/snippets/security-headers.conf`
- `pki/gen-certs.sh`
- `aegis.ps1` targets: `certs`, `up` (adds pki + edge config mounts + read-only flags)
- `compose.yaml`: `edge` service block only
- `docs/tls.md` (trust the CA, rotate certs, verify with openssl s_client)

## Implementation Steps

1. Write `pki/gen-certs.sh`: RSA 3072 CA (10y), leaf RSA 2048/EC P-256 (90d), SAN config,
   `ca.key` chmod 600, idempotent (skip if files exist unless `--force`).
2. Add `certs` target to `aegis.ps1`:
   `docker run --rm -v "${PWD}\pki:/pki" alpine:3.20 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh"`.
3. Write `nginx.conf` with `worker_processes auto`, `server_tokens off`, writable temp paths in
   `/tmp`, JSON `log_format`, `limit_req_zone`, `limit_conn_zone`, and `include conf.d/*.conf`.
4. Write `aegis.conf.template` (rendered by the nginx entrypoint via `/etc/nginx/templates/` env
   substitution, or mount directly - pick template only if `APP_HOST`/ports vary; otherwise static).
5. Add the HTTP redirect server and HTTPS server; include headers snippet in every location.
6. Add locations: `/api/` -> `proxy_pass http://app:3080` (headers, timeouts, `proxy_hide_header`),
   `/healthz` -> 204 locally, `~ /\.` -> 404, blocked scanner paths -> 404, `/` -> 404 or redirect.
7. Set method allowlist at server level with `if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }`.
8. Compose: env `CERT_MODE=local`; mounts `./pki/out:/etc/nginx/pki:ro`, config ro; add
   `read_only`, tmpfs, `cap_drop`, `mem_limit`, `pids_limit`, healthcheck on `http://127.0.0.1:8080/healthz`
   (use `wget -qO-` if curl absent in image).
9. Verify manually with `curl.exe --cacert pki\out\ca.crt -k -i https://localhost:8443/healthz`
   then without `-k` and with `--cacert`.

## Todo

- [x] P2-01 `pki/gen-certs.sh` + `aegis.ps1 certs`; CA + leaf generated, gitignored
- [x] P2-02 `nginx.conf` hardened base (tokens off, TLS 1.2/1.3, cipher list, limits, JSON log)
- [x] P2-03 HTTP 8080 -> HTTPS 8443 redirect (308)
- [x] P2-04 Header snippet included in every location (no `add_header` outside it)
- [x] P2-05 Method allowlist + blocked paths + body size cap
- [x] P2-06 App reverse proxy with X-Forwarded-* and X-Request-ID, upstream headers hidden
- [x] P2-07 Container hardening: non-root, read-only, cap_drop ALL, tmpfs, limits
- [x] P2-08 `docs/tls.md`: trust CA, openssl s_client check, rotation runbook entry
- [ ] P2-09 Manual curl matrix recorded in PR description

## Success Criteria (mechanical)

Run these; all must match:

| Check | Command | Expected |
|-------|---------|----------|
| TLS 1.0 refused | `openssl s_client -connect localhost:8443 -tls1 -cipher DEFAULT@SECLEVEL=0` | handshake failure |
| TLS 1.1 refused | same with `-tls1_1` | handshake failure |
| TLS 1.2 ok | `-tls1_2` | `Protocol: TLSv1.2` |
| TLS 1.3 ok | `-tls1_3` | `Protocol: TLSv1.3` |
| No version leak | `curl -sI https://localhost:8443/healthz` | `Server: nginx`, no digits |
| Headers present | `curl -sI` | HSTS, CSP, XCTO, XFO, RP, COOP, CORP, X-Request-ID |
| Dotfile blocked | `curl -s -o NUL -w "%{http_code}" https://localhost:8443/.env` | `404` |
| TRACE blocked | `curl -s -o NUL -w "%{http_code}" -X TRACE https://localhost:8443/` | `405` |
| Redirect | `curl -sI http://localhost:8080/x` | `308`, `Location: https://...:8443/x` |
| Non-root | `docker exec aegis-edge id -u` | not `0` |

## Risks & Security

- **Lock-out risk is low** (HTTP side); the dangerous SSH edits belong to phase 4.
- **Cert expiry during the project**: leaf valid 90 days; `aegis.ps1 status` warns if < 14 days.
- **HSTS + self-signed**: if a browser ever hits the host with HSTS, it will refuse HTTP for
  `localhost`. Use curl or trust the CA; document that HSTS is lab-safe for `localhost`.

## Next

Phase 3 (app) can merge independently; phase 5 audit asserts the exact check IDs described here.
