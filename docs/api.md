# Aegis API Contract

Zero-dependency Node.js 22 HTTP API running behind the Nginx edge on the internal
`app-net` network (`app:3080`, never published to the host).

> **Persistence warning**: Items are stored **in memory only** and seeded on startup.
> Any items created via `POST /api/items` are **lost when the process or container restarts**.

## Endpoints

| Method | Path | Auth | Request body | Success response |
|---|---|---|---|---|
| `GET` | `/api/health` | None | None | `200 { "status": "ok", "uptime": <seconds>, "requestId": "<id>" }` |
| `GET` | `/api/items` | None | None | `200 { "items": [{ "id", "title", "createdAt" }, ...] }` |
| `POST` | `/api/items` | `Authorization: Bearer <API_TOKEN>` | `{ "title": "<1..120 Unicode code points>" }` (valid UTF-8, max 4 KiB, no extra fields) | `201 { "item": { "id", "title", "createdAt" } }` |
| `GET` | `/api/whoami` | None | None | `200 { "clientIp": "<ip>", "requestId": "<id>", "forwardedFor": "<header\|null>" }` |

## Error Codes

Application response bodies are JSON (`Content-Type: application/json; charset=utf-8`). No stack traces,
tokens, `X-Powered-By`, or `Server` headers are returned by the app.

| Status | Body | When |
|---|---|---|
| `400` | `{ "error": "invalid_json" }` | Empty/malformed JSON, invalid UTF-8 byte sequence, or non-object JSON body |
| `400` | `{ "error": "invalid_title" }` | Missing `title`, non-string, blank after trim, or length > 120 Unicode code points (checked before trim) |
| `400` | `{ "error": "unknown_field" }` | Any JSON key other than `title` |
| `400` | `{ "error": "bad_request" }` | Malformed request URL or request stream error |
| `401` | `{ "error": "unauthorized" }` | The request has a missing, malformed, or incorrect Bearer token |
| `404` | `{ "error": "not_found" }` | Unknown path (including `/`) |
| `405` | `{ "error": "method_not_allowed" }` | Unsupported HTTP method on a known path (includes `Allow` header) |
| `409` | `{ "error": "items_full" }` | The process already holds 500 items, including the two seeds |
| `413` | `{ "error": "payload_too_large" }` | Request body exceeds 4 KiB (4096 bytes) |
| `417` | `{ "error": "expectation_failed" }` | Unsupported or mixed HTTP/1.1 expectations. Only a single `100-continue` is accepted (case-insensitive). The app closes the connection after 417. |
| `500` | `{ "error": "internal_error" }` | Unexpected server error |

## Response Headers & Proxy Behavior

- Final application responses set:
  - `Content-Type: application/json; charset=utf-8`
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `X-Request-ID: <id>` (reuses valid incoming `X-Request-ID`, otherwise generates a UUID)
- When `TRUST_PROXY=1`, `GET /api/whoami` reports the first comma-separated IP from
  `X-Forwarded-For` as `clientIp` (falling back to the socket address). When `TRUST_PROXY`
  is not `1`, `X-Forwarded-For` is ignored for `clientIp`.
- Request bodies are decoded with `new TextDecoder('utf-8', { fatal: true })`, so invalid
  UTF-8 byte sequences are rejected with `400 invalid_json`.
- `title` length is counted in **Unicode code points** (`Array.from(title).length`) before
  trimming (e.g., 120 single emoji accepted, 121 rejected); whitespace-only titles are rejected.
- The Phase 1 edge appends to the forwarding header. The Phase 2 edge overwrites it with
  `$remote_addr`. The app trusts every direct peer on `app-net` when `TRUST_PROXY=1`,
  including the Phase 4 bastion. Treat `clientIp` as diagnostic data only.
- HTTP timeouts: `headersTimeout = 10s`, `requestTimeout = 15s`, `keepAliveTimeout = 5s`.
- Startup requires an API token of at least 32 characters with no whitespace.
  A missing token, the example placeholder, or an invalid value causes exit code 1 before listening.
  The Bearer scheme is case-insensitive. Token values are case-sensitive.
- Auth comparison hashes both tokens with SHA-256 and compares fixed 32-byte buffers using
  `crypto.timingSafeEqual`. `API_TOKEN` is never logged or echoed.
- Note: `API_TOKEN` is passed via Compose environment for this lab; use Docker secrets or
  a secret manager in production.

## curl Examples Through the Edge

Run these examples in Windows PowerShell 5.1 with the edge running. Set
`$env:API_TOKEN` in this shell to the value configured for the app. Compose
reads its own `.env` file. The examples send ASCII JSON through stdin.

### Phase 2 HTTPS edge

The edge generates its own request ID and forwards it to the app. Compare the
response header with the health or whoami body. The lab CA is in `pki/out`.

```powershell
curl.exe -sS -i --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/api/health
curl.exe -sS -i --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/api/whoami

# Expect 401, then 201. The final GET includes the new item.
'{"title":"from edge"}' | curl.exe -sS -i --ssl-no-revoke --cacert pki\out\ca.crt -H "Content-Type: application/json" --data-binary '@-' https://localhost:8443/api/items
'{"title":"from edge"}' | curl.exe -sS -i --ssl-no-revoke --cacert pki\out\ca.crt -H "Content-Type: application/json" -H "Authorization: Bearer $env:API_TOKEN" --data-binary '@-' https://localhost:8443/api/items
curl.exe -sS --ssl-no-revoke --cacert pki\out\ca.crt https://localhost:8443/api/items
```
