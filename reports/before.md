# Aegis Audit Report

- **Target**: `localhost`
- **Mode**: `baseline`
- **Generated (UTC)**: `2026-12-24T15:23:07Z`
- **Tool**: `aegis-audit` `0.1.0`

## Summary

| Metric | Value |
| --- | --- |
| Verdict | **FAIL** |
| Score | **33/100** |
| Total | 34 |
| Pass | 11 |
| Fail | 20 |
| Skip | 3 |

## Failures and Remediation

| ID | Severity | Title | Evidence | Remediation |
| --- | --- | --- | --- | --- |
| NET-01 | critical | Only expected host ports are reachable | fixed-list [80, 443, 8080, 8443, 2222]: edge probes 8080:connected, 8443:connected; docker binding issue(s): unexpected binding aegis-baseline-app 127.0.0.1:3001->3080/tcp | Publish only loopback edge ports (and bastion SSH in hardened mode) in compose.yaml. |
| NET-02 | critical | App port is not reachable from the host | app port 3001 is reachable on localhost (published by aegis-baseline-app) | Remove host port publishing for the app service; keep only expose on app-net. |
| NET-04 | high | Bastion SSH port matches mode expectation | bastion SSH absent in baseline mode (port 2222 refused) | Start the bastion service bound to 127.0.0.1:2222. |
| TLS-01 | high | TLS 1.0 handshake is refused | server accepted deprecated TLSv1.0 (TLSv1 ECDHE-ECDSA-AES256-SHA) | Set ssl_protocols TLSv1.2 TLSv1.3; in edge/nginx.conf. |
| TLS-02 | high | TLS 1.1 handshake is refused | server accepted deprecated TLSv1.1 (TLSv1.1 ECDHE-ECDSA-AES256-SHA) | Set ssl_protocols TLSv1.2 TLSv1.3; in edge/nginx.conf. |
| HDR-01 | high | Strict-Transport-Security max-age is at least 6 months | 14/14 responses failed: /api/health (200): missing Strict-Transport-Security; /.env (200): missing Strict-Transport-Security; /.git/config (404): missing Strict-Transport-Security; +11 more | Include Strict-Transport-Security with max-age>=15552000 and always in every HTTPS location. |
| HDR-02 | high | Content-Security-Policy restricts default-src to 'none' | 14/14 responses failed: /api/health (200): missing Content-Security-Policy; /.env (200): missing Content-Security-Policy; /.git/config (404): missing Content-Security-Policy; +11 more | Set Content-Security-Policy with default-src 'none' in edge/snippets/security-headers.conf. |
| HDR-03 | medium | X-Content-Type-Options is nosniff | 7/14 responses failed: /.env (200): missing X-Content-Type-Options; /.git/config (404): missing X-Content-Type-Options; /wp-login.php (404): missing X-Content-Type-Options; +4 more | Set X-Content-Type-Options: nosniff with always and hide duplicate upstream headers. |
| HDR-04 | medium | Frame protection sets DENY or frame-ancestors 'none' | 14/14 responses failed: /api/health (200): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; /.env (200): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; /.git/config (404): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; +11 more | Set X-Frame-Options: DENY (remove weaker overrides) and CSP frame-ancestors 'none'. |
| HDR-05 | medium | Referrer-Policy is no-referrer | 14/14 responses failed: /api/health (200): missing Referrer-Policy; /.env (200): missing Referrer-Policy; /.git/config (404): missing Referrer-Policy; +11 more | Set Referrer-Policy: no-referrer in the shared security headers snippet. |
| HDR-06 | low | Permissions-Policy disables camera, microphone and geolocation | 14/14 responses failed: /api/health (200): missing Permissions-Policy; /.env (200): missing Permissions-Policy; /.git/config (404): missing Permissions-Policy; +11 more | Set Permissions-Policy in the shared security headers snippet. |
| HDR-07 | low | COOP and CORP headers are present | 14/14 responses failed: /api/health (200): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; /.env (200): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; /.git/config (404): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; +11 more | Set Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy in the shared snippet. |
| HDR-08 | high | Server header exposes no version number | 14/14 responses failed: /api/health (200): Server exposes version: nginx/1.27.5; /.env (200): Server exposes version: nginx/1.27.5; /.git/config (404): Server exposes version: nginx/1.27.5; +11 more | Set server_tokens off; in edge/nginx.conf. |
| HTTP-01 | high | Plain HTTP returns 308 redirect to HTTPS | expected 308 redirect on plain HTTP, got 404 | Configure HTTP server on 8080 to return 308 https://$host:8443$request_uri. |
| HTTP-02 | high | Dotfile probes return 404 | expected 404 for all probes; got /.env=200 | Block dotfiles (location ~ /\\.) with return 404 in edge/conf.d/aegis.conf. |
| HTTP-04 | high | Disallowed HTTP methods return 405 | expected 405 for disallowed methods; got TRACE /api/health=200 | Allow only GET, HEAD, and POST methods on the edge HTTPS server. |
| HTTP-08 | high | Request burst triggers 429 rate limit | no 429 observed in 25 requests (errors=0) | Enable limit_req zone/burst with limit_req_status 429 in edge/nginx.conf and aegis.conf. |
| ISO-02 | critical | App container has no outbound internet egress | non-internal network(s): aegis-baseline_baseline-net | Keep app exclusively on internal: true app-net with no external bridge. |
| LOG-01 | medium | Edge access log parses as JSON with request_id | 44/44 access log line(s) failed JSON parsing | Configure JSON access_log with request_id in edge/nginx.conf. |
| LOG-02 | high | Edge access log does not contain API_TOKEN | authenticated POST request_id not found in edge access log (check log flush delay and retry) | Do not log Authorization headers or query secrets in Nginx log_format. |

## Skipped Checks

| ID | Severity | Title | Reason |
| --- | --- | --- | --- |
| HTTP-07 | medium | Request body over 1 MiB returns 413 | non-JSON 413 returned, but X-Request-ID missing to confirm edge origin in log |
| ISO-01 | critical | Bastion reaches app health endpoint over internal network | bastion omitted in baseline mode |
| LOG-03 | medium | Bastion fail2ban sshd jail is active | bastion omitted in baseline mode |

## Results by Category

### NET

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| NET-01 | critical | fail | Only expected host ports are reachable | fixed-list [80, 443, 8080, 8443, 2222]: edge probes 8080:connected, 8443:connected; docker binding issue(s): unexpected binding aegis-baseline-app 127.0.0.1:3001->3080/tcp |
| NET-02 | critical | fail | App port is not reachable from the host | app port 3001 is reachable on localhost (published by aegis-baseline-app) |
| NET-03 | high | pass | Common datastore ports are closed on the host | all checked datastore ports refused: [5432, 3306, 6379, 27017, 9200, 11211] |
| NET-04 | high | fail | Bastion SSH port matches mode expectation | bastion SSH absent in baseline mode (port 2222 refused) |

### TLS

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| TLS-01 | high | fail | TLS 1.0 handshake is refused | server accepted deprecated TLSv1.0 (TLSv1 ECDHE-ECDSA-AES256-SHA) |
| TLS-02 | high | fail | TLS 1.1 handshake is refused | server accepted deprecated TLSv1.1 (TLSv1.1 ECDHE-ECDSA-AES256-SHA) |
| TLS-03 | critical | pass | TLS 1.2 handshake succeeds | negotiated TLSv1.2 (ECDHE-ECDSA-AES256-GCM-SHA384) |
| TLS-04 | high | pass | TLS 1.3 handshake succeeds | negotiated TLSv1.3 (TLS_AES_256_GCM_SHA384) |
| TLS-05 | high | pass | Certificate verifies against local CA and hostnames | verified against /home/dev/w/pki/out/ca.crt for localhost, aegis.local |
| TLS-06 | medium | pass | Certificate validity and key strength meet policy | valid 89d (notAfter 2027-03-24), leaf key=EC P-256 |

### HDR

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| HDR-01 | high | fail | Strict-Transport-Security max-age is at least 6 months | 14/14 responses failed: /api/health (200): missing Strict-Transport-Security; /.env (200): missing Strict-Transport-Security; /.git/config (404): missing Strict-Transport-Security; +11 more |
| HDR-02 | high | fail | Content-Security-Policy restricts default-src to 'none' | 14/14 responses failed: /api/health (200): missing Content-Security-Policy; /.env (200): missing Content-Security-Policy; /.git/config (404): missing Content-Security-Policy; +11 more |
| HDR-03 | medium | fail | X-Content-Type-Options is nosniff | 7/14 responses failed: /.env (200): missing X-Content-Type-Options; /.git/config (404): missing X-Content-Type-Options; /wp-login.php (404): missing X-Content-Type-Options; +4 more |
| HDR-04 | medium | fail | Frame protection sets DENY or frame-ancestors 'none' | 14/14 responses failed: /api/health (200): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; /.env (200): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; /.git/config (404): missing X-Frame-Options: DENY and CSP frame-ancestors 'none'; +11 more |
| HDR-05 | medium | fail | Referrer-Policy is no-referrer | 14/14 responses failed: /api/health (200): missing Referrer-Policy; /.env (200): missing Referrer-Policy; /.git/config (404): missing Referrer-Policy; +11 more |
| HDR-06 | low | fail | Permissions-Policy disables camera, microphone and geolocation | 14/14 responses failed: /api/health (200): missing Permissions-Policy; /.env (200): missing Permissions-Policy; /.git/config (404): missing Permissions-Policy; +11 more |
| HDR-07 | low | fail | COOP and CORP headers are present | 14/14 responses failed: /api/health (200): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; /.env (200): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; /.git/config (404): missing Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy; +11 more |
| HDR-08 | high | fail | Server header exposes no version number | 14/14 responses failed: /api/health (200): Server exposes version: nginx/1.27.5; /.env (200): Server exposes version: nginx/1.27.5; /.git/config (404): Server exposes version: nginx/1.27.5; +11 more |
| HDR-09 | medium | pass | X-Powered-By header is absent | all 14 HTTPS responses passed (X-Powered-By absent) |

### HTTP

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| HTTP-01 | high | fail | Plain HTTP returns 308 redirect to HTTPS | expected 308 redirect on plain HTTP, got 404 |
| HTTP-02 | high | fail | Dotfile probes return 404 | expected 404 for all probes; got /.env=200 |
| HTTP-03 | medium | pass | Scanner probes return 404 | all returned 404: /wp-login.php, /phpmyadmin, /xmlrpc.php |
| HTTP-04 | high | fail | Disallowed HTTP methods return 405 | expected 405 for disallowed methods; got TRACE /api/health=200 |
| HTTP-05 | low | pass | Unknown API route returns JSON 404 without stack trace | /api/nonexistent-aegis-probe returned JSON 404 without stack trace |
| HTTP-06 | high | pass | POST /api/items enforces bearer authentication | 401 without token and with invalid token, 201 with valid bearer [REDACTED] |
| HTTP-07 | medium | skip | Request body over 1 MiB returns 413 | non-JSON 413 returned, but X-Request-ID missing to confirm edge origin in log |
| HTTP-08 | high | fail | Request burst triggers 429 rate limit | no 429 observed in 25 requests (errors=0) |
| HTTP-09 | medium | pass | Error bodies contain no stack trace markers | no stack trace markers in 10 error response(s) |

### ISO

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| ISO-01 | critical | skip | Bastion reaches app health endpoint over internal network | bastion omitted in baseline mode |
| ISO-02 | critical | fail | App container has no outbound internet egress | non-internal network(s): aegis-baseline_baseline-net |
| ISO-03 | high | pass | Edge reaches app health endpoint over internal network | aegis-baseline-edge reached http://app:3080/api/health (HTTP 200, status=ok) |

### LOG

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| LOG-01 | medium | fail | Edge access log parses as JSON with request_id | 44/44 access log line(s) failed JSON parsing |
| LOG-02 | high | fail | Edge access log does not contain API_TOKEN | authenticated POST request_id not found in edge access log (check log flush delay and retry) |
| LOG-03 | medium | skip | Bastion fail2ban sshd jail is active | bastion omitted in baseline mode |
