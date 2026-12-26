# Aegis Audit Report

- **Target**: `localhost`
- **Mode**: `hardened`
- **Generated (UTC)**: `2026-12-24T15:23:27Z`
- **Tool**: `aegis-audit` `0.1.0`

## Summary

| Metric | Value |
| --- | --- |
| Verdict | **PASS** |
| Score | **100/100** |
| Total | 34 |
| Pass | 34 |
| Fail | 0 |
| Skip | 0 |

## Results by Category

### NET

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| NET-01 | critical | pass | Only expected host ports are reachable | fixed-list probe [80, 443, 8080, 8443, 2222]: open=[8080, 8443, 2222]; 3 loopback binding(s) matched |
| NET-02 | critical | pass | App port is not reachable from the host | app port 3080 refused; aegis-app running and healthy without host binding |
| NET-03 | high | pass | Common datastore ports are closed on the host | all checked datastore ports refused: [5432, 3306, 6379, 27017, 9200, 11211] |
| NET-04 | high | pass | Bastion SSH port matches mode expectation | bastion SSH port 2222 reachable and owned by aegis-bastion (127.0.0.1:2222->22/tcp) |

### TLS

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| TLS-01 | high | pass | TLS 1.0 handshake is refused | handshake refused: TLSV1_ALERT_PROTOCOL_VERSION |
| TLS-02 | high | pass | TLS 1.1 handshake is refused | handshake refused: TLSV1_ALERT_PROTOCOL_VERSION |
| TLS-03 | critical | pass | TLS 1.2 handshake succeeds | negotiated TLSv1.2 (ECDHE-ECDSA-AES256-GCM-SHA384) |
| TLS-04 | high | pass | TLS 1.3 handshake succeeds | negotiated TLSv1.3 (TLS_AES_256_GCM_SHA384) |
| TLS-05 | high | pass | Certificate verifies against local CA and hostnames | verified against /home/dev/w/pki/out/ca.crt for localhost, aegis.local |
| TLS-06 | medium | pass | Certificate validity and key strength meet policy | valid 89d (notAfter 2027-03-24), leaf key=EC P-256 |

### HDR

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| HDR-01 | high | pass | Strict-Transport-Security max-age is at least 6 months | all 15 HTTPS responses passed (max-age=63072000) |
| HDR-02 | high | pass | Content-Security-Policy restricts default-src to 'none' | all 15 HTTPS responses passed (default-src 'none') |
| HDR-03 | medium | pass | X-Content-Type-Options is nosniff | all 15 HTTPS responses passed (nosniff) |
| HDR-04 | medium | pass | Frame protection sets DENY or frame-ancestors 'none' | all 15 HTTPS responses passed (X-Frame-Options: DENY) |
| HDR-05 | medium | pass | Referrer-Policy is no-referrer | all 15 HTTPS responses passed (no-referrer) |
| HDR-06 | low | pass | Permissions-Policy disables camera, microphone and geolocation | all 15 HTTPS responses passed (geolocation=(), camera=(), microphone=()) |
| HDR-07 | low | pass | COOP and CORP headers are present | all 15 HTTPS responses passed (COOP=same-origin; CORP=same-origin) |
| HDR-08 | high | pass | Server header exposes no version number | all 15 HTTPS responses passed (Server=nginx) |
| HDR-09 | medium | pass | X-Powered-By header is absent | all 15 HTTPS responses passed (X-Powered-By absent) |

### HTTP

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| HTTP-01 | high | pass | Plain HTTP returns 308 redirect to HTTPS | 308 -> https://localhost:8443/aegis-redirect-check?x=1 |
| HTTP-02 | high | pass | Dotfile probes return 404 | all returned 404: /.env, /.git/config |
| HTTP-03 | medium | pass | Scanner probes return 404 | all returned 404: /wp-login.php, /phpmyadmin, /xmlrpc.php |
| HTTP-04 | high | pass | Disallowed HTTP methods return 405 | TRACE, PUT, DELETE all returned 405 |
| HTTP-05 | low | pass | Unknown API route returns JSON 404 without stack trace | /api/nonexistent-aegis-probe returned JSON 404 without stack trace |
| HTTP-06 | high | pass | POST /api/items enforces bearer authentication | 401 without token and with invalid token, 201 with valid bearer [REDACTED] |
| HTTP-07 | medium | pass | Request body over 1 MiB returns 413 | 413 rejected at edge (1 MiB limit; matching edge log has empty upstream_time) |
| HTTP-08 | high | pass | Request burst triggers 429 rate limit | health 200 ok control passed; 429 observed at request 7 (19/25 throttled) |
| HTTP-09 | medium | pass | Error bodies contain no stack trace markers | no stack trace markers in 13 error response(s) |

### ISO

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| ISO-01 | critical | pass | Bastion reaches app health endpoint over internal network | aegis-bastion reached http://app:3080/api/health (HTTP 200, status=ok) |
| ISO-02 | critical | pass | App container has no outbound internet egress | egress blocked (TimeoutError), external control ok (HTTP 200), local health 200 ok, internal-only network(s): aegis_app-net |
| ISO-03 | high | pass | Edge reaches app health endpoint over internal network | aegis-edge reached http://app:3080/api/health (HTTP 200, status=ok) |

### LOG

| ID | Severity | Status | Title | Evidence |
| --- | --- | --- | --- | --- |
| LOG-01 | medium | pass | Edge access log parses as JSON with request_id | 40 JSON line(s) parsed; 15 current request_id(s) correlated |
| LOG-02 | high | pass | Edge access log does not contain API_TOKEN | API_TOKEN absent from 40 inspected edge log line(s); auth POST request_id matched |
| LOG-03 | medium | pass | Bastion fail2ban sshd jail is active | sshd jail active (currently failed: 0, currently banned: 0) |
