"""HTTP redirect, policy, auth, limit, and error-hygiene checks (HTTP-01..HTTP-09)."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import secrets
import socket
import ssl
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry, HttpObservation

LARGE_BODY_BYTES = 1_153_434  # 1.1 MiB (> 1 MiB nginx client_max_body_size)
ALLOWED_REDIRECT_HOSTS = ("localhost", "127.0.0.1", "::1", "aegis.local")
STACK_TRACE_MARKERS = (
    "Traceback",
    "at Object",
    "Error:",
    "node:internal",
    "Exception in",
    "SyntaxError:",
    "TypeError:",
    "ReferenceError:",
)


@dataclass(frozen=True)
class HttpResult:
    observation: HttpObservation | None
    error: str | None = None


def _build_ssl_context(ctx: AuditContext) -> ssl.SSLContext:
    cfg = ctx.config
    if not cfg.insecure and cfg.ca_path.exists():
        context = ssl.create_default_context(cafile=str(cfg.ca_path))
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context
    if cfg.insecure and cfg.mode == "baseline":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    # Hardened run without CA file: keep verification strict so TLS errors are visible.
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def default_http_requester(
    ctx: AuditContext,
    scheme: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    label: str = "",
) -> HttpResult:
    from aegis_audit import HttpObservation

    cfg = ctx.config
    port = cfg.http_port if scheme == "http" else cfg.https_port
    req_headers = {"Connection": "close", "User-Agent": "aegis-audit/0.1.0"}
    if headers:
        req_headers.update(headers)

    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ssl_ctx = _build_ssl_context(ctx)
            conn = http.client.HTTPSConnection(
                cfg.target,
                port=port,
                timeout=cfg.http_timeout,
                context=ssl_ctx,
            )
        else:
            conn = http.client.HTTPConnection(cfg.target, port=port, timeout=cfg.http_timeout)

        # Override only the TCP destination. http.client still uses the logical host for Host and SNI.
        if cfg.target == "localhost":
            conn._create_connection = lambda address, timeout, source: socket.create_connection(
                (cfg.connect_host, address[1]), timeout, source
            )

        # Send request without following redirects.
        send_error: OSError | None = None
        try:
            conn.request(method, path, body=body, headers=req_headers)
        except (BrokenPipeError, ConnectionResetError) as exc:
            send_error = exc

        try:
            resp = conn.getresponse()
        except Exception as exc:
            if send_error is not None:
                return HttpResult(None, f"connection_reset:{type(send_error).__name__}")
            return HttpResult(None, f"response_error:{type(exc).__name__}")

        raw_body = resp.read(65536)
        resp_headers = tuple((k, v) for k, v in resp.getheaders())
        request_id = ""
        for k, v in resp_headers:
            if k.lower() == "x-request-id":
                request_id = v.strip()
                break
        text = raw_body.decode("utf-8", errors="replace")
        obs = HttpObservation(
            label=label or f"{method} {path}",
            method=method,
            path=path,
            status=resp.status,
            headers=resp_headers,
            body_text=text,
            request_id=request_id,
            scheme=scheme,
        )
        return HttpResult(obs)
    except (ssl.SSLError, TimeoutError, ConnectionRefusedError, OSError, http.client.HTTPException) as exc:
        return HttpResult(None, f"{type(exc).__name__}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _request(
    ctx: AuditContext,
    scheme: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    label: str = "",
    record: bool = True,
) -> HttpResult:
    requester = ctx.http_requester or default_http_requester
    res = requester(ctx, scheme, method, path, headers=headers, body=body, label=label)
    assert isinstance(res, HttpResult)
    if record and res.observation is not None:
        ctx.record_http_observation(res.observation)
        if res.observation.status == 429 and path.startswith("/api/") and not ctx.recovery_waited:
            # Only retry explicit throttle responses, never ambiguous transport failures or burst probes.
            ctx.recovery_waited = True
            time.sleep(22)  # Drain the lab's 10-request burst at 30 requests/minute.
            return _request(ctx, scheme, method, path, headers, body, label, record)
    return res


def _get_header(obs: HttpObservation, name: str) -> str:
    target = name.lower()
    for k, v in obs.headers:
        if k.lower() == target:
            return v.strip()
    return ""


def _find_stack_marker(body_text: str) -> str | None:
    for marker in STACK_TRACE_MARKERS:
        if marker in body_text:
            return marker
    return None


def _ensure_baseline_health(ctx: AuditContext) -> HttpObservation | None:
    if not ctx.http_collected:
        ctx.http_collected = True
        _request(ctx, "https", "GET", "/api/health", label="health")
    for obs in reversed(ctx.http_observations):
        if obs.label == "health":
            return obs
    return None


def _is_health_ok(obs: HttpObservation) -> bool:
    if obs.status != 200:
        return False
    try:
        payload = json.loads(obs.body_text)
    except json.JSONDecodeError:
        return False
    return isinstance(payload, dict) and payload.get("status") == "ok"


def check_http_01(ctx: AuditContext) -> tuple[str, str]:
    probe_path = "/aegis-redirect-check?x=1"
    res = _request(ctx, "http", "GET", probe_path, label="http_redirect", record=False)
    if res.observation is None:
        return "fail", f"plain HTTP probe failed: {res.error}"

    obs = res.observation
    if obs.status != 308:
        return "fail", f"expected 308 redirect on plain HTTP, got {obs.status}"

    location = _get_header(obs, "location")
    if not location:
        return "fail", "308 response missing Location header"

    try:
        parsed = urlsplit(location)
        actual_port = parsed.port or 443
    except ValueError:
        return "fail", "malformed redirect Location"
    if parsed.scheme.lower() != "https":
        return "fail", f"redirect Location is not https:// ({location})"

    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_REDIRECT_HOSTS:
        return "fail", f"unsafe redirect target host: {host or 'missing'}"

    if actual_port != ctx.config.https_port:
        return (
            "fail",
            f"308 redirect port mismatch: got {actual_port}, expected {ctx.config.https_port} ({location})",
        )

    actual_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    if actual_path != probe_path:
        return "fail", f"308 redirect did not preserve path/query: got {actual_path}, expected {probe_path}"

    return "pass", f"308 -> {location}"


def _check_paths_404(ctx: AuditContext, paths: tuple[str, ...]) -> tuple[str, str]:
    _ensure_baseline_health(ctx)
    bad: list[str] = []
    errors: list[str] = []
    for path in paths:
        res = _request(ctx, "https", "GET", path, label=f"probe:{path}", record=True)
        if res.observation is None:
            errors.append(f"{path}:{res.error}")
        elif res.observation.status != 404:
            bad.append(f"{path}={res.observation.status}")

    if errors and not bad:
        return "fail", f"HTTPS probe error(s): {', '.join(errors)}"
    if bad or errors:
        parts = bad + errors
        return "fail", f"expected 404 for all probes; got {', '.join(parts)}"
    return "pass", f"all returned 404: {', '.join(paths)}"


def check_http_02(ctx: AuditContext) -> tuple[str, str]:
    return _check_paths_404(ctx, ("/.env", "/.git/config"))


def check_http_03(ctx: AuditContext) -> tuple[str, str]:
    return _check_paths_404(ctx, ("/wp-login.php", "/phpmyadmin", "/xmlrpc.php"))


def _throttled(obs: HttpObservation) -> tuple[str, str]:
    return "skip", f"{obs.label} returned 429; rate-limited after the shared recovery wait"


def check_http_04(ctx: AuditContext) -> tuple[str, str]:
    baseline = _ensure_baseline_health(ctx)
    if baseline and baseline.status == 429:
        return _throttled(baseline)
    probes = (("TRACE", "/api/health"), ("PUT", "/api/items"), ("DELETE", "/api/items"))
    bad: list[str] = []
    limited: list[str] = []
    for method, path in probes:
        res = _request(ctx, "https", method, path, label=f"method:{method}", record=True)
        if res.observation is None:
            bad.append(f"{method} {path}:{res.error}")
        elif res.observation.status == 429:
            limited.append(res.observation.label)
        elif res.observation.status != 405:
            bad.append(f"{method} {path}={res.observation.status}")
    if bad:
        return "fail", f"expected 405 for disallowed methods; got {', '.join(bad)}"
    if limited:
        return "skip", f"{', '.join(limited)} returned 429; method checks rate-limited"
    return "pass", "TRACE, PUT, DELETE all returned 405"


def check_http_05(ctx: AuditContext) -> tuple[str, str]:
    baseline = _ensure_baseline_health(ctx)
    if baseline and baseline.status == 429:
        return _throttled(baseline)
    path = "/api/nonexistent-aegis-probe"
    res = _request(ctx, "https", "GET", path, label="unknown_api_route", record=True)
    if res.observation is None:
        return "fail", f"unknown API probe failed: {res.error}"

    obs = res.observation
    if obs.status == 429:
        return _throttled(obs)
    if obs.status != 404:
        return "fail", f"{path} returned {obs.status}, expected 404"

    ctype = _get_header(obs, "content-type").lower()
    if "application/json" not in ctype:
        return "fail", f"{path} returned non-JSON Content-Type: {ctype or 'missing'}"

    try:
        parsed = json.loads(obs.body_text)
    except json.JSONDecodeError:
        return "fail", f"{path} 404 body is not valid JSON"
    if not isinstance(parsed, dict):
        return "fail", f"{path} 404 JSON body is not an object"

    marker = _find_stack_marker(obs.body_text)
    if marker:
        return "fail", f"{path} 404 body contains stack trace marker: {marker}"
    return "pass", f"{path} returned JSON 404 without stack trace"


def check_http_06(ctx: AuditContext) -> tuple[str, str]:
    ctx.auth_request_id = ""
    baseline = _ensure_baseline_health(ctx)
    if baseline and baseline.status == 429:
        return _throttled(baseline)
    payload = b'{"title":"aegis-audit-probe"}'
    json_hdr = {"Content-Type": "application/json"}

    unauth = _request(
        ctx,
        "https",
        "POST",
        "/api/items",
        headers=json_hdr,
        body=payload,
        label="items_unauth",
        record=True,
    )
    if unauth.observation is None:
        return "fail", f"unauthenticated POST /api/items failed: {unauth.error}"
    if unauth.observation.status == 429:
        return _throttled(unauth.observation)
    if unauth.observation.status != 401:
        return "fail", f"POST /api/items without token returned {unauth.observation.status}, expected 401"

    wrong = _request(
        ctx, "https", "POST", "/api/items",
        headers={**json_hdr, "Authorization": f"Bearer {secrets.token_hex(32)}"},
        body=payload, label="items_wrong_token",
    )
    if wrong.observation is None:
        return "fail", f"invalid bearer POST /api/items failed: {wrong.error}"
    if wrong.observation.status == 429:
        return _throttled(wrong.observation)
    if wrong.observation.status != 401:
        return "fail", f"items_wrong_token returned {wrong.observation.status}, expected 401"

    if not ctx.config.token:
        return "skip", "401 without token verified; API_TOKEN missing so 201 positive control skipped"

    auth_headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {ctx.config.token}",
    }
    auth = _request(
        ctx,
        "https",
        "POST",
        "/api/items",
        headers=auth_headers,
        body=payload,
        label="items_auth",
        record=True,
    )
    if auth.observation is None:
        return "fail", f"authenticated POST /api/items failed: {auth.error}"
    if auth.observation.status == 429:
        return _throttled(auth.observation)
    if auth.observation.status == 409:
        return "fail", "POST /api/items with valid token returned 409 (items store capacity full)"
    if auth.observation.status != 201:
        return "fail", f"POST /api/items with valid token returned {auth.observation.status}, expected 201"
    if auth.observation.request_id:
        ctx.auth_request_id = auth.observation.request_id
    return "pass", "401 without token and with invalid token, 201 with valid bearer token"


def check_http_07(ctx: AuditContext) -> tuple[str, str]:
    baseline = _ensure_baseline_health(ctx)
    if baseline and baseline.status == 429:
        return _throttled(baseline)
    padding = b"a" * (LARGE_BODY_BYTES - len(b'{"title":""}'))
    body = b'{"title":"' + padding + b'"}'
    res = _request(
        ctx,
        "https",
        "POST",
        "/api/items",
        headers={"Content-Type": "application/json"},
        body=body,
        label="body_limit_1m",
        record=True,
    )
    if res.observation is None:
        return "fail", f"oversized body probe failed: {res.error}"

    obs = res.observation
    if obs.status == 429:
        return _throttled(obs)
    if obs.status != 413:
        return "fail", f"1.1 MiB body returned {obs.status}, expected 413"

    ctype = _get_header(obs, "content-type").lower()
    if "application/json" in ctype or "payload_too_large" in obs.body_text:
        return "fail", "413 originated from upstream app (4 KiB JSON cap), not edge 1 MiB limit"

    if not obs.request_id:
        return "skip", "non-JSON 413 returned, but X-Request-ID missing to confirm edge origin in log"

    import checks_logs

    log_text, log_err = checks_logs.load_edge_log(ctx, refresh=True)
    if log_err is not None or log_text is None:
        return "skip", f"non-JSON 413 returned, but edge log unavailable to confirm edge origin ({log_err or 'empty'})"

    matched_row: dict[str, object] | None = None
    for line in log_text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and str(obj.get("request_id", "")).strip() == obs.request_id:
            matched_row = obj
            break

    if matched_row is None:
        return "skip", "non-JSON 413 returned, but matching request_id not found in edge access log"
    if matched_row.get("status") != 413:
        return "fail", f"edge log status mismatch for 413 request_id: got {matched_row.get('status')}"
    upstream_time = matched_row.get("upstream_time")
    if not isinstance(upstream_time, str):
        return "skip", "edge log lacks a string upstream_time for the 413 request"
    if upstream_time not in ("", "-"):
        return "fail", "edge log shows 413 was proxied upstream (upstream_time present), not rejected at edge"
    return "pass", "413 rejected at edge (1 MiB limit; matching edge log has empty upstream_time)"


def check_http_08(ctx: AuditContext) -> tuple[str, str]:
    baseline = _ensure_baseline_health(ctx)
    if baseline is None:
        return "skip", "baseline /api/health probe unavailable; cannot verify rate limit safely"
    if baseline.status == 429:
        return _throttled(baseline)
    if not _is_health_ok(baseline):
        return "fail", f"baseline /api/health unhealthy (status={baseline.status}, expected 200 ok)"

    burst = ctx.config.rate_limit_burst
    delay = ctx.config.rate_limit_delay

    first_429_at: int | None = None
    count_429 = 0
    errors = 0

    for idx in range(1, burst + 1):
        res = _request(ctx, "https", "GET", "/api/health", label=f"burst_{idx}", record=False)
        if idx == 1:
            if res.observation is None:
                return "skip", f"first burst request failed to connect ({res.error})"
            if res.observation.status == 429:
                ctx.record_http_observation(res.observation)
                return (
                    "skip",
                    "burst_1 already returned 429; rate-limit bucket not recovered, wait and retry",
                )
            if not _is_health_ok(res.observation):
                return (
                    "fail",
                    f"first burst request returned {res.observation.status}, expected 200 ok",
                )
        elif res.observation is None:
            errors += 1
        elif res.observation.status == 429:
            count_429 += 1
            if first_429_at is None:
                first_429_at = idx
                ctx.record_http_observation(res.observation)
        if idx < burst and delay > 0:
            time.sleep(delay)

    if count_429 > 0:
        return "pass", f"health 200 ok control passed; 429 observed at request {first_429_at} ({count_429}/{burst} throttled)"
    if errors == burst - 1:
        return "fail", f"remaining {errors} burst requests failed to connect after initial 200 ok"
    return "fail", f"no 429 observed in {burst} requests (errors={errors})"


def check_http_09(ctx: AuditContext) -> tuple[str, str]:
    error_obs = [obs for obs in ctx.http_observations if obs.status >= 400]
    if not error_obs:
        return "skip", "no error responses (status >= 400) observed"

    leaks: list[str] = []
    for obs in error_obs:
        marker = _find_stack_marker(obs.body_text)
        if marker:
            leaks.append(f"{obs.path} ({obs.status}): {marker}")

    if leaks:
        return "fail", f"stack trace marker(s) in error bodies: {'; '.join(leaks[:3])}"
    return "pass", f"no stack trace markers in {len(error_obs)} error response(s)"


def register(registry: CheckRegistry) -> None:
    registry.check(
        "HTTP-01",
        "Plain HTTP returns 308 redirect to HTTPS",
        "HTTP",
        "high",
        remediation="Configure HTTP server on 8080 to return 308 https://$host:8443$request_uri.",
    )(check_http_01)
    registry.check(
        "HTTP-02",
        "Dotfile probes return 404",
        "HTTP",
        "high",
        remediation="Block dotfiles (location ~ /\\.) with return 404 in edge/conf.d/aegis.conf.",
    )(check_http_02)
    registry.check(
        "HTTP-03",
        "Scanner probes return 404",
        "HTTP",
        "medium",
        remediation="Return 404 for wp-login.php, phpmyadmin, and xmlrpc.php in edge/conf.d/aegis.conf.",
    )(check_http_03)
    registry.check(
        "HTTP-04",
        "Disallowed HTTP methods return 405",
        "HTTP",
        "high",
        remediation="Allow only GET, HEAD, and POST methods on the edge HTTPS server.",
    )(check_http_04)
    registry.check(
        "HTTP-05",
        "Unknown API route returns JSON 404 without stack trace",
        "HTTP",
        "low",
        remediation="Proxy /api/ routes to the Node API so unknown API paths return JSON 404.",
    )(check_http_05)
    registry.check(
        "HTTP-06",
        "POST /api/items enforces bearer authentication",
        "HTTP",
        "high",
        remediation="Require 401 for absent or invalid tokens and 201 for a valid token.",
    )(check_http_06)
    registry.check(
        "HTTP-07",
        "Request body over 1 MiB returns 413",
        "HTTP",
        "medium",
        remediation="Set client_max_body_size 1m; in edge/conf.d/aegis.conf.",
    )(check_http_07)
    registry.check(
        "HTTP-08",
        "Request burst triggers 429 rate limit",
        "HTTP",
        "high",
        remediation="Enable limit_req zone/burst with limit_req_status 429 in edge/nginx.conf and aegis.conf.",
    )(check_http_08)
    registry.check(
        "HTTP-09",
        "Error bodies contain no stack trace markers",
        "HTTP",
        "medium",
        remediation="Return sanitized JSON/edge error bodies without raw stack traces or exception dumps.",
    )(check_http_09)
