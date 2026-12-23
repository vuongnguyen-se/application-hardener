"""Pure HTTP security header evaluators and multi-location aggregation (HDR-01..HDR-09)."""

from __future__ import annotations

import re
from typing import Callable, Mapping, Sequence, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

MIN_HSTS_MAX_AGE = 15_552_000  # 180 days (~6 months)
HSTS_MAX_AGE_RE = re.compile(r"^max-age\s*=\s*(\d+)$", re.IGNORECASE)
SERVER_VERSION_RE = re.compile(r"(?:/|\s)v?\d+(?:\.\d+)*|\d+\.\d+")

HeaderInput = Mapping[str, str | Sequence[str]] | Sequence[tuple[str, str]]


def normalize_headers(raw: HeaderInput) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            lower = str(key).strip().lower()
            if isinstance(value, str):
                normalized.setdefault(lower, []).append(value.strip())
            else:
                for item in value:
                    normalized.setdefault(lower, []).append(str(item).strip())
    else:
        for key, value in raw:
            lower = str(key).strip().lower()
            normalized.setdefault(lower, []).append(str(value).strip())
    return normalized


def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for chunk in csp_value.split(";"):
        part = chunk.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        # In CSP the first occurrence of a directive takes precedence.
        if name not in directives:
            directives[name] = [tok.lower() for tok in tokens[1:]]
    return directives


def eval_hdr_01(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("strict-transport-security", [])
    if not values:
        return "fail", "missing Strict-Transport-Security"
    if len(values) > 1:
        return "fail", f"duplicate Strict-Transport-Security headers ({len(values)})"

    ages: list[int] = []
    for directive in values[0].split(";"):
        d = directive.strip()
        if d.lower().startswith("max-age"):
            match = HSTS_MAX_AGE_RE.match(d)
            if not match:
                return "fail", f"invalid HSTS directive: {d}"
            ages.append(int(match.group(1)))

    if not ages:
        return "fail", "Strict-Transport-Security missing max-age"
    if len(ages) > 1:
        return "fail", "Strict-Transport-Security has duplicate max-age directives"
    if ages[0] < MIN_HSTS_MAX_AGE:
        return "fail", f"HSTS max-age={ages[0]} < {MIN_HSTS_MAX_AGE}"
    return "pass", f"max-age={ages[0]}"


def eval_hdr_02(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("content-security-policy", [])
    if not values:
        return "fail", "missing Content-Security-Policy"

    for val in values:
        directives = _parse_csp_directives(val)
        default_src = directives.get("default-src")
        if default_src != ["'none'"]:
            shown = " ".join(default_src) if default_src else "missing"
            return "fail", f"CSP default-src is {shown} (expected 'none')"
    return "pass", "default-src 'none'"


def eval_hdr_03(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("x-content-type-options", [])
    if not values:
        return "fail", "missing X-Content-Type-Options"
    if len(values) > 1 or values[0].lower() != "nosniff":
        return "fail", f"X-Content-Type-Options={', '.join(values)}"
    return "pass", "nosniff"


def eval_hdr_04(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    xfo_values = headers.get("x-frame-options", [])
    xfo_deny = len(xfo_values) == 1 and xfo_values[0].upper() == "DENY"
    csp_values = headers.get("content-security-policy", [])
    csp_none = any(
        _parse_csp_directives(val).get("frame-ancestors") == ["'none'"]
        for val in csp_values
    )

    if xfo_deny:
        return "pass", "X-Frame-Options: DENY"
    if csp_none:
        if xfo_values:
            shown = ", ".join(xfo_values)
            return "pass", f"CSP frame-ancestors 'none' (X-Frame-Options={shown} overridden by CSP)"
        return "pass", "CSP frame-ancestors 'none'"
    if xfo_values:
        return "fail", f"weak X-Frame-Options ({', '.join(xfo_values)}) and no CSP frame-ancestors 'none'"
    return "fail", "missing X-Frame-Options: DENY and CSP frame-ancestors 'none'"


def eval_hdr_05(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("referrer-policy", [])
    if not values:
        return "fail", "missing Referrer-Policy"
    if len(values) > 1 or values[0].lower() != "no-referrer":
        return "fail", f"Referrer-Policy={', '.join(values)}"
    return "pass", "no-referrer"


def eval_hdr_06(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = [v for v in headers.get("permissions-policy", []) if v]
    if not values:
        return "fail", "missing Permissions-Policy"
    directives = [part.strip() for part in values[0].split(",")]
    if len(values) != 1 or sorted(directives) != ["camera=()", "geolocation=()", "microphone=()"]:
        return "fail", "expected camera, geolocation and microphone to be disabled"
    return "pass", values[0]


def eval_hdr_07(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    coop = [v for v in headers.get("cross-origin-opener-policy", []) if v]
    corp = [v for v in headers.get("cross-origin-resource-policy", []) if v]
    missing: list[str] = []
    if not coop:
        missing.append("Cross-Origin-Opener-Policy")
    if not corp:
        missing.append("Cross-Origin-Resource-Policy")
    if missing:
        return "fail", f"missing {', '.join(missing)}"
    if coop != ["same-origin"] or corp != ["same-origin"]:
        return "fail", "COOP and CORP must both be same-origin"
    return "pass", f"COOP={coop[0]}; CORP={corp[0]}"


def eval_hdr_08(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("server", [])
    if not values:
        return "pass", "Server header absent"
    for val in values:
        if SERVER_VERSION_RE.search(val):
            return "fail", f"Server exposes version: {val}"
    return "pass", f"Server={', '.join(values)}"


def eval_hdr_09(raw: HeaderInput) -> tuple[str, str]:
    headers = normalize_headers(raw)
    values = headers.get("x-powered-by", [])
    if values:
        return "fail", f"X-Powered-By present: {', '.join(values)}"
    return "pass", "X-Powered-By absent"


def _evaluate_across_observations(
    ctx: AuditContext,
    evaluator: Callable[[HeaderInput], tuple[str, str]],
) -> tuple[str, str]:
    obs_list = ctx.http_observations
    if not obs_list:
        return "skip", "no HTTPS responses collected"

    failures: list[str] = []
    sample_pass = ""
    for obs in obs_list:
        status, detail = evaluator(obs.headers)
        if status == "fail":
            failures.append(f"{obs.path} ({obs.status}): {detail}")
        elif not sample_pass:
            sample_pass = detail

    if failures:
        summary = "; ".join(failures[:3])
        if len(failures) > 3:
            summary += f"; +{len(failures) - 3} more"
        return "fail", f"{len(failures)}/{len(obs_list)} responses failed: {summary}"
    return "pass", f"all {len(obs_list)} HTTPS responses passed ({sample_pass})"


def register(registry: CheckRegistry) -> None:
    specs = (
        (
            "HDR-01",
            "Strict-Transport-Security max-age is at least 6 months",
            "high",
            eval_hdr_01,
            "Include Strict-Transport-Security with max-age>=15552000 and always in every HTTPS location.",
        ),
        (
            "HDR-02",
            "Content-Security-Policy restricts default-src to 'none'",
            "high",
            eval_hdr_02,
            "Set Content-Security-Policy with default-src 'none' in edge/snippets/security-headers.conf.",
        ),
        (
            "HDR-03",
            "X-Content-Type-Options is nosniff",
            "medium",
            eval_hdr_03,
            "Set X-Content-Type-Options: nosniff with always and hide duplicate upstream headers.",
        ),
        (
            "HDR-04",
            "Frame protection sets DENY or frame-ancestors 'none'",
            "medium",
            eval_hdr_04,
            "Set X-Frame-Options: DENY (remove weaker overrides) and CSP frame-ancestors 'none'.",
        ),
        (
            "HDR-05",
            "Referrer-Policy is no-referrer",
            "medium",
            eval_hdr_05,
            "Set Referrer-Policy: no-referrer in the shared security headers snippet.",
        ),
        (
            "HDR-06",
            "Permissions-Policy disables camera, microphone and geolocation",
            "low",
            eval_hdr_06,
            "Set Permissions-Policy in the shared security headers snippet.",
        ),
        (
            "HDR-07",
            "COOP and CORP headers are present",
            "low",
            eval_hdr_07,
            "Set Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy in the shared snippet.",
        ),
        (
            "HDR-08",
            "Server header exposes no version number",
            "high",
            eval_hdr_08,
            "Set server_tokens off; in edge/nginx.conf.",
        ),
        (
            "HDR-09",
            "X-Powered-By header is absent",
            "medium",
            eval_hdr_09,
            "Hide X-Powered-By via proxy_hide_header and never emit it from the app.",
        ),
    )

    for check_id, title, severity, fn, remediation in specs:
        def _make_check(evaluator: Callable[[HeaderInput], tuple[str, str]]) -> Callable[[AuditContext], tuple[str, str]]:
            return lambda ctx: _evaluate_across_observations(ctx, evaluator)

        registry.check(check_id, title, "HDR", severity, remediation=remediation)(_make_check(fn))
