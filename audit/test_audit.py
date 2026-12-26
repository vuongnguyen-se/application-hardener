"""Offline unit and contract tests for the Aegis Phase 5 audit harness."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

AUDIT_DIR = Path(__file__).resolve().parent
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import aegis_audit
import checks_headers
import checks_http
import checks_isolation
import checks_logs
import checks_net
import checks_tls

SENTINEL_TOKEN = "sentinel-test-token-9876543210abcdef"

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Server": "nginx",
}


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part == 0:
            out.append(0)
            continue
        chunks = [part & 0x7F]
        part >>= 7
        while part:
            chunks.append(0x80 | (part & 0x7F))
            part >>= 7
        out.extend(reversed(chunks))
    return _der_tlv(0x06, bytes(out))


def _make_synthetic_cert_der(
    alg_oid: str,
    spki_body: bytes,
    not_after: datetime,
    param_oid: str | None = None,
) -> bytes:
    not_before = not_after - timedelta(days=90)
    nb = _der_tlv(0x18, not_before.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
    na = _der_tlv(0x18, not_after.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
    alg_inner = _der_oid(alg_oid) + (_der_oid(param_oid) if param_oid else b"")
    spki = _der_tlv(0x30, _der_tlv(0x30, alg_inner) + _der_tlv(0x03, b"\x00" + spki_body))
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
        + _der_tlv(0x02, b"\x01")
        + _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11"))
        + _der_tlv(0x30, b"")
        + _der_tlv(0x30, nb + na)
        + _der_tlv(0x30, b"")
        + spki,
    )
    return _der_tlv(0x30, tbs + _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11")) + _der_tlv(0x03, b"\x00\x01"))


def _make_rsa_cert_der(bits: int, not_after: datetime) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    mod_bytes = modulus.to_bytes((modulus.bit_length() + 8) // 8, "big")
    rsa_key = _der_tlv(0x30, _der_tlv(0x02, mod_bytes) + _der_tlv(0x02, b"\x01\x00\x01"))
    return _make_synthetic_cert_der(checks_tls.OID_RSA, rsa_key, not_after)


def _make_ec_cert_der(curve_oid: str, not_after: datetime) -> bytes:
    return _make_synthetic_cert_der(checks_tls.OID_EC_PUBLIC_KEY, b"\x04" + b"\x01" * 64, not_after, curve_oid)


def _default_published_ports() -> dict[str, dict[str, list[dict[str, str]] | None]]:
    return {
        "aegis-edge": {
            "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
            "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
        },
        "aegis-app": {"3080/tcp": None},
        "aegis-bastion": {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "2222"}]},
    }


def _default_log_text(req_id: str = "req-good-001", req_413_id: str = "req-413-001", req_auth_id: str = "req-auth-001") -> str:
    rows = [
        {"time": "2026-12-22T12:00:00Z", "request_id": req_id, "status": 200, "upstream_time": "0.002"},
        {"time": "2026-12-22T12:00:01Z", "request_id": req_auth_id, "status": 201, "upstream_time": "0.003"},
        {"time": "2026-12-22T12:00:02Z", "request_id": req_413_id, "status": 413, "upstream_time": ""},
    ]
    return "\n".join(json.dumps(r) for r in rows) + "\n"


def _make_good_http_requester(
    headers_override: dict[str, dict[str, str]] | None = None,
    req_id: str = "req-good-001",
    req_auth_id: str = "req-auth-001",
    req_413_id: str = "req-413-001",
    items_auth_status: int = 201,
    burst_429_at: int | None = 12,
    health_status: int = 200,
    first_burst_status: int | None = None,
    body_limit_status: int = 413,
    body_limit_ctype: str = "text/html",
    body_limit_body: str = "<html>413 Request Entity Too Large</html>",
    error_body_override: dict[str, str] | None = None,
    auth_error: str | None = None,
):
    headers_override = headers_override or {}
    error_body_override = error_body_override or {}
    state = {"burst": 0}

    def requester(ctx, scheme, method, path, headers=None, body=None, label=""):
        if scheme == "http":
            return checks_http.HttpResult(
                aegis_audit.HttpObservation(
                    label=label,
                    method=method,
                    path=path,
                    status=308,
                    headers=(("Location", f"https://localhost:{ctx.config.https_port}{path}"),),
                    body_text="",
                    scheme="http",
                )
            )

        status = 200
        resp_body = '{"status":"ok"}'
        resp_headers = dict(GOOD_HEADERS)
        resp_headers["Content-Type"] = "application/json"
        resp_headers["X-Request-ID"] = req_id

        if label == "health":
            status = health_status
            if status != 200:
                resp_body = '{"error":"unavailable"}'
        elif path in ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin", "/xmlrpc.php"):
            status = 404
            resp_body = "<html>404</html>"
            resp_headers["Content-Type"] = "text/html"
        elif method in ("TRACE", "PUT", "DELETE"):
            status = 405
            resp_body = "<html>405</html>"
            resp_headers["Content-Type"] = "text/html"
        elif path == "/api/nonexistent-aegis-probe":
            status = 404
            resp_body = '{"error":"not_found"}'
        elif path == "/api/items" and method == "POST":
            if label == "body_limit_1m":
                status = body_limit_status
                resp_body = body_limit_body
                resp_headers["Content-Type"] = body_limit_ctype
                resp_headers["X-Request-ID"] = req_413_id
            elif headers and "Authorization" in headers and headers["Authorization"] == f"Bearer {ctx.config.token}":
                if auth_error is not None:
                    return checks_http.HttpResult(None, auth_error)
                status = items_auth_status
                resp_body = '{"item":{"id":1}}' if status == 201 else '{"error":"items_full"}'
                resp_headers["X-Request-ID"] = req_auth_id
            else:
                status = 401
                resp_body = '{"error":"unauthorized"}'
        elif label.startswith("burst_"):
            state["burst"] += 1
            if state["burst"] == 1 and first_burst_status is not None:
                status = first_burst_status
                resp_body = '{"status":"ok"}' if status == 200 else '{"error":"unavailable"}'
            elif burst_429_at is not None and state["burst"] >= burst_429_at:
                status = 429
                resp_body = "<html>429</html>"
                resp_headers["Content-Type"] = "text/html"

        if label in headers_override:
            resp_headers = dict(headers_override[label])
        if path in error_body_override:
            resp_body = error_body_override[path]

        return checks_http.HttpResult(
            aegis_audit.HttpObservation(
                label=label,
                method=method,
                path=path,
                status=status,
                headers=tuple(resp_headers.items()),
                body_text=resp_body,
                request_id=resp_headers.get("X-Request-ID", ""),
                scheme="https",
            )
        )

    return requester


def _make_docker_stub(
    missing_docker: bool = False,
    stopped_containers: set[str] | None = None,
    health_map: dict[str, str | None] | None = None,
    ports_present: bool = True,
    app_internal: bool = True,
    egress_rc: int = 2,
    egress_stderr: str = "ENETUNREACH",
    wget_status_line: str = "  HTTP/1.1 200 OK\n",
    log_text: str | None = None,
    f2b_rc: int = 0,
    f2b_stdout: str = "Status for the jail: sshd\n   |- Currently failed:\t0\n   |- Currently banned:\t0\n",
    published_ports: dict[str, dict[str, list[dict[str, str]] | None]] | None = None,
):
    stopped = stopped_containers or set()
    health_cfg = health_map or {}
    published = _default_published_ports() if published_ports is None else published_ports
    if log_text is None:
        log_text = _default_log_text()

    def runner(args: list[str], timeout: float) -> aegis_audit.ExecResult:
        if missing_docker:
            return aegis_audit.ExecResult(127, "", "", error="docker_missing")
        if args[0] == "inspect":
            name = args[1]
            if name in stopped:
                return aegis_audit.ExecResult(1, "", f"Error: No such object: {name}")
            net_name = "aegis_app-net" if name == "aegis-app" else "aegis_edge-net"
            state_obj: dict[str, object] = {"Running": True}
            h_status = health_cfg.get(name, "healthy")
            if h_status is not None:
                state_obj["Health"] = {"Status": h_status}
            net_settings: dict[str, object] = {"Networks": {net_name: {}}}
            if ports_present:
                net_settings["Ports"] = published.get(name, {})
            payload = [{"State": state_obj, "NetworkSettings": net_settings}]
            return aegis_audit.ExecResult(0, json.dumps(payload), "")
        if args[:2] == ["network", "inspect"]:
            return aegis_audit.ExecResult(0, json.dumps([{"Internal": app_internal}]), "")
        if args[0] == "exec":
            container = args[1]
            if container in stopped:
                return aegis_audit.ExecResult(1, "", f"No such container: {container}")
            if "wget" in args:
                return aegis_audit.ExecResult(0, '{"status":"ok","uptime":10}', wget_status_line)
            if "node" in args:
                return aegis_audit.ExecResult(egress_rc, "", egress_stderr)
            if "cat" in args:
                return aegis_audit.ExecResult(0, log_text, "")
            if "fail2ban-client" in args:
                return aegis_audit.ExecResult(f2b_rc, f2b_stdout, "")
        return aegis_audit.ExecResult(1, "", f"unexpected docker args: {args}")

    return runner


def _make_good_tls_probe(cert_der: bytes):
    def probe(host, port, timeout, version_name, server_hostname, ca_path=None, verify=True, legacy_ciphers=False):
        if version_name in ("TLSv1.0", "TLSv1.1"):
            return checks_tls.TlsProbeOutcome("refused", "TLSV1_ALERT_PROTOCOL_VERSION")
        return checks_tls.TlsProbeOutcome(
            "ok",
            "handshake succeeded",
            protocol=version_name,
            cipher="TLS_AES_256_GCM_SHA384",
            cert_der=cert_der,
        )

    return probe


class RegistryAndSchemaTests(unittest.TestCase):
    def test_catalogue_has_34_unique_ids_and_96_points(self) -> None:
        registry = aegis_audit.build_default_registry()
        ordered = registry.ordered()
        ids = [c.id for c in ordered]
        self.assertEqual(len(ids), 34)
        self.assertEqual(len(set(ids)), 34)
        self.assertEqual(tuple(ids), aegis_audit.EXPECTED_CHECK_IDS)

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        weight_total = 0
        for chk in ordered:
            counts[chk.severity] += 1
            weight_total += aegis_audit.SEVERITY_WEIGHTS[chk.severity]
        self.assertEqual(counts, {"critical": 5, "high": 16, "medium": 10, "low": 3})
        self.assertEqual(weight_total, 96)

    def test_registry_rejects_duplicate_and_missing_ids(self) -> None:
        reg = aegis_audit.CheckRegistry()
        reg.check("NET-01", "t", "NET", "high")(lambda ctx: ("pass", "ok"))
        with self.assertRaises(aegis_audit.ConfigError):
            reg.check("NET-01", "dup", "NET", "high")(lambda ctx: ("pass", "ok"))
        with self.assertRaises(aegis_audit.ConfigError):
            reg.validate_catalogue()

    def test_scoring_rounding_skips_and_zero_denominator(self) -> None:
        ordered = aegis_audit.build_default_registry().ordered()

        def mk(status_map: dict[str, str]) -> list[aegis_audit.CheckResult]:
            return [
                aegis_audit.CheckResult(c.id, c.title, c.category, c.severity, status_map.get(c.id, "pass"), "e")
                for c in ordered
            ]

        high_fail = aegis_audit.compute_summary(mk({"HDR-01": "fail"}))
        self.assertEqual(high_fail["score"], 97)
        self.assertEqual(high_fail["verdict"], "FAIL")

        med_fail = aegis_audit.compute_summary(mk({"HDR-03": "fail"}))
        self.assertEqual(med_fail["score"], 98)
        self.assertEqual(med_fail["verdict"], "PASS")

        crit_fail = aegis_audit.compute_summary(mk({"ISO-02": "fail"}))
        self.assertEqual(crit_fail["verdict"], "FAIL")
        self.assertEqual(crit_fail["score"], 95)

        skip_summary = aegis_audit.compute_summary(mk({"ISO-01": "skip", "LOG-03": "skip"}))
        self.assertEqual(skip_summary["skip"], 2)
        self.assertEqual(skip_summary["score"], 100)
        self.assertEqual(skip_summary["verdict"], "FAIL")
        self.assertEqual(aegis_audit.compute_summary(mk({"LOG-03": "skip"}))["verdict"], "PASS")

        all_skip = aegis_audit.compute_summary(mk({c.id: "skip" for c in ordered}))
        self.assertIsNone(all_skip["score"])
        self.assertEqual(all_skip["verdict"], "FAIL")

    def test_report_schema_exact_keys_and_secret_redaction(self) -> None:
        cfg = aegis_audit.AuditConfig(token=SENTINEL_TOKEN)
        result = aegis_audit.CheckResult(
            "LOG-02",
            "title|pipe",
            "LOG",
            "high",
            "fail",
            aegis_audit.sanitize_evidence(f"leaked {SENTINEL_TOKEN} and Bearer abcdef\nline2", SENTINEL_TOKEN),
            remediation="fix|it\nnow",
        )
        report = aegis_audit.build_report(cfg, [result], generated_at="2026-12-22T12:00:00Z")
        self.assertEqual(set(report.keys()), {"target", "mode", "generatedAt", "tool", "summary", "results"})
        self.assertEqual(set(report["tool"].keys()), {"name", "version"})
        self.assertEqual(set(report["summary"].keys()), {"total", "pass", "fail", "skip", "score", "verdict"})
        self.assertEqual(
            set(report["results"][0].keys()),
            {"id", "title", "category", "severity", "status", "evidence"},
        )

        json_text = json.dumps(report)
        md_text = aegis_audit.render_markdown(report, {"LOG-02": result.remediation})
        self.assertNotIn(SENTINEL_TOKEN, json_text)
        self.assertNotIn("abcdef", json_text)
        self.assertNotIn(SENTINEL_TOKEN, md_text)
        self.assertIn("title\\|pipe", md_text)
        self.assertIn("fix\\|it now", md_text)


class HeaderChecksTests(unittest.TestCase):
    def test_all_nine_headers_pass_on_good_mixed_case_map(self) -> None:
        mixed = {k.upper(): v for k, v in GOOD_HEADERS.items()}
        for fn in (
            checks_headers.eval_hdr_01,
            checks_headers.eval_hdr_02,
            checks_headers.eval_hdr_03,
            checks_headers.eval_hdr_04,
            checks_headers.eval_hdr_05,
            checks_headers.eval_hdr_06,
            checks_headers.eval_hdr_07,
            checks_headers.eval_hdr_08,
            checks_headers.eval_hdr_09,
        ):
            self.assertEqual(fn(mixed)[0], "pass", fn.__name__)

    def test_r5_frame_protection_or_semantics(self) -> None:
        only_xfo = {"X-Frame-Options": "DENY"}
        self.assertEqual(checks_headers.eval_hdr_04(only_xfo)[0], "pass")

        only_csp = {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}
        self.assertEqual(checks_headers.eval_hdr_04(only_csp)[0], "pass")

        sameorigin_with_csp = {
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "X-Frame-Options": "SAMEORIGIN",
        }
        status, evidence = checks_headers.eval_hdr_04(sameorigin_with_csp)
        self.assertEqual(status, "pass")
        self.assertIn("overridden by CSP", evidence)

        # Nginx add_header drop regression: SAMEORIGIN without CSP frame-ancestors fails.
        both_weak = {"X-Frame-Options": "SAMEORIGIN", "Content-Security-Policy": "default-src 'none'"}
        self.assertEqual(checks_headers.eval_hdr_04(both_weak)[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_04({})[0], "fail")

    def test_hsts_csp_server_and_powered_by_edge_cases(self) -> None:
        self.assertEqual(checks_headers.eval_hdr_01({"Strict-Transport-Security": "max-age=100"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_01({"Strict-Transport-Security": "max-age=15552000"})[0], "pass")
        self.assertEqual(
            checks_headers.eval_hdr_01([("Strict-Transport-Security", "max-age=63072000"), ("Strict-Transport-Security", "max-age=0")])[0],
            "fail",
        )
        self.assertEqual(checks_headers.eval_hdr_02({"Content-Security-Policy": "default-src 'none' https://x"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_03({"X-Content-Type-Options": "sniff"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_05({"Referrer-Policy": "origin"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_06({})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_07({"Cross-Origin-Opener-Policy": "same-origin"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_08({"Server": "nginx/1.27.3"})[0], "fail")
        self.assertEqual(checks_headers.eval_hdr_08({"Server": "nginx"})[0], "pass")
        self.assertEqual(checks_headers.eval_hdr_09({"X-Powered-By": "Express"})[0], "fail")

    def test_error_only_missing_hsts_fails_hdr_01(self) -> None:
        ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig())
        ctx.record_http_observation(
            aegis_audit.HttpObservation("health", "GET", "/api/health", 200, tuple(GOOD_HEADERS.items()), "{}")
        )
        no_hsts = {k: v for k, v in GOOD_HEADERS.items() if k != "Strict-Transport-Security"}
        ctx.record_http_observation(
            aegis_audit.HttpObservation("method", "TRACE", "/api/health", 405, tuple(no_hsts.items()), "")
        )
        status, evidence = checks_headers._evaluate_across_observations(ctx, checks_headers.eval_hdr_01)
        self.assertEqual(status, "fail")
        self.assertIn("/api/health (405)", evidence)


class NetTlsHttpIsoLogTests(unittest.TestCase):
    def test_n2_edge_refusal_takes_precedence_over_timeout(self):
        for http, https, expected in (
            ("refused", "timeout", "fail"),
            ("timeout", "refused", "fail"),
            ("connected", "timeout", "skip"),
            ("connected", "refused", "fail"),
        ):
            with self.subTest(http=http, https=https):
                def probe(host, port, timeout):
                    state = {8080: http, 8443: https, 2222: "connected"}.get(port, "refused")
                    return state == "connected", state

                ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(),
                                               docker_runner=_make_docker_stub(), tcp_probe=probe)
                status, evidence = checks_net.check_net_01(ctx)
                self.assertEqual(status, expected)
                self.assertIn(f"8080:{http}", evidence)
                self.assertIn(f"8443:{https}", evidence)

    def test_n3_app_binding_completeness_and_confirmed_exposure(self):
        missing = {"HostIp": "127.0.0.1"}
        valid = {**missing, "HostPort": "3080"}
        for bindings, reachable, expected in (
            ([missing], False, "skip"),
            ([{**missing, "HostPort": 3080}], False, "skip"),
            ([{**missing, "HostPort": "invalid"}], False, "skip"),
            ([None], False, "skip"),
            (valid, False, "skip"),
            ([missing, valid], False, "fail"),
            ([missing], True, "fail"),
            (None, False, "pass"),
        ):
            with self.subTest(bindings=bindings, reachable=reachable):
                ports = _default_published_ports()
                ports["aegis-app"]["3080/tcp"] = bindings
                ctx = aegis_audit.AuditContext(
                    config=aegis_audit.AuditConfig(),
                    docker_runner=_make_docker_stub(published_ports=ports),
                    tcp_probe=lambda h, p, t: (reachable, "connected" if reachable else "refused"),
                )
                self.assertEqual(checks_net.check_net_02(ctx)[0], expected)

        ports = _default_published_ports()
        ports["aegis-bastion"]["22/tcp"] = [missing]
        ctx = aegis_audit.AuditContext(
            config=aegis_audit.AuditConfig(),
            docker_runner=_make_docker_stub(published_ports=ports),
            tcp_probe=lambda h, p, t: (False, "refused"),
        )
        self.assertEqual(checks_net.check_net_02(ctx)[0], "pass")

    def test_r3_required_bindings_and_partial_inspect(self):
        def result(runner, http=8080):
            ctx = aegis_audit.AuditContext(
                config=aegis_audit.AuditConfig(http_port=http),
                docker_runner=runner,
                tcp_probe=lambda h, p, t: (p in (http, 8443, 2222), "connected" if p in (http, 8443, 2222) else "refused"),
            )
            return checks_net.check_net_01(ctx)[0]

        ports = _default_published_ports()
        ports["aegis-edge"]["8080/tcp"][0]["HostPort"] = "9080"
        runner = _make_docker_stub(published_ports=ports)
        self.assertEqual(result(runner, 9080), "pass")
        del ports["aegis-edge"]["8080/tcp"]
        self.assertEqual(result(runner), "fail")
        del ports["aegis-edge"]
        self.assertEqual(result(runner), "fail")
        self.assertEqual(result(_make_docker_stub(published_ports={})), "fail")
        self.assertEqual(result(_make_docker_stub(missing_docker=True)), "skip")
        self.assertEqual(result(_make_docker_stub(ports_present=False)), "skip")

        ports.update(_default_published_ports())

        def partial(args, timeout):
            if args == ["inspect", "aegis-app"]:
                return aegis_audit.ExecResult(1, "", "", error="timeout")
            return runner(args, timeout)

        self.assertEqual(result(partial), "skip")
        del ports["aegis-edge"]
        self.assertEqual(result(partial), "fail")

    def test_r4_legacy_alert_requires_successful_modern_control(self):
        for reason, modern, expected in (
            ("VERSION_TOO_LOW", "ok", "skip"),
            ("UNSUPPORTED_PROTOCOL", "ok", "skip"),
            ("TLSV1_ALERT_PROTOCOL_VERSION", "ok", "pass"),
            ("TLSV1_ALERT_PROTOCOL_VERSION", "cert_error", "fail"),
            ("TLSV1_ALERT_PROTOCOL_VERSION", "context_error", "skip"),
        ):
            def probe(host, port, timeout, version_name, server_hostname, **kwargs):
                if version_name in ("TLSv1.0", "TLSv1.1"):
                    return checks_tls.TlsProbeOutcome(*checks_tls._classify_ssl_error(ssl.SSLError(reason), True))
                return checks_tls.TlsProbeOutcome(modern, modern)

            with self.subTest(reason=reason, modern=modern):
                ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=probe)
                self.assertEqual(checks_tls.check_tls_01(ctx)[0], expected)
                self.assertEqual(checks_tls.check_tls_02(ctx)[0], expected)

    def test_r6_upstream_field_evidence(self):
        for fields, expected in [({}, "skip"), ({"upstream_time": None}, "skip"),
                                 ({"upstream_time": 0}, "skip"), ({"upstream_time": "-"}, "pass"),
                                 ({"upstream_time": "0.001"}, "fail")]:
            with self.subTest(fields=fields):
                row = {"request_id": "req-413-001", "status": 413, **fields}
                ctx = aegis_audit.AuditContext(
                    config=aegis_audit.AuditConfig(),
                    docker_runner=_make_docker_stub(log_text=json.dumps(row)),
                    http_requester=_make_good_http_requester(),
                )
                self.assertEqual(checks_http.check_http_07(ctx)[0], expected)

    def test_r9_network_violation_precedes_probe_errors(self):
        for internal, rc, detail, expected in (
            (False, 6, "TimeoutError", "fail"), (False, 127, "not found", "fail"),
            (False, 3, "health failed", "fail"), (True, 6, "TimeoutError", "skip"),
        ):
            with self.subTest(internal=internal, rc=rc):
                ctx = aegis_audit.AuditContext(
                    config=aegis_audit.AuditConfig(),
                    docker_runner=_make_docker_stub(app_internal=internal, egress_rc=rc, egress_stderr=detail),
                )
                self.assertEqual(checks_isolation.check_iso_02(ctx)[0], expected)

    def test_r2_timeout_and_unknown_state_never_pass_net_02_03(self) -> None:
        cfg = aegis_audit.AuditConfig(mode="hardened")
        timeout_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            tcp_probe=lambda h, p, t: (False, "timeout"),
        )
        self.assertEqual(checks_net.check_net_02(timeout_ctx)[0], "skip")
        self.assertEqual(checks_net.check_net_03(timeout_ctx)[0], "skip")

        # Open datastore port still fails NET-03 even when another port times out.
        mixed_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            tcp_probe=lambda h, p, t: (p == 5432, "connected" if p == 5432 else "timeout"),
        )
        self.assertEqual(checks_net.check_net_03(mixed_ctx)[0], "fail")

        # Missing Docker or unhealthy app skips NET-02.
        no_docker_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(missing_docker=True),
            tcp_probe=lambda h, p, t: (False, "refused"),
        )
        self.assertEqual(checks_net.check_net_02(no_docker_ctx)[0], "skip")

        unhealthy_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(health_map={"aegis-app": "unhealthy"}),
            tcp_probe=lambda h, p, t: (False, "refused"),
        )
        self.assertEqual(checks_net.check_net_02(unhealthy_ctx)[0], "skip")

        no_ports_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(ports_present=False),
            tcp_probe=lambda h, p, t: (False, "refused"),
        )
        self.assertEqual(checks_net.check_net_02(no_ports_ctx)[0], "skip")

    def test_r3_net_bindings_non_loopback_extra_port_and_ssh_owner(self) -> None:
        cfg = aegis_audit.AuditConfig(mode="hardened")
        bad_ports = _default_published_ports()
        bad_ports["aegis-edge"]["8080/tcp"] = [{"HostIp": "0.0.0.0", "HostPort": "8080"}]
        bad_ports["aegis-edge"]["9999/tcp"] = [{"HostIp": "127.0.0.1", "HostPort": "9999"}]
        ctx_bad_bind = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(published_ports=bad_ports),
            tcp_probe=lambda h, p, t: (p in (8080, 8443, 2222), "connected" if p in (8080, 8443, 2222) else "refused"),
        )
        s1, e1 = checks_net.check_net_01(ctx_bad_bind)
        self.assertEqual(s1, "fail")
        self.assertIn("non-loopback", e1)
        self.assertIn("9999", e1)

        # Port 2222 open while bastion is stopped must fail NET-04 as unrelated listener.
        spoof_ssh = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(stopped_containers={"aegis-bastion"}),
            tcp_probe=lambda h, p, t: (p in (8080, 8443, 2222), "connected" if p in (8080, 8443, 2222) else "refused"),
        )
        s4, e4 = checks_net.check_net_04(spoof_ssh)
        self.assertEqual(s4, "fail")
        self.assertIn("unrelated listener", e4)

    def test_net_checks_collisions_and_stopped_app(self) -> None:
        cfg = aegis_audit.AuditConfig(mode="hardened")
        ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            tcp_probe=lambda h, p, t: (p in (80, 8080, 8443, 2222, 5432), "connected" if p in (80, 8080, 8443, 2222, 5432) else "refused"),
        )
        s1, e1 = checks_net.check_net_01(ctx)
        self.assertEqual(s1, "fail")
        self.assertIn("not published by aegis containers", e1)
        s3, e3 = checks_net.check_net_03(ctx)
        self.assertEqual(s3, "fail")
        self.assertIn("5432", e3)

        stopped_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(stopped_containers={"aegis-app"}),
            tcp_probe=lambda h, p, t: (False, "refused"),
        )
        self.assertEqual(checks_net.check_net_02(stopped_ctx)[0], "skip")

        base_ctx = aegis_audit.AuditContext(
            config=aegis_audit.AuditConfig(mode="baseline", app_port=3001),
            docker_runner=_make_docker_stub(),
            tcp_probe=lambda h, p, t: (p in (8080, 8443, 3001), "connected" if p in (8080, 8443, 3001) else "refused"),
        )
        self.assertEqual(checks_net.check_net_02(base_ctx)[0], "fail")
        self.assertEqual(checks_net.check_net_04(base_ctx)[0], "fail")

    def test_r4_tls_eof_and_unrecognized_ssl_errors_are_inconclusive(self) -> None:
        self.assertEqual(checks_tls._classify_ssl_error(ssl.SSLEOFError("EOF occurred"), legacy_probe=True)[0], "inconclusive")
        self.assertEqual(checks_tls._classify_ssl_error(ssl.SSLError("INTERNAL_ERROR"), legacy_probe=True)[0], "inconclusive")
        self.assertEqual(
            checks_tls._classify_ssl_error(ssl.SSLError("TLSV1_ALERT_PROTOCOL_VERSION"), legacy_probe=True)[0],
            "refused",
        )

        future = datetime.now(timezone.utc) + timedelta(days=90)
        ec_der = _make_ec_cert_der("1.2.840.10045.3.1.7", future)

        def eof_legacy(host, port, timeout, version_name, server_hostname, **kwargs):
            if version_name in ("TLSv1.0", "TLSv1.1"):
                return checks_tls.TlsProbeOutcome("inconclusive", "eof during handshake")
            return checks_tls.TlsProbeOutcome("ok", "ok", protocol=version_name, cert_der=ec_der)

        ctx_eof = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=eof_legacy)
        self.assertEqual(checks_tls.check_tls_01(ctx_eof)[0], "skip")
        self.assertEqual(checks_tls.check_tls_02(ctx_eof)[0], "skip")

    def test_tls_der_key_parser_and_failure_modes(self) -> None:
        future = datetime.now(timezone.utc) + timedelta(days=90)
        soon = datetime.now(timezone.utc) + timedelta(days=5)
        expired = datetime.now(timezone.utc) - timedelta(days=2)

        ec_der = _make_ec_cert_der("1.2.840.10045.3.1.7", future)
        ec_info = checks_tls.parse_leaf_cert_info(ec_der)
        self.assertEqual(ec_info["key_type"], "EC")
        self.assertEqual(ec_info["curve"], "P-256")
        self.assertTrue(ec_info["meets_policy"])

        rsa2048 = checks_tls.parse_leaf_cert_info(_make_rsa_cert_der(2048, future))
        self.assertEqual(rsa2048["key_bits"], 2048)
        self.assertTrue(rsa2048["meets_policy"])

        rsa1024 = _make_rsa_cert_der(1024, future)
        self.assertFalse(checks_tls.parse_leaf_cert_info(rsa1024)["meets_policy"])

        with self.assertRaises(ValueError):
            checks_tls.parse_leaf_cert_info(b"\x30\x05\x00")

        def client_unsup(host, port, timeout, version_name, server_hostname, **kwargs):
            if version_name == "TLSv1.0":
                return checks_tls.TlsProbeOutcome("client_unsupported", "no protocols available")
            return checks_tls.TlsProbeOutcome("ok", "ok", protocol=version_name, cert_der=ec_der)

        ctx_unsup = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=client_unsup)
        self.assertEqual(checks_tls.check_tls_01(ctx_unsup)[0], "skip")

        def unreachable(*args, **kwargs):
            return checks_tls.TlsProbeOutcome("unreachable", "ConnectionRefusedError")

        ctx_down = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=unreachable)
        s, e = checks_tls.check_tls_01(ctx_down)
        self.assertEqual(s, "fail")
        self.assertIn("unreachable", e)

        ctx_no_ca = aegis_audit.AuditContext(
            config=aegis_audit.AuditConfig(ca_path=Path("nonexistent/ca.crt")),
            tls_probe=_make_good_tls_probe(ec_der),
        )
        self.assertEqual(checks_tls.check_tls_05(ctx_no_ca)[0], "skip")

        ctx_soon = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=_make_good_tls_probe(_make_ec_cert_der("1.2.840.10045.3.1.7", soon)))
        self.assertEqual(checks_tls.check_tls_06(ctx_soon)[0], "fail")

        ctx_exp = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=_make_good_tls_probe(_make_ec_cert_der("1.2.840.10045.3.1.7", expired)))
        self.assertEqual(checks_tls.check_tls_06(ctx_exp)[0], "fail")

        ctx_weak = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=_make_good_tls_probe(rsa1024))
        self.assertEqual(checks_tls.check_tls_06(ctx_weak)[0], "fail")

    @unittest.skipUnless(shutil.which("openssl"), "openssl not available")
    def test_tls_der_parser_against_real_openssl_ec_leaf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "k.pem"
            crt = Path(tmp) / "c.der"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "30", "-subj", "/CN=localhost",
                    "-keyout", str(key), "-out", str(crt), "-outform", "DER",
                ],
                check=True,
                capture_output=True,
            )
            info = checks_tls.parse_leaf_cert_info(crt.read_bytes())
            self.assertEqual(info["key_type"], "EC")
            self.assertEqual(info["curve"], "P-256")
            self.assertTrue(info["meets_policy"])

    def test_r6_r7_http_413_origin_and_503_control(self) -> None:
        cfg = aegis_audit.AuditConfig(token=SENTINEL_TOKEN, rate_limit_delay=0.0)

        # R6: app JSON 413 must FAIL (not prove edge 1 MiB limit).
        ctx_app_413 = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            http_requester=_make_good_http_requester(
                body_limit_ctype="application/json",
                body_limit_body='{"error":"payload_too_large"}',
            ),
        )
        s7, e7 = checks_http.check_http_07(ctx_app_413)
        self.assertEqual(s7, "fail")
        self.assertIn("upstream app", e7)

        # R6: edge log showing upstream_time present must FAIL.
        proxied_log = json.dumps({"request_id": "req-413-001", "status": 413, "upstream_time": "0.012"}) + "\n"
        ctx_proxied_413 = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(log_text=proxied_log),
            http_requester=_make_good_http_requester(),
        )
        self.assertEqual(checks_http.check_http_07(ctx_proxied_413)[0], "fail")

        # R6: edge log unavailable skips instead of silently passing.
        ctx_no_log_413 = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(missing_docker=True),
            http_requester=_make_good_http_requester(),
        )
        self.assertEqual(checks_http.check_http_07(ctx_no_log_413)[0], "skip")

        # R6: edge log matched with empty upstream_time passes.
        ctx_edge_413 = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            http_requester=_make_good_http_requester(),
        )
        self.assertEqual(checks_http.check_http_07(ctx_edge_413)[0], "pass")

        # R7: health 503 and first burst 503 must FAIL even if later requests return 429.
        ctx_503_health = aegis_audit.AuditContext(
            config=cfg,
            http_requester=_make_good_http_requester(health_status=503, first_burst_status=503, burst_429_at=2),
        )
        self.assertEqual(checks_http.check_http_08(ctx_503_health)[0], "fail")

        ctx_503_first = aegis_audit.AuditContext(
            config=cfg,
            http_requester=_make_good_http_requester(health_status=200, first_burst_status=503, burst_429_at=2),
        )
        self.assertEqual(checks_http.check_http_08(ctx_503_first)[0], "fail")

    def test_http_409_rate_limit_skip_and_stack_trace_detection(self) -> None:
        cfg = aegis_audit.AuditConfig(token=SENTINEL_TOKEN, rate_limit_delay=0.0)

        ctx_409 = aegis_audit.AuditContext(config=cfg, http_requester=_make_good_http_requester(items_auth_status=409))
        s6, e6 = checks_http.check_http_06(ctx_409)
        self.assertEqual(s6, "fail")
        self.assertIn("409", e6)

        ctx_no_tok = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(token=""), http_requester=_make_good_http_requester())
        self.assertEqual(checks_http.check_http_06(ctx_no_tok)[0], "skip")

        ctx_throttled = aegis_audit.AuditContext(config=cfg, http_requester=_make_good_http_requester(burst_429_at=1))
        self.assertEqual(checks_http.check_http_08(ctx_throttled)[0], "skip")

        ctx_trace = aegis_audit.AuditContext(
            config=cfg,
            http_requester=_make_good_http_requester(error_body_override={"/.env": "Traceback (most recent call last): boom"}),
        )
        checks_http.check_http_02(ctx_trace)
        s9, e9 = checks_http.check_http_09(ctx_trace)
        self.assertEqual(s9, "fail")
        self.assertIn("Traceback", e9)
        self.assertNotIn("boom", e9)

    def test_r8_r9_iso_and_logs_strict_evidence(self) -> None:
        cfg = aegis_audit.AuditConfig(token=SENTINEL_TOKEN)

        # Missing Docker skips ISO-* and LOG-*.
        no_docker = aegis_audit.AuditContext(config=cfg, docker_runner=_make_docker_stub(missing_docker=True))
        for fn in (
            checks_isolation.check_iso_01,
            checks_isolation.check_iso_02,
            checks_isolation.check_iso_03,
            checks_logs.check_log_01,
            checks_logs.check_log_02,
            checks_logs.check_log_03,
        ):
            self.assertEqual(fn(no_docker)[0], "skip")

        # R9: ISO-01/03 require HTTP 200 (204 with ok JSON must fail).
        ctx_204 = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(wget_status_line="  HTTP/1.1 204 No Content\n"),
        )
        self.assertEqual(checks_isolation.check_iso_01(ctx_204)[0], "fail")
        self.assertEqual(checks_isolation.check_iso_03(ctx_204)[0], "fail")

        # R9: CERT_HAS_EXPIRED even with exit 2 must FAIL; timeout skips; failed external control skips.
        ctx_cert = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(egress_rc=2, egress_stderr="CERT_HAS_EXPIRED"),
            external_egress_control=lambda: (True, "HTTP 200"),
        )
        self.assertEqual(checks_isolation.check_iso_02(ctx_cert)[0], "fail")

        ctx_to = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(egress_rc=6, egress_stderr="TimeoutError"),
            external_egress_control=lambda: (True, "HTTP 200"),
        )
        self.assertEqual(checks_isolation.check_iso_02(ctx_to)[0], "skip")

        ctx_ext_down = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(egress_rc=2, egress_stderr="ENETUNREACH"),
            external_egress_control=lambda: (False, "TimeoutError"),
        )
        self.assertEqual(checks_isolation.check_iso_02(ctx_ext_down)[0], "skip")

        # Stopped bastion skips ISO-01/LOG-03 without breaking ISO-03.
        no_bastion = aegis_audit.AuditContext(config=cfg, docker_runner=_make_docker_stub(stopped_containers={"aegis-bastion"}))
        self.assertEqual(checks_isolation.check_iso_01(no_bastion)[0], "skip")
        self.assertEqual(checks_logs.check_log_03(no_bastion)[0], "skip")
        self.assertEqual(checks_isolation.check_iso_03(no_bastion)[0], "pass")

        # Missing node executable skips ISO-02; non-internal network fails ISO-02.
        no_node = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(egress_rc=127, egress_stderr="node: not found"),
            external_egress_control=lambda: (True, "HTTP 200"),
        )
        self.assertEqual(checks_isolation.check_iso_02(no_node)[0], "skip")
        bad_net = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(app_internal=False),
            external_egress_control=lambda: (True, "HTTP 200"),
        )
        self.assertEqual(checks_isolation.check_iso_02(bad_net)[0], "fail")

        # R8: LOG-01 skips when request_ids is empty (stale log IDs never pass).
        stale_ctx = aegis_audit.AuditContext(config=cfg, docker_runner=_make_docker_stub())
        self.assertEqual(checks_logs.check_log_01(stale_ctx)[0], "skip")

        # R8: POST timeout leaves auth_request_id empty -> LOG-02 skips on clean log, FAILS on leaked log.
        timeout_post_ctx = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(),
            http_requester=_make_good_http_requester(auth_error="TimeoutError"),
        )
        self.assertEqual(checks_http.check_http_06(timeout_post_ctx)[0], "fail")
        self.assertEqual(timeout_post_ctx.auth_request_id, "")
        self.assertEqual(checks_logs.check_log_02(timeout_post_ctx)[0], "skip")

        leaked_log = json.dumps({"request_id": "req-good-001", "note": SENTINEL_TOKEN}) + "\n"
        leak_no_ctrl = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(log_text=leaked_log),
            request_ids=["req-good-001"],
            auth_request_id="",
        )
        self.assertEqual(checks_logs.check_log_01(leak_no_ctrl)[0], "pass")
        s2, e2 = checks_logs.check_log_02(leak_no_ctrl)
        self.assertEqual(s2, "fail")
        self.assertNotIn(SENTINEL_TOKEN, e2)

        # R8: clean log missing the matched auth_request_id row fails LOG-02.
        missing_auth_row = aegis_audit.AuditContext(
            config=cfg,
            docker_runner=_make_docker_stub(log_text=json.dumps({"request_id": "req-good-001"}) + "\n"),
            auth_request_id="req-auth-missing",
        )
        status, evidence = checks_logs.check_log_02(missing_auth_row)
        self.assertEqual(status, "fail")
        self.assertIn("API_TOKEN absent", evidence)
        self.assertIn("request_id not found", evidence)


class DevAReviewTests(unittest.TestCase):
    def test_loopback_tcp_keeps_http_host_and_tls_identity(self):
        ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig())
        with patch.object(checks_net.socket, "create_connection") as dial:
            checks_net._probe(ctx, 3080)
            dial.assert_called_once_with(("127.0.0.1", 3080), timeout=3.0)
        with patch.object(checks_http.socket, "create_connection") as dial, \
                patch.object(checks_http, "_build_ssl_context") as ssl_ctx, \
                patch.object(checks_http.http.client.HTTPSConnection, "getresponse", side_effect=OSError):
            checks_http.default_http_requester(ctx, "https", "GET", "/")
            self.assertEqual(dial.call_args.args[0], ("127.0.0.1", 8443))
            wrap = ssl_ctx.return_value.wrap_socket
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], "localhost")
            self.assertIn(b"Host: localhost:8443", wrap.return_value.sendall.call_args.args[0])

    def test_controlled_egress_timeout_requires_all_controls(self):
        runner = _make_docker_stub()

        def docker(args, timeout):
            if "node" in args:
                return aegis_audit.ExecResult(6, "local_ok\n", "TimeoutError")
            return runner(args, timeout)

        for online, expected in ((True, "pass"), (False, "skip")):
            ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), docker_runner=docker,
                                           external_egress_control=lambda: (online, "control"))
            self.assertEqual(checks_isolation.check_iso_02(ctx)[0], expected)

    def test_wrong_bearer_must_be_rejected(self):
        requester = _make_good_http_requester()

        def permissive(ctx, *args, **kwargs):
            if kwargs["label"] == "items_wrong_token":
                self.assertNotEqual(kwargs["headers"]["Authorization"], f"Bearer {ctx.config.token}")
                kwargs["headers"]["Authorization"] = f"Bearer {ctx.config.token}"
            return requester(ctx, *args, **kwargs)

        ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(token=SENTINEL_TOKEN),
                                       http_requester=permissive)
        self.assertEqual(checks_http.check_http_06(ctx)[0], "fail")
        self.assertFalse(ctx.auth_request_id)

    def test_malformed_redirect_and_unexpected_check_errors(self):
        obs = aegis_audit.HttpObservation(label="redirect", method="GET", path="/", status=308,
                                          headers=(("Location", "https://localhost:99999/"),), body_text="")
        ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(),
                                       http_requester=Mock(return_value=checks_http.HttpResult(obs)))
        self.assertEqual(checks_http.check_http_01(ctx)[0], "fail")
        registry = Mock()
        registry.ordered.return_value = [
            aegis_audit.Check("NET-01", "probe", "NET", "critical", Mock(side_effect=ValueError)),
            aegis_audit.Check("HTTP-01", "redirect", "HTTP", "high", Mock(side_effect=ValueError)),
        ]
        self.assertEqual([r.status for r in aegis_audit.run_checks(registry, ctx)], ["fail", "fail"])

    def test_hardened_config_and_runner_crash(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(aegis_audit.main(["--ca", str(Path(tmp) / "missing"), "--no-fail"]), 2)
            self.assertIn("CA file", err.getvalue())
            self.assertEqual(aegis_audit.main(["--ca", __file__, "--https-port", "9443"]), 2)
            with patch.dict(os.environ, {"EDGE_HTTPS_PORT": "9443"}):
                self.assertEqual(aegis_audit.main(["--ca", __file__]), 2)
            with patch.object(aegis_audit, "run_checks", side_effect=RuntimeError(SENTINEL_TOKEN)):
                self.assertEqual(aegis_audit.main(["--ca", __file__, "--no-fail"]), 2)
            self.assertNotIn(SENTINEL_TOKEN, err.getvalue())

    @patch.object(checks_http.time, "sleep")
    def test_bounded_rate_limit_recovery(self, sleep):
        limited = _make_good_http_requester(health_status=429)
        good = _make_good_http_requester()
        for recover, expected in ((True, "pass"), (False, "skip")):
            def request(*args, **kwargs):
                fn = limited if not recover or not args[0].recovery_waited else good
                return fn(*args, **kwargs)

            ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(token=SENTINEL_TOKEN),
                                           http_requester=request)
            self.assertEqual(checks_http.check_http_05(ctx)[0], expected)
            self.assertEqual(checks_http.check_http_06(ctx)[0], expected)
            sleep.assert_called_once_with(22)
            sleep.reset_mock()

    def test_untrusted_leaf_metadata_does_not_override_verification(self):
        expired = _make_rsa_cert_der(1024, datetime.now(timezone.utc) - timedelta(days=2))

        def probe(*args, **kwargs):
            if kwargs["verify"]:
                return checks_tls.TlsProbeOutcome("cert_error", "invalid leaf")
            return checks_tls.TlsProbeOutcome("ok", "metadata", cert_der=expired)

        ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), tls_probe=probe)
        self.assertEqual(checks_tls.check_tls_06(ctx)[0], "fail")
        self.assertEqual(checks_tls.check_tls_03(ctx)[0], "fail")
        self.assertEqual(checks_tls.check_tls_01(ctx)[0], "fail")

    def test_strict_policy_headers(self):
        self.assertEqual(checks_headers.eval_hdr_06({"Permissions-Policy": "camera=* "})[0], "fail")
        for header, value in (("Cross-Origin-Opener-Policy", "unsafe-none"),
                              ("Cross-Origin-Resource-Policy", "cross-origin")):
            self.assertEqual(checks_headers.eval_hdr_07({**GOOD_HEADERS, header: value})[0], "fail")

    def test_ssh_banner_and_score_half_up(self):
        for banner, expected in ((b"", "fail"), (b"HTTP/1.1", "fail"), (b"SSH-2.0-", "pass")):
            ctx = aegis_audit.AuditContext(config=aegis_audit.AuditConfig(), docker_runner=_make_docker_stub(),
                                           tcp_probe=lambda *_: (True, "connected"), ssh_banner=lambda *_: banner)
            self.assertEqual(checks_net.check_net_04(ctx)[0], expected)
        results = [aegis_audit.CheckResult("NET-01", "a", "NET", "critical", "pass", ""),
                   aegis_audit.CheckResult("NET-03", "b", "NET", "high", "fail", "")]
        self.assertEqual(aegis_audit.compute_summary(results)["score"], 63)


class RateLimitRegressionTests(unittest.TestCase):
    def run_fixture(self, responses, *, leak=False, auth_error=None):
        calls = Counter()
        good = _make_good_http_requester(auth_error=auth_error)

        def request(*args, **kwargs):
            label = kwargs["label"]
            calls[label] += 1
            result = good(*args, **kwargs)
            sequence = responses.get(label, ())
            if calls[label] <= len(sequence):
                status = sequence[calls[label] - 1]
                return replace(result, observation=replace(result.observation, status=status))
            return result

        der = _make_ec_cert_der("1.2.840.10045.3.1.7", datetime.now(timezone.utc) + timedelta(days=90))
        ctx = aegis_audit.AuditContext(
            config=aegis_audit.AuditConfig(ca_path=Path(__file__), token=SENTINEL_TOKEN, rate_limit_delay=0),
            docker_runner=_make_docker_stub(log_text=_default_log_text() + (SENTINEL_TOKEN if leak else "")),
            tcp_probe=lambda h, p, t: (True, "connected") if p in (8080, 8443, 2222) else (False, "refused"),
            ssh_banner=lambda *_: b"SSH-2.0-test",
            tls_probe=_make_good_tls_probe(der),
            http_requester=request,
            external_egress_control=lambda: (True, "HTTP 200"),
        )
        ctx.auth_request_id = "stale-from-previous-run"
        with patch.object(checks_http.time, "sleep") as sleep:
            results = aegis_audit.run_checks(aegis_audit.build_default_registry(), ctx)
        self.assertEqual(len(results), 34)
        self.assertNotIn(SENTINEL_TOKEN, repr(results))
        if responses and "burst_1" not in responses:
            sleep.assert_called_once_with(22)
        else:
            sleep.assert_not_called()
        return {r.id: r for r in results}, calls, ctx

    def test_control_and_transient_throttle(self):
        for label in (None, "health", "items_wrong_token"):
            with self.subTest(label=label):
                results, calls, ctx = self.run_fixture({label: [429]} if label else {})
                self.assertTrue(all(r.status == "pass" for r in results.values()))
                self.assertEqual(calls["health"], 2 if label == "health" else 1)
                self.assertEqual(calls["items_wrong_token"], 2 if label == "items_wrong_token" else 1)
                self.assertEqual(calls["items_auth"], 1)
                self.assertEqual(ctx.auth_request_id, "req-auth-001")

    def test_persistent_throttling_by_label(self):
        for label, check in (
            ("health", "HTTP-04"), ("unknown_api_route", "HTTP-05"),
            ("items_unauth", "HTTP-06"), ("items_wrong_token", "HTTP-06"),
            ("items_auth", "HTTP-06"), ("burst_1", "HTTP-08"),
            ("method:TRACE", "HTTP-04"), ("body_limit_1m", "HTTP-07"),
        ):
            with self.subTest(label=label):
                results, calls, ctx = self.run_fixture({label: [429, 429]})
                skips = {check}
                if label == "health":
                    skips.update({"HTTP-05", "HTTP-06", "HTTP-07", "HTTP-08"})
                    self.assertEqual(calls["unknown_api_route"] + calls["burst_1"], 0)
                if "HTTP-06" in skips:
                    skips.add("LOG-02")
                    self.assertFalse(ctx.auth_request_id)
                    if label != "items_auth":
                        self.assertEqual(calls["items_auth"], 0)
                    if label in ("health", "items_unauth"):
                        self.assertEqual(calls["items_wrong_token"], 0)
                    if label == "health":
                        self.assertEqual(calls["items_unauth"], 0)
                self.assertEqual(calls[label], 1 if label == "burst_1" else 2)
                for cid, result in results.items():
                    self.assertEqual(result.status, "skip" if cid in skips else "pass", cid)
                    if cid in skips and cid != "LOG-02":
                        self.assertIn(label, result.evidence)
                        self.assertIn("429", result.evidence)

    def test_shared_wait_budget_and_independent_failures(self):
        results, calls, ctx = self.run_fixture({
            "health": [429], "method:TRACE": [429], "method:PUT": [200],
            "unknown_api_route": [429], "items_wrong_token": [429],
        }, leak=True)
        self.assertEqual(results["HTTP-04"].status, "fail")
        self.assertEqual(results["HTTP-05"].status, "skip")
        self.assertEqual(results["HTTP-06"].status, "skip")
        self.assertEqual(results["LOG-02"].status, "fail")
        self.assertFalse(ctx.auth_request_id)
        self.assertEqual(calls["unknown_api_route"], 1)
        self.assertEqual(calls["items_wrong_token"], 1)
        self.assertEqual(calls["items_auth"], 0)

    def test_wrong_token_accepted_after_retry_and_ambiguous_post(self):
        for responses, error in (({"items_wrong_token": [429, 201]}, None), ({}, "timeout")):
            with self.subTest(error=error):
                results, calls, ctx = self.run_fixture(responses, auth_error=error)
                self.assertEqual(results["HTTP-06"].status, "fail")
                self.assertEqual(results["LOG-02"].status, "skip")
                self.assertEqual(calls["items_auth"], 1 if error else 0)
                self.assertFalse(ctx.auth_request_id)


class EndToEndAndCliTests(unittest.TestCase):
    def test_full_hardened_run_and_negative_control(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca_file = Path(tmp) / "ca.crt"
            ca_file.write_text("dummy-ca", encoding="utf-8")
            cert_der = _make_ec_cert_der("1.2.840.10045.3.1.7", datetime.now(timezone.utc) + timedelta(days=90))
            cfg = aegis_audit.AuditConfig(
                ca_path=ca_file,
                token=SENTINEL_TOKEN,
                rate_limit_delay=0.0,
            )
            registry = aegis_audit.build_default_registry()

            good_ctx = aegis_audit.AuditContext(
                config=cfg,
                docker_runner=_make_docker_stub(),
                tcp_probe=lambda h, p, t: (p in (8080, 8443, 2222), "connected" if p in (8080, 8443, 2222) else "refused"),
                ssh_banner=lambda *_: b"SSH-2.0-test",
                tls_probe=_make_good_tls_probe(cert_der),
                http_requester=_make_good_http_requester(),
                external_egress_control=lambda: (True, "HTTP 200"),
            )
            good_report = aegis_audit.build_report(cfg, aegis_audit.run_checks(registry, good_ctx))
            self.assertEqual(good_report["summary"]["total"], 34)
            self.assertEqual(good_report["summary"]["pass"], 34)
            self.assertEqual(good_report["summary"]["score"], 100)
            self.assertEqual(good_report["summary"]["verdict"], "PASS")
            self.assertNotIn(SENTINEL_TOKEN, json.dumps(good_report))

            no_hsts = {k: v for k, v in GOOD_HEADERS.items() if k != "Strict-Transport-Security"}
            bad_ctx = aegis_audit.AuditContext(
                config=cfg,
                docker_runner=_make_docker_stub(),
                tcp_probe=lambda h, p, t: (p in (8080, 8443, 2222), "connected" if p in (8080, 8443, 2222) else "refused"),
                ssh_banner=lambda *_: b"SSH-2.0-test",
                tls_probe=_make_good_tls_probe(cert_der),
                http_requester=_make_good_http_requester(headers_override={"method:TRACE": no_hsts}),
                external_egress_control=lambda: (True, "HTTP 200"),
            )
            bad_report = aegis_audit.build_report(cfg, aegis_audit.run_checks(registry, bad_ctx))
            hdr01 = next(r for r in bad_report["results"] if r["id"] == "HDR-01")
            self.assertEqual(hdr01["status"], "fail")
            self.assertEqual(bad_report["summary"]["score"], 97)
            self.assertEqual(bad_report["summary"]["verdict"], "FAIL")

    def test_n1_path_errors_preserve_other_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp) / "existing"
            other.write_text("keep")
            loop = Path(tmp) / "loop"
            try:
                loop.symlink_to(loop)
            except OSError:
                pass  # Windows may require symlink privileges.
            for out, md in ((loop, other), (other, loop)):
                for error in (RuntimeError, OSError, None):
                    if error is None and not loop.is_symlink():
                        continue
                    resolve = Path.resolve

                    def resolve_path(path, **kwargs):
                        if path == loop and error:
                            raise error("private marker")
                        return resolve(path, **kwargs)

                    with patch.object(Path, "resolve", resolve_path), redirect_stderr(io.StringIO()) as err:
                        rc = aegis_audit.main(["--out", str(out), "--md", str(md), "--no-fail"])
                    self.assertEqual(rc, 2)
                    self.assertNotIn("Traceback", err.getvalue())
                    self.assertNotIn("private marker", err.getvalue())
                    self.assertEqual(other.read_text(), "keep")

    def test_r1_and_r10_cli_same_path_and_secret_non_echo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            same = Path(tmp) / "same"
            same.write_text("keep-me", encoding="utf-8")
            same_rel = Path(tmp) / "." / "same"
            with redirect_stderr(io.StringIO()) as err:
                rc = aegis_audit.main(["--out", str(same), "--md", str(same_rel), "--no-fail"])
            self.assertEqual(rc, 2)
            self.assertEqual(same.read_text(encoding="utf-8"), "keep-me")
            self.assertIn("different file paths", err.getvalue())

        # R10: mistyping API_TOKEN into --mode, --target, or unknown flag must never echo it.
        with patch.dict(os.environ, {"API_TOKEN": SENTINEL_TOKEN}):
            for bad_args in (
                ["--mode", SENTINEL_TOKEN],
                ["--target", SENTINEL_TOKEN],
                ["--http-port", SENTINEL_TOKEN],
                [f"--{SENTINEL_TOKEN}"],
            ):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = aegis_audit.main(bad_args)
                self.assertEqual(rc, 2, bad_args)
                self.assertNotIn(SENTINEL_TOKEN, out_buf.getvalue())
                self.assertNotIn(SENTINEL_TOKEN, err_buf.getvalue())

    def test_cli_validation_and_exit_codes(self) -> None:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                aegis_audit.main(["--help"])
            self.assertEqual(cm.exception.code, 0)

        with redirect_stderr(io.StringIO()):
            self.assertEqual(aegis_audit.main(["--target", "example.com"]), 2)
            self.assertEqual(aegis_audit.main(["--insecure"]), 2)
            self.assertEqual(aegis_audit.main(["--http-port", "99999"]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "out.json"
            out_md = Path(tmp) / "out.md"
            fake_results = [
                aegis_audit.CheckResult(cid, cid, cid.split("-")[0], "high", "fail" if cid == "HDR-01" else "pass", "e")
                for cid in aegis_audit.EXPECTED_CHECK_IDS
            ]
            with patch.object(aegis_audit, "run_checks", return_value=fake_results):
                with redirect_stdout(io.StringIO()):
                    rc_fail = aegis_audit.main(["--ca", __file__, "--out", str(out_json), "--md", str(out_md)])
                    rc_nofail = aegis_audit.main(["--ca", __file__, "--no-fail", "--out", str(out_json), "--md", str(out_md)])
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rc_nofail, 0)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_md.exists())
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            with patch.object(aegis_audit, "run_checks", return_value=fake_results):
                with patch.object(aegis_audit, "atomic_write_text", side_effect=OSError("disk full")):
                    with redirect_stderr(io.StringIO()):
                        rc_io = aegis_audit.main(["--ca", __file__, "--out", str(out_json), "--md", str(out_md)])
            self.assertEqual(rc_io, 2)


if __name__ == "__main__":
    unittest.main()
