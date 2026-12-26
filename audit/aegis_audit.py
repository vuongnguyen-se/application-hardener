#!/usr/bin/env python3
"""Aegis compliance-as-code audit harness (Phase 5).

Python 3.12 standard library only (kept compatible with 3.11+).
Probes the local Aegis loopback lab, evaluates 34 hardened checks, and emits
sanitized JSON and Markdown reports with atomic file replacement.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Callable, Iterable

TOOL_NAME = "aegis-audit"
TOOL_VERSION = "0.1.0"

CATEGORY_ORDER = ("NET", "TLS", "HDR", "HTTP", "ISO", "LOG")
SEVERITY_WEIGHTS = {"critical": 5, "high": 3, "medium": 2, "low": 1}
VALID_STATUSES = ("pass", "fail", "skip")
ALLOWED_TARGETS = ("localhost", "127.0.0.1", "::1")

EXPECTED_CHECK_IDS = (
    "NET-01",
    "NET-02",
    "NET-03",
    "NET-04",
    "TLS-01",
    "TLS-02",
    "TLS-03",
    "TLS-04",
    "TLS-05",
    "TLS-06",
    "HDR-01",
    "HDR-02",
    "HDR-03",
    "HDR-04",
    "HDR-05",
    "HDR-06",
    "HDR-07",
    "HDR-08",
    "HDR-09",
    "HTTP-01",
    "HTTP-02",
    "HTTP-03",
    "HTTP-04",
    "HTTP-05",
    "HTTP-06",
    "HTTP-07",
    "HTTP-08",
    "HTTP-09",
    "ISO-01",
    "ISO-02",
    "ISO-03",
    "LOG-01",
    "LOG-02",
    "LOG-03",
)

MAX_EVIDENCE_LEN = 300
BEARER_RE = re.compile(r"(?i)(bearer\s+)[^\s,;\"']+")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class ConfigError(ValueError):
    """Raised on invalid CLI arguments, target, port overrides, or registry setup."""


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    error: str | None = None  # "docker_missing", "timeout", "os_error", or None


@dataclass(frozen=True)
class PortBinding:
    container: str
    container_port: str
    host_ip: str
    host_port: int


@dataclass(frozen=True)
class HttpObservation:
    label: str
    method: str
    path: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body_text: str
    request_id: str = ""
    scheme: str = "https"


@dataclass(frozen=True)
class AuditConfig:
    target: str = "localhost"
    mode: str = "hardened"
    ca_path: Path = Path("pki/out/ca.crt")
    http_port: int = 8080
    https_port: int = 8443
    ssh_port: int = 2222
    app_port: int = 3080
    rate_limit_burst: int = 25
    rate_limit_delay: float = 0.02
    token: str = ""
    insecure: bool = False
    out_json: Path = Path("reports/after.json")
    out_md: Path = Path("reports/after.md")
    no_fail: bool = False
    edge_container: str = "aegis-edge"
    app_container: str = "aegis-app"
    bastion_container: str = "aegis-bastion"
    project: str = ""
    edge_service: str = "edge"
    app_service: str = "app"
    bastion_service: str = "bastion"
    log_path: str = "/var/log/nginx/access.log"
    connect_timeout: float = 3.0
    http_timeout: float = 5.0
    docker_timeout: float = 10.0

    @property
    def connect_host(self) -> str:
        return "127.0.0.1" if self.target == "localhost" else self.target


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    category: str
    severity: str
    fn: Callable[["AuditContext"], tuple[str, str]]
    remediation: str = ""


@dataclass(frozen=True)
class CheckResult:
    id: str
    title: str
    category: str
    severity: str
    status: str
    evidence: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "evidence": self.evidence,
        }


def default_docker_runner(args: list[str], timeout: float) -> ExecResult:
    cmd = ["docker", *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return ExecResult(returncode=127, stdout="", stderr="", error="docker_missing")
    except subprocess.TimeoutExpired:
        return ExecResult(returncode=124, stdout="", stderr="", error="timeout")
    except OSError as exc:
        return ExecResult(returncode=1, stdout="", stderr=type(exc).__name__, error="os_error")
    return ExecResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


@dataclass
class AuditContext:
    config: AuditConfig
    docker_runner: Callable[[list[str], float], ExecResult] = default_docker_runner
    tcp_probe: Callable[[str, int, float], tuple[bool, str]] | None = None
    ssh_banner: Callable[[str, int, float], bytes] | None = None
    tls_probe: Callable[..., object] | None = None
    http_requester: Callable[..., object] | None = None
    external_egress_control: Callable[[], tuple[bool, str]] | None = None
    http_observations: list[HttpObservation] = field(default_factory=list)
    request_ids: list[str] = field(default_factory=list)
    auth_request_id: str = ""
    http_collected: bool = False
    recovery_waited: bool = False
    tls_state: dict[str, object] = field(default_factory=dict)
    edge_log_text: str | None = None
    edge_log_error: str | None = None
    _docker_available: bool | None = None
    _container_cache: dict[str, tuple[str, dict[str, object] | None]] = field(default_factory=dict)
    _project_services: dict[str, tuple[str, dict[str, object] | None]] | None = None
    _project_error: str | None = None

    def run_docker(self, args: list[str]) -> ExecResult:
        if self._docker_available is False:
            return ExecResult(returncode=127, stdout="", stderr="", error="docker_missing")
        result = self.docker_runner(args, self.config.docker_timeout)
        if result.error == "docker_missing":
            self._docker_available = False
        elif result.error is None:
            self._docker_available = True
        return result

    def _service_for_container(self, name: str) -> str | None:
        if not name:
            return None
        mapping = {
            self.config.edge_container: self.config.edge_service,
            self.config.app_container: self.config.app_service,
            self.config.bastion_container: self.config.bastion_service,
        }
        service = mapping.get(name)
        return service if service else None

    def resolve_project_services(self) -> tuple[dict[str, tuple[str, dict[str, object] | None]], str | None]:
        """Resolve containers strictly by Compose project/service labels (cached per run)."""
        if self._project_services is not None or self._project_error is not None:
            return self._project_services or {}, self._project_error
        project = self.config.project
        if not project:
            self._project_services = {}
            return self._project_services, None

        listed = self.run_docker(
            ["ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"]
        )
        if listed.error == "docker_missing":
            self._project_error = "unavailable"
            return {}, self._project_error
        if listed.error == "timeout":
            self._project_error = "timeout"
            return {}, self._project_error
        if listed.error is not None:
            self._project_error = "unavailable"
            return {}, self._project_error
        if listed.returncode != 0:
            lower = listed.stderr.lower()
            if "cannot connect to the docker daemon" in lower or "is the docker daemon running" in lower:
                self._docker_available = False
            self._project_error = "unavailable"
            return {}, self._project_error

        ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if not ids:
            self._project_services = {}
            return self._project_services, None

        inspected = self.run_docker(["inspect", *ids])
        if inspected.error == "docker_missing":
            self._project_error = "unavailable"
            return {}, self._project_error
        if inspected.error == "timeout":
            self._project_error = "timeout"
            return {}, self._project_error
        if inspected.error is not None or inspected.returncode != 0:
            self._project_error = "unavailable"
            return {}, self._project_error

        try:
            parsed = json.loads(inspected.stdout)
        except json.JSONDecodeError:
            self._project_error = "unavailable"
            return {}, self._project_error
        if not isinstance(parsed, list):
            self._project_error = "unavailable"
            return {}, self._project_error

        services: dict[str, tuple[str, dict[str, object] | None]] = {}
        for obj in parsed:
            if not isinstance(obj, dict):
                continue
            cfg_obj = obj.get("Config")
            labels = cfg_obj.get("Labels") if isinstance(cfg_obj, dict) else None
            if not isinstance(labels, dict):
                continue
            if labels.get("com.docker.compose.project") != project:
                continue
            service = labels.get("com.docker.compose.service")
            if not isinstance(service, str) or not service:
                continue
            if service in services:
                services[service] = ("duplicate", None)
                continue
            state_obj = obj.get("State")
            running = isinstance(state_obj, dict) and state_obj.get("Running") is True
            services[service] = ("running" if running else "stopped", obj)

        self._project_services = services
        return services, None

    def inspect_container(self, name: str) -> tuple[str, dict[str, object] | None]:
        """Return (state, inspect_json) where state is running|stopped|missing|duplicate|unavailable|timeout."""
        if not name:
            return ("missing", None)
        if name in self._container_cache:
            return self._container_cache[name]
        service = self._service_for_container(name) if self.config.project else None
        if service is not None:
            services, err = self.resolve_project_services()
            if err is not None:
                outcome: tuple[str, dict[str, object] | None] = (err, None)
            elif service not in services:
                outcome = ("missing", None)
            else:
                outcome = services[service]
            self._container_cache[name] = outcome
            return outcome

        res = self.run_docker(["inspect", name])
        if res.error == "docker_missing":
            outcome = ("unavailable", None)
        elif res.error == "timeout":
            outcome = ("timeout", None)
        elif res.error is not None:
            outcome = ("unavailable", None)
        elif res.returncode != 0:
            lower = res.stderr.lower()
            if "no such object" in lower or "no such container" in lower:
                outcome = ("missing", None)
            elif "cannot connect to the docker daemon" in lower or "is the docker daemon running" in lower:
                self._docker_available = False
                outcome = ("unavailable", None)
            else:
                outcome = ("unavailable", None)
        else:
            try:
                parsed = json.loads(res.stdout)
                obj = parsed[0] if isinstance(parsed, list) and parsed else None
                if not isinstance(obj, dict):
                    outcome = ("unavailable", None)
                else:
                    state_obj = obj.get("State")
                    running = isinstance(state_obj, dict) and state_obj.get("Running") is True
                    outcome = ("running" if running else "stopped", obj)
            except json.JSONDecodeError:
                outcome = ("unavailable", None)
        self._container_cache[name] = outcome
        return outcome

    def resolved_container(self, name: str) -> str:
        """Return the concrete container name for docker exec when resolved via project labels."""
        _, info = self.inspect_container(name)
        if isinstance(info, dict):
            actual = info.get("Name")
            if isinstance(actual, str) and actual.strip():
                return actual.strip().lstrip("/")
        return name

    def record_http_observation(self, obs: HttpObservation) -> None:
        if obs.scheme == "https":
            self.http_observations.append(obs)
            if obs.request_id and obs.request_id not in self.request_ids:
                self.request_ids.append(obs.request_id)

    def container_health(self, name: str) -> str:
        """Return healthy|unhealthy|starting|none|unknown for a container."""
        state, info = self.inspect_container(name)
        if state != "running" or not isinstance(info, dict):
            return "unknown"
        state_obj = info.get("State")
        if not isinstance(state_obj, dict):
            return "unknown"
        health_obj = state_obj.get("Health")
        if not isinstance(health_obj, dict):
            return "none"
        status = health_obj.get("Status")
        if isinstance(status, str) and status in ("healthy", "unhealthy", "starting"):
            return status
        return "unknown"

    def aegis_port_bindings(self, incomplete: set[str] | None = None) -> list[PortBinding] | None:
        """Collect all published (container, container_port, host_ip, host_port) bindings, or None."""
        bindings_out: list[PortBinding] = []
        saw_any = False
        if incomplete is None:
            incomplete = set()
        targets: list[tuple[str, str, dict[str, object] | None]] = []
        seen_services: set[str] = set()
        for name in (
            self.config.edge_container,
            self.config.app_container,
            self.config.bastion_container,
        ):
            if not name:
                continue
            state, info = self.inspect_container(name)
            svc = self._service_for_container(name)
            if svc:
                seen_services.add(svc)
            targets.append((name, state, info))
        if self.config.project:
            services, err = self.resolve_project_services()
            if err is None:
                for svc, (state, info) in sorted(services.items()):
                    if svc in seen_services:
                        continue
                    label_name = f"{self.config.project}-{svc}"
                    if isinstance(info, dict) and isinstance(info.get("Name"), str):
                        label_name = info["Name"].strip().lstrip("/")
                    targets.append((label_name, state, info))
        for name, state, info in targets:
            if state in ("unavailable", "timeout", "duplicate"):
                incomplete.add(name)
                continue
            saw_any = True
            if info is None or state != "running":
                continue
            net_settings = info.get("NetworkSettings")
            ports = net_settings.get("Ports") if isinstance(net_settings, dict) else None
            if not isinstance(ports, dict):
                incomplete.add(name)
                continue
            for container_port, bindings in ports.items():
                if bindings is None:
                    continue
                if not isinstance(bindings, list):
                    incomplete.add(name)
                    continue
                for binding in bindings:
                    if not isinstance(binding, dict):
                        incomplete.add(name)
                        continue
                    host_port_raw = binding.get("HostPort")
                    if not isinstance(host_port_raw, str) or not re.fullmatch(r"[0-9]{1,5}", host_port_raw):
                        incomplete.add(name)
                        continue
                    host_port = int(host_port_raw)
                    if not 1 <= host_port <= 65535:
                        incomplete.add(name)
                        continue
                    host_ip = str(binding.get("HostIp", "")).strip()
                    bindings_out.append(
                        PortBinding(
                            container=name,
                            container_port=str(container_port),
                            host_ip=host_ip,
                            host_port=host_port,
                        )
                    )
        return bindings_out if saw_any else None

    def aegis_published_ports(self) -> dict[int, list[str]] | None:
        """Map host port -> container names for known Aegis containers, or None if unavailable."""
        bindings = self.aegis_port_bindings()
        if bindings is None:
            return None
        mapping: dict[int, list[str]] = {}
        for item in bindings:
            mapping.setdefault(item.host_port, []).append(item.container)
        return mapping


def _check_sort_key(check_id: str) -> tuple[int, int, str]:
    parts = check_id.split("-", 1)
    cat = parts[0]
    cat_idx = CATEGORY_ORDER.index(cat) if cat in CATEGORY_ORDER else len(CATEGORY_ORDER)
    num = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 999
    return (cat_idx, num, check_id)


class CheckRegistry:
    def __init__(self) -> None:
        self._checks: dict[str, Check] = {}

    def register(self, check: Check) -> Check:
        if check.id in self._checks:
            raise ConfigError(f"duplicate check ID: {check.id}")
        if check.category not in CATEGORY_ORDER:
            raise ConfigError(f"invalid category for {check.id}: {check.category}")
        if check.severity not in SEVERITY_WEIGHTS:
            raise ConfigError(f"invalid severity for {check.id}: {check.severity}")
        self._checks[check.id] = check
        return check

    def check(
        self,
        check_id: str,
        title: str,
        category: str,
        severity: str,
        remediation: str = "",
    ) -> Callable[[Callable[[AuditContext], tuple[str, str]]], Callable[[AuditContext], tuple[str, str]]]:
        def decorator(fn: Callable[[AuditContext], tuple[str, str]]) -> Callable[[AuditContext], tuple[str, str]]:
            self.register(
                Check(
                    id=check_id,
                    title=title,
                    category=category,
                    severity=severity,
                    fn=fn,
                    remediation=remediation,
                )
            )
            return fn

        return decorator

    def ordered(self) -> list[Check]:
        return [self._checks[k] for k in sorted(self._checks.keys(), key=_check_sort_key)]

    def validate_catalogue(self, expected_ids: Iterable[str] = EXPECTED_CHECK_IDS) -> None:
        expected = set(expected_ids)
        actual = set(self._checks.keys())
        missing = sorted(expected - actual, key=_check_sort_key)
        extra = sorted(actual - expected, key=_check_sort_key)
        if missing or extra:
            parts: list[str] = []
            if missing:
                parts.append(f"missing={','.join(missing)}")
            if extra:
                parts.append(f"extra={','.join(extra)}")
            raise ConfigError(f"check catalogue mismatch: {' '.join(parts)}")


def sanitize_evidence(text: str, secret: str = "", max_len: int = MAX_EVIDENCE_LEN) -> str:
    cleaned = str(text)
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = CONTROL_CHARS_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def _md_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def build_default_registry() -> CheckRegistry:
    # Local imports avoid circular imports and keep module import free of I/O.
    import checks_headers
    import checks_http
    import checks_isolation
    import checks_logs
    import checks_net
    import checks_tls

    registry = CheckRegistry()
    for mod in (checks_net, checks_tls, checks_headers, checks_http, checks_isolation, checks_logs):
        mod.register(registry)
    registry.validate_catalogue()
    return registry


def compute_summary(results: list[CheckResult]) -> dict[str, object]:
    total = len(results)
    passed = sum(1 for r in results if r.status == "pass")
    failed = sum(1 for r in results if r.status == "fail")
    skipped = sum(1 for r in results if r.status == "skip")

    earned = 0
    possible = 0
    verdict_failed = False
    for r in results:
        if r.status == "skip":
            if r.severity == "critical":
                verdict_failed = True
            continue
        weight = SEVERITY_WEIGHTS[r.severity]
        possible += weight
        if r.status == "pass":
            earned += weight
        elif r.status == "fail" and r.severity in ("critical", "high"):
            verdict_failed = True

    if possible == 0:
        # All checks skipped: no fabricated percentage, unsuccessful verdict.
        return {
            "total": total,
            "pass": passed,
            "fail": failed,
            "skip": skipped,
            "score": None,
            "verdict": "FAIL",
        }

    score = (200 * earned + possible) // (2 * possible)  # nearest integer, ties up
    verdict = "FAIL" if verdict_failed else "PASS"
    return {
        "total": total,
        "pass": passed,
        "fail": failed,
        "skip": skipped,
        "score": score,
        "verdict": verdict,
    }


def run_checks(registry: CheckRegistry, ctx: AuditContext) -> list[CheckResult]:
    """Run checks in execution order (NET, TLS, HTTP, HDR, ISO, LOG), emit canonical order."""
    ordered = registry.ordered()
    by_category: dict[str, list[Check]] = {cat: [] for cat in CATEGORY_ORDER}
    for chk in ordered:
        by_category[chk.category].append(chk)

    execution_order = (
        by_category["NET"]
        + by_category["TLS"]
        + by_category["HTTP"]
        + by_category["HDR"]
        + by_category["ISO"]
        + by_category["LOG"]
    )

    results_by_id: dict[str, CheckResult] = {}
    for chk in execution_order:
        try:
            status, evidence = chk.fn(ctx)
        except Exception as exc:
            status = "fail" if chk.severity in ("critical", "high") else "skip"
            evidence = f"check error: {type(exc).__name__}"
        if status not in VALID_STATUSES:
            status = "fail" if chk.severity in ("critical", "high") else "skip"
            evidence = f"invalid check status returned for {chk.id}"
        results_by_id[chk.id] = CheckResult(
            id=chk.id,
            title=chk.title,
            category=chk.category,
            severity=chk.severity,
            status=status,
            evidence=sanitize_evidence(evidence, ctx.config.token),
            remediation=chk.remediation,
        )

    return [results_by_id[chk.id] for chk in ordered]


def build_report(
    config: AuditConfig,
    results: list[CheckResult],
    generated_at: str | None = None,
) -> dict[str, object]:
    timestamp = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "target": config.target,
        "mode": config.mode,
        "generatedAt": timestamp,
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "summary": compute_summary(results),
        "results": [r.to_dict() for r in results],
    }


def render_markdown(report: dict[str, object], remediation_map: dict[str, str] | None = None) -> str:
    rem = remediation_map or {}
    summary = report["summary"]
    assert isinstance(summary, dict)
    tool = report["tool"]
    assert isinstance(tool, dict)
    results = report["results"]
    assert isinstance(results, list)

    score_text = "N/A (all skipped)" if summary["score"] is None else f"{summary['score']}/100"
    lines = [
        "# Aegis Audit Report",
        "",
        f"- **Target**: `{report['target']}`",
        f"- **Mode**: `{report['mode']}`",
        f"- **Generated (UTC)**: `{report['generatedAt']}`",
        f"- **Tool**: `{tool['name']}` `{tool['version']}`",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Verdict | **{summary['verdict']}** |",
        f"| Score | **{score_text}** |",
        f"| Total | {summary['total']} |",
        f"| Pass | {summary['pass']} |",
        f"| Fail | {summary['fail']} |",
        f"| Skip | {summary['skip']} |",
        "",
    ]

    if summary["score"] is None:
        lines.extend(
            [
                "> All checks were skipped. No percentage score was computed, and the run is marked FAIL.",
                "",
            ]
        )

    failures = [r for r in results if r["status"] == "fail"]
    if failures:
        lines.extend(
            [
                "## Failures and Remediation",
                "",
                "| ID | Severity | Title | Evidence | Remediation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for r in failures:
            hint = rem.get(r["id"], "Review control configuration and re-run the audit.")
            lines.append(
                f"| {r['id']} | {r['severity']} | {_md_escape(r['title'])} "
                f"| {_md_escape(r['evidence'])} | {_md_escape(hint)} |"
            )
        lines.append("")

    skips = [r for r in results if r["status"] == "skip"]
    if skips:
        lines.extend(
            [
                "## Skipped Checks",
                "",
                "| ID | Severity | Title | Reason |",
                "| --- | --- | --- | --- |",
            ]
        )
        for r in skips:
            lines.append(
                f"| {r['id']} | {r['severity']} | {_md_escape(r['title'])} "
                f"| {_md_escape(r['evidence'])} |"
            )
        lines.append("")

    lines.extend(["## Results by Category", ""])
    for cat in CATEGORY_ORDER:
        cat_rows = [r for r in results if r["category"] == cat]
        if not cat_rows:
            continue
        lines.extend(
            [
                f"### {cat}",
                "",
                "| ID | Severity | Status | Title | Evidence |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for r in cat_rows:
            lines.append(
                f"| {r['id']} | {r['severity']} | {r['status']} "
                f"| {_md_escape(r['title'])} | {_md_escape(r['evidence'])} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _parse_int_range(raw: str, name: str, minimum: int, maximum: int) -> int:
    try:
        value = int(str(raw).strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer between {minimum} and {maximum}") from exc
    if value < minimum or value > maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _sanitize_argparse_error(message: str) -> str:
    """Emit only option name and expected domain, never raw argument values."""
    opt_match = re.search(r"argument\s+(--[a-z0-9-]+)", message, re.IGNORECASE)
    if opt_match:
        opt = opt_match.group(1)
        if opt == "--mode":
            return "invalid value for --mode (expected: hardened, baseline)"
        if "expected one argument" in message:
            return f"option {opt} requires a value"
        return f"invalid value for {opt}"
    if "unrecognized arguments" in message:
        return "unrecognized command-line argument"
    if "the following arguments are required" in message:
        return "missing required command-line argument"
    return "invalid command-line arguments"


def _paths_equal(path_a: Path, path_b: Path) -> bool:
    def normalized(path: Path) -> str:
        try:
            # Non-strict resolution silently tolerates symlink loops on Python 3.13+.
            resolved = path.resolve(strict=True)
        except FileNotFoundError:
            resolved = path.resolve(strict=False)
        return os.path.normcase(str(resolved))

    try:
        return normalized(path_a) == normalized(path_b)
    except (RuntimeError, OSError) as exc:
        raise ConfigError("cannot resolve report paths") from exc


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Never echo raw user inputs in argparse errors (may contain mistyped secrets).
        raise ConfigError(_sanitize_argparse_error(message))


def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="aegis_audit.py",
        description="Aegis hardened web server compliance audit (stdlib Python).",
    )
    parser.add_argument(
        "--target",
        default="localhost",
        help="Loopback lab target (localhost, 127.0.0.1, ::1). Default: localhost.",
    )
    parser.add_argument(
        "--mode",
        choices=("hardened", "baseline"),
        default="hardened",
        help="Audit expectation profile. Default: hardened.",
    )
    parser.add_argument(
        "--ca",
        default="pki/out/ca.crt",
        help="Path to the local lab CA certificate. Default: pki/out/ca.crt.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="API_TOKEN for authenticated checks (prefer API_TOKEN env var to avoid process list exposure).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Allow unverified TLS protocol probes (baseline mode only).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output JSON report path (default: reports/after.json or reports/before.json).",
    )
    parser.add_argument(
        "--md",
        default=None,
        help="Output Markdown report path (default: reports/after.md or reports/before.md).",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Exit 0 even when verdict is FAIL (fatal config/write errors still exit 2).",
    )
    parser.add_argument(
        "--http-port",
        default=None,
        help="Published edge HTTP port override (default: EDGE_HTTP_PORT or 8080).",
    )
    parser.add_argument(
        "--https-port",
        default=None,
        help="Edge HTTPS port must be 8443.",
    )
    parser.add_argument(
        "--ssh-port",
        default=None,
        help="Published bastion SSH port override (default: BASTION_SSH_PORT or 2222).",
    )
    parser.add_argument(
        "--rate-limit-burst",
        default=None,
        help="Requests to send for HTTP-08 rate-limit probe (default: RATE_LIMIT_BURST or 25).",
    )
    return parser


def config_from_args(args: argparse.Namespace, env: dict[str, str] | None = None) -> AuditConfig:
    environ = os.environ if env is None else env
    target = str(args.target).strip().lower()
    if target not in ALLOWED_TARGETS:
        raise ConfigError(
            f"--target rejected: only loopback lab targets are allowed ({', '.join(ALLOWED_TARGETS)})"
        )

    mode = args.mode
    if args.insecure and mode != "baseline":
        raise ConfigError("--insecure is allowed only with --mode baseline")

    http_raw = args.http_port if args.http_port is not None else environ.get("EDGE_HTTP_PORT", "8080")
    https_raw = args.https_port if args.https_port is not None else environ.get("EDGE_HTTPS_PORT", "8443")
    ssh_raw = args.ssh_port if args.ssh_port is not None else environ.get("BASTION_SSH_PORT", "2222")
    burst_raw = (
        args.rate_limit_burst
        if args.rate_limit_burst is not None
        else environ.get("RATE_LIMIT_BURST", "25")
    )

    http_port = _parse_int_range(http_raw, "http port", 1, 65535)
    https_port = _parse_int_range(https_raw, "https port", 1, 65535)
    if https_port != 8443:
        raise ConfigError("edge HTTPS port must be 8443")
    ssh_port = _parse_int_range(ssh_raw, "ssh port", 1, 65535)
    rate_limit_burst = _parse_int_range(burst_raw, "rate limit burst", 1, 200)

    if len({http_port, https_port, ssh_port}) != 3:
        raise ConfigError("http, https, and ssh ports must be distinct")

    app_port = 3001 if mode == "baseline" else 3080
    default_stem = "before" if mode == "baseline" else "after"
    out_json = Path(args.out) if args.out else Path("reports") / f"{default_stem}.json"
    out_md = Path(args.md) if args.md else Path("reports") / f"{default_stem}.md"
    if _paths_equal(out_json, out_md):
        raise ConfigError("--out and --md must resolve to different file paths")
    if mode == "hardened" and not Path(args.ca).is_file():
        raise ConfigError("hardened mode requires a lab CA file (--ca)")
    token = args.token if args.token is not None else environ.get("API_TOKEN", "")
    if mode == "baseline":
        project = "aegis-baseline"
        edge_container = "aegis-baseline-edge"
        app_container = "aegis-baseline-app"
        bastion_container = ""
        edge_service = "edge-baseline"
        bastion_service = ""
    else:
        project = "aegis"
        edge_container = "aegis-edge"
        app_container = "aegis-app"
        bastion_container = "aegis-bastion"
        edge_service = "edge"
        bastion_service = "bastion"

    return AuditConfig(
        target=target,
        mode=mode,
        ca_path=Path(args.ca),
        http_port=http_port,
        https_port=https_port,
        ssh_port=ssh_port,
        app_port=app_port,
        rate_limit_burst=rate_limit_burst,
        token=token,
        insecure=bool(args.insecure),
        out_json=out_json,
        out_md=out_md,
        no_fail=bool(args.no_fail),
        edge_container=edge_container,
        app_container=app_container,
        bastion_container=bastion_container,
        project=project,
        edge_service=edge_service,
        app_service="app",
        bastion_service=bastion_service,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except Exception as exc:
        print(f"ERROR: audit aborted ({type(exc).__name__})", file=sys.stderr)
        return 2


def _run(argv: list[str] | None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        config = config_from_args(args)
        registry = build_default_registry()
    except ConfigError as exc:
        env_secret = os.environ.get("API_TOKEN", "")
        print(f"ERROR: {sanitize_evidence(str(exc), env_secret)}", file=sys.stderr)
        return 2

    ctx = AuditContext(config=config)
    results = run_checks(registry, ctx)
    report = build_report(config, results)
    remediation_map = {chk.id: chk.remediation for chk in registry.ordered() if chk.remediation}

    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_text = render_markdown(report, remediation_map)

    try:
        atomic_write_text(config.out_json, json_text)
        atomic_write_text(config.out_md, md_text)
    except OSError as exc:
        print(f"ERROR: failed to write report ({type(exc).__name__})", file=sys.stderr)
        return 2

    summary = report["summary"]
    assert isinstance(summary, dict)
    score_display = "N/A" if summary["score"] is None else f"{summary['score']}/100"
    print(
        f"aegis-audit [{config.mode}] verdict={summary['verdict']} score={score_display} "
        f"pass={summary['pass']} fail={summary['fail']} skip={summary['skip']} "
        f"json={config.out_json} md={config.out_md}"
    )

    if summary["verdict"] == "PASS" or config.no_fail:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
