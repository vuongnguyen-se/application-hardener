"""Container isolation and internal reachability checks (ISO-01..ISO-03)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

HEALTH_URL = "http://app:3080/api/health"
EGRESS_PROBE_JS = (
    "const local=await fetch('http://127.0.0.1:3080/api/health',{signal:AbortSignal.timeout(3000)});"
    "if(!local.ok){console.error('local_failed:'+local.status);process.exit(3);}"
    "try{await fetch('https://example.com',{signal:AbortSignal.timeout(4000)});"
    "console.error('egress_open');process.exit(0);}"
    "catch(e){console.error((e&&e.cause&&e.cause.code)||(e&&e.name)||'blocked');process.exit(2);}"
)


def _check_internal_health(ctx: AuditContext, container: str) -> tuple[str, str]:
    state, _ = ctx.inspect_container(container)
    if state in ("unavailable", "timeout", "missing", "stopped"):
        return "skip", f"container {container} {state}"

    res = ctx.run_docker(["exec", container, "wget", "-T3", "-qO-", HEALTH_URL])
    if res.error == "docker_missing":
        return "skip", "docker CLI unavailable"
    if res.error == "timeout":
        return "skip", f"docker exec timed out for {container}"
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip() or f"exit {res.returncode}"
        return "fail", f"{container} could not reach {HEALTH_URL}: {detail}"

    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError:
        return "fail", f"{container} received non-JSON health response from {HEALTH_URL}"

    if isinstance(payload, dict) and payload.get("status") == "ok":
        return "pass", f"{container} reached {HEALTH_URL} (status=ok)"
    return "fail", f"{container} received unexpected health payload from {HEALTH_URL}"


def _app_networks_internal(ctx: AuditContext, info: dict[str, object] | None) -> tuple[str, str]:
    """Return ('yes'|'no'|'unknown', detail) checking whether all app networks are internal:true."""
    if not isinstance(info, dict):
        return "unknown", "container inspect missing"
    net_settings = info.get("NetworkSettings")
    networks = net_settings.get("Networks") if isinstance(net_settings, dict) else None
    if not isinstance(networks, dict) or not networks:
        return "unknown", "no networks reported"

    names = sorted(str(n) for n in networks.keys())
    non_internal: list[str] = []
    unknown: list[str] = []
    for net_name in names:
        res = ctx.run_docker(["network", "inspect", net_name])
        if res.error is not None or res.returncode != 0:
            unknown.append(net_name)
            continue
        try:
            parsed = json.loads(res.stdout)
            obj = parsed[0] if isinstance(parsed, list) and parsed else None
        except json.JSONDecodeError:
            unknown.append(net_name)
            continue
        if isinstance(obj, dict) and obj.get("Internal") is True:
            continue
        non_internal.append(net_name)

    if non_internal:
        return "no", f"non-internal network(s): {','.join(non_internal)}"
    if unknown:
        return "unknown", f"unable to inspect network(s): {','.join(unknown)}"
    return "yes", f"internal-only network(s): {','.join(names)}"


def check_iso_01(ctx: AuditContext) -> tuple[str, str]:
    return _check_internal_health(ctx, ctx.config.bastion_container)


def check_iso_02(ctx: AuditContext) -> tuple[str, str]:
    container = ctx.config.app_container
    state, info = ctx.inspect_container(container)
    if state in ("unavailable", "timeout", "missing", "stopped"):
        return "skip", f"container {container} {state}"

    net_status, net_detail = _app_networks_internal(ctx, info)
    res = ctx.run_docker(["exec", container, "node", "--input-type=module", "-e", EGRESS_PROBE_JS])
    if res.error == "docker_missing":
        return "skip", "docker CLI unavailable"
    if res.error == "timeout":
        return "skip", f"docker exec timed out for {container}"

    detail = (res.stderr or res.stdout).strip()
    if res.returncode == 0:
        return "fail", f"app reached https://example.com ({net_detail})"
    if res.returncode == 127 or "not found" in detail.lower():
        return "skip", f"node executable unavailable in {container}; cannot prove egress isolation"
    if res.returncode == 3:
        return "skip", f"local health control failed inside {container} ({detail}); cannot prove egress isolation"
    if res.returncode != 2:
        return "skip", f"unexpected egress probe exit {res.returncode} ({detail or 'no output'})"

    if net_status == "no":
        return "fail", f"egress blocked at runtime ({detail}) but {net_detail}"
    if net_status == "unknown":
        return "skip", f"egress failed ({detail}) with local control ok, but {net_detail}"
    return "pass", f"egress blocked ({detail}), local health ok, {net_detail}"


def check_iso_03(ctx: AuditContext) -> tuple[str, str]:
    return _check_internal_health(ctx, ctx.config.edge_container)


def register(registry: CheckRegistry) -> None:
    registry.check(
        "ISO-01",
        "Bastion reaches app health endpoint over internal network",
        "ISO",
        "critical",
        remediation="Attach both bastion and app to app-net in compose.yaml and verify bastion health.",
    )(check_iso_01)
    registry.check(
        "ISO-02",
        "App container has no outbound internet egress",
        "ISO",
        "critical",
        remediation="Keep app exclusively on internal: true app-net with no external bridge.",
    )(check_iso_02)
    registry.check(
        "ISO-03",
        "Edge reaches app health endpoint over internal network",
        "ISO",
        "high",
        remediation="Attach edge and app to app-net and confirm upstream DNS resolves app:3080.",
    )(check_iso_03)
