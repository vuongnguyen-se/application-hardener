"""Network exposure checks (NET-01..NET-04) over a fixed loopback port list."""

from __future__ import annotations

import errno
import socket
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

DATASTORE_PORTS = (5432, 3306, 6379, 27017, 9200, 11211)


def default_tcp_probe(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "connected"
    except ConnectionRefusedError:
        return False, "refused"
    except TimeoutError:
        return False, "timeout"
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return False, "refused"
        if exc.errno == errno.ETIMEDOUT:
            return False, "timeout"
        return False, f"os_error:{exc.errno}"


def _probe(ctx: AuditContext, port: int) -> tuple[bool, str]:
    probe_fn = ctx.tcp_probe or default_tcp_probe
    return probe_fn(ctx.config.target, port, ctx.config.connect_timeout)


def _format_open_ports(ports: list[int], docker_ports: dict[int, list[str]] | None) -> str:
    parts: list[str] = []
    for port in ports:
        if docker_ports is None:
            parts.append(str(port))
        elif port in docker_ports:
            owners = ",".join(sorted(set(docker_ports[port])))
            parts.append(f"{port} (aegis:{owners})")
        else:
            parts.append(f"{port} (not published by aegis containers; verify host collision)")
    return ", ".join(parts)


def check_net_01(ctx: AuditContext) -> tuple[str, str]:
    cfg = ctx.config
    probe_ports = list(dict.fromkeys([80, 443, cfg.http_port, cfg.https_port, cfg.ssh_port]))
    expected_open = {cfg.http_port, cfg.https_port}
    if cfg.mode == "hardened":
        expected_open.add(cfg.ssh_port)

    open_ports: list[int] = []
    for port in probe_ports:
        reachable, _ = _probe(ctx, port)
        if reachable:
            open_ports.append(port)

    unexpected = [p for p in open_ports if p not in expected_open]
    missing_core = [p for p in (cfg.http_port, cfg.https_port) if p not in open_ports]

    if unexpected:
        docker_ports = ctx.aegis_published_ports()
        return (
            "fail",
            f"unexpected reachable port(s) in {probe_ports}: {_format_open_ports(unexpected, docker_ports)}",
        )
    if missing_core:
        return (
            "fail",
            f"expected edge port(s) unreachable in {probe_ports}: {missing_core}; open={open_ports}",
        )
    return "pass", f"fixed-list probe {probe_ports}: open={open_ports}"


def check_net_02(ctx: AuditContext) -> tuple[str, str]:
    app_port = ctx.config.app_port
    reachable, detail = _probe(ctx, app_port)
    docker_ports = ctx.aegis_published_ports()
    if reachable:
        owner = ""
        if docker_ports and app_port in docker_ports:
            owner = f" (published by {','.join(sorted(set(docker_ports[app_port])))})"
        return "fail", f"app port {app_port} is reachable on {ctx.config.target}{owner}"

    app_state, _ = ctx.inspect_container(ctx.config.app_container)
    if app_state in ("missing", "stopped"):
        return (
            "skip",
            f"app port {app_port} {detail}, but {ctx.config.app_container} is {app_state}; cannot prove isolation",
        )
    if docker_ports is not None and app_port in docker_ports:
        owners = ",".join(sorted(set(docker_ports[app_port])))
        return "fail", f"docker reports app port {app_port} published by {owners} despite probe={detail}"
    if app_state == "running":
        return "pass", f"app port {app_port} closed on host ({detail}); container running without host binding"
    return "pass", f"app port {app_port} closed on host ({detail}; container binding state unavailable)"


def check_net_03(ctx: AuditContext) -> tuple[str, str]:
    open_ports: list[int] = []
    for port in DATASTORE_PORTS:
        reachable, _ = _probe(ctx, port)
        if reachable:
            open_ports.append(port)

    if open_ports:
        docker_ports = ctx.aegis_published_ports()
        return (
            "fail",
            f"fixed-list datastore probe found open port(s): {_format_open_ports(open_ports, docker_ports)}",
        )
    return "pass", f"all checked datastore ports closed: {list(DATASTORE_PORTS)}"


def check_net_04(ctx: AuditContext) -> tuple[str, str]:
    ssh_port = ctx.config.ssh_port
    reachable, detail = _probe(ctx, ssh_port)
    if ctx.config.mode == "hardened":
        if reachable:
            return "pass", f"bastion SSH port {ssh_port} reachable on {ctx.config.target}"
        return "fail", f"bastion SSH port {ssh_port} unreachable ({detail})"

    # Baseline mode omits bastion; report absence as fail so baseline vs hardened scores stay comparable (P6).
    if reachable:
        return "pass", f"SSH port {ssh_port} reachable in baseline mode"
    return "fail", f"bastion SSH absent in baseline mode (port {ssh_port} {detail})"


def register(registry: CheckRegistry) -> None:
    registry.check(
        "NET-01",
        "Only expected host ports are reachable",
        "NET",
        "critical",
        remediation="Publish only loopback edge ports (and bastion SSH in hardened mode) in compose.yaml.",
    )(check_net_01)
    registry.check(
        "NET-02",
        "App port is not reachable from the host",
        "NET",
        "critical",
        remediation="Remove host port publishing for the app service; keep only expose on app-net.",
    )(check_net_02)
    registry.check(
        "NET-03",
        "Common datastore ports are closed on the host",
        "NET",
        "high",
        remediation="Do not expose datastore ports on the host; investigate any unrelated local listener collision.",
    )(check_net_03)
    registry.check(
        "NET-04",
        "Bastion SSH port matches mode expectation",
        "NET",
        "high",
        remediation="Start the bastion service bound to 127.0.0.1:2222.",
    )(check_net_04)
