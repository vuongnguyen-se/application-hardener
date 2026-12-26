"""Network exposure checks (NET-01..NET-04) over a fixed loopback port list."""

from __future__ import annotations

import errno
import socket
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

DATASTORE_PORTS = (5432, 3306, 6379, 27017, 9200, 11211)


LOOPBACK_IPS = ("127.0.0.1", "::1")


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
    return probe_fn(ctx.config.connect_host, port, ctx.config.connect_timeout)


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


def _expected_bindings(ctx: AuditContext) -> dict[tuple[str, str], int]:
    cfg = ctx.config
    expected = {
        (cfg.edge_container, "8080/tcp"): cfg.http_port,
        (cfg.edge_container, "8443/tcp"): cfg.https_port,
    }
    if cfg.mode == "hardened":
        expected[(cfg.bastion_container, "22/tcp")] = cfg.ssh_port
    return expected


def check_net_01(ctx: AuditContext) -> tuple[str, str]:
    cfg = ctx.config
    probe_ports = list(dict.fromkeys([80, 443, cfg.http_port, cfg.https_port, cfg.ssh_port]))
    expected_open = {cfg.http_port, cfg.https_port}
    if cfg.mode == "hardened":
        expected_open.add(cfg.ssh_port)

    states: dict[int, str] = {}
    open_ports: list[int] = []
    inconclusive: list[str] = []
    for port in probe_ports:
        reachable, detail = _probe(ctx, port)
        states[port] = "connected" if reachable else detail
        if reachable:
            open_ports.append(port)
        elif detail != "refused":
            inconclusive.append(f"{port}:{detail}")

    incomplete: set[str] = set()
    bindings = ctx.aegis_port_bindings(incomplete)
    docker_ports: dict[int, list[str]] | None = None
    binding_issues: list[str] = []
    if bindings is not None:
        docker_ports = {}
        expected_map = _expected_bindings(ctx)
        for b in bindings:
            docker_ports.setdefault(b.host_port, []).append(b.container)
            if b.host_ip not in LOOPBACK_IPS:
                ip_label = b.host_ip or "0.0.0.0/all"
                binding_issues.append(f"{b.container} {b.container_port} bound to non-loopback {ip_label}:{b.host_port}")
            exp_port = expected_map.get((b.container, b.container_port))
            if exp_port is None or b.host_port != exp_port:
                binding_issues.append(f"unexpected binding {b.container} {b.host_ip}:{b.host_port}->{b.container_port}")

        observed = {(b.container, b.container_port, b.host_port) for b in bindings}
        for (name, port), host in expected_map.items():
            if name not in incomplete and (name, port, host) not in observed:
                binding_issues.append(f"missing binding {name} {host}->{port}")

    unexpected_open = [p for p in open_ports if p not in expected_open]
    core = (cfg.http_port, cfg.https_port)
    edge_detail = ", ".join(f"{p}:{states[p]}" for p in core)
    refused = any(states[p] == "refused" for p in core)

    if unexpected_open or binding_issues or refused:
        parts = [f"edge probes {edge_detail}"]
        if unexpected_open:
            parts.append(f"unexpected open port(s): {_format_open_ports(unexpected_open, docker_ports)}")
        if binding_issues:
            parts.append(f"docker binding issue(s): {'; '.join(binding_issues)}")
        return "fail", f"fixed-list {probe_ports}: {'; '.join(parts)}"
    if inconclusive:
        return "skip", f"edge probes {edge_detail}; inconclusive: {', '.join(inconclusive)}"
    if bindings is None or incomplete:
        return "skip", f"Docker bindings unavailable for {sorted(incomplete)}"
    return "pass", f"fixed-list probe {probe_ports}: open={open_ports}; {len(bindings)} loopback binding(s) matched"


def check_net_02(ctx: AuditContext) -> tuple[str, str]:
    app_port = ctx.config.app_port
    reachable, detail = _probe(ctx, app_port)
    incomplete: set[str] = set()
    bindings = ctx.aegis_port_bindings(incomplete)
    docker_ports: dict[int, list[str]] | None = None
    if bindings is not None:
        docker_ports = {}
        for b in bindings:
            docker_ports.setdefault(b.host_port, []).append(b.container)

    if reachable:
        owner = ""
        if docker_ports and app_port in docker_ports:
            owner = f" (published by {','.join(sorted(set(docker_ports[app_port])))})"
        return "fail", f"app port {app_port} is reachable on {ctx.config.target}{owner}"

    if bindings is not None:
        app_bindings = [b for b in bindings if b.container == ctx.config.app_container]
        if app_bindings:
            desc = ", ".join(f"{b.host_ip or '0.0.0.0'}:{b.host_port}->{b.container_port}" for b in app_bindings)
            return "fail", f"{ctx.config.app_container} publishes host binding(s): {desc}"
        if app_port in docker_ports:
            owners = ",".join(sorted(set(docker_ports[app_port])))
            return "fail", f"docker reports port {app_port} published by {owners} despite probe={detail}"

    if detail != "refused":
        return "skip", f"app port {app_port} probe inconclusive ({detail}); cannot prove port is closed"

    app_state, app_info = ctx.inspect_container(ctx.config.app_container)
    if app_state != "running" or app_info is None:
        return (
            "skip",
            f"app port {app_port} refused, but {ctx.config.app_container} is {app_state}; cannot prove isolation",
        )
    health = ctx.container_health(ctx.config.app_container)
    if health != "healthy":
        return (
            "skip",
            f"app port {app_port} refused, but {ctx.config.app_container} health is {health}; cannot prove isolation",
        )
    if ctx.config.app_container in incomplete:
        return (
            "skip",
            f"app port {app_port} refused, but Docker Ports metadata incomplete for {ctx.config.app_container}",
        )
    return "pass", f"app port {app_port} refused; {ctx.config.app_container} running and healthy without host binding"


def check_net_03(ctx: AuditContext) -> tuple[str, str]:
    open_ports: list[int] = []
    inconclusive: list[str] = []
    for port in DATASTORE_PORTS:
        reachable, detail = _probe(ctx, port)
        if reachable:
            open_ports.append(port)
        elif detail != "refused":
            inconclusive.append(f"{port}:{detail}")

    if open_ports:
        docker_ports = ctx.aegis_published_ports()
        extra = f"; inconclusive: {', '.join(inconclusive)}" if inconclusive else ""
        return (
            "fail",
            f"fixed-list datastore probe found open port(s): {_format_open_ports(open_ports, docker_ports)}{extra}",
        )
    if inconclusive:
        return "skip", f"datastore port probe inconclusive (not refused): {', '.join(inconclusive)}"
    return "pass", f"all checked datastore ports refused: {list(DATASTORE_PORTS)}"


def _read_ssh_banner(host: str, port: int, timeout: float) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with sock.makefile("rb") as stream:
            return stream.read(8)


def check_net_04(ctx: AuditContext) -> tuple[str, str]:
    ssh_port = ctx.config.ssh_port
    reachable, detail = _probe(ctx, ssh_port)
    bindings = ctx.aegis_port_bindings()
    bastion_bindings = (
        [b for b in bindings if b.host_port == ssh_port and (not ctx.config.bastion_container or b.container == ctx.config.bastion_container)]
        if bindings is not None
        else None
    )

    if ctx.config.mode == "hardened":
        if not reachable:
            if detail != "refused":
                return "skip", f"bastion SSH port {ssh_port} probe inconclusive ({detail})"
            return "fail", f"bastion SSH port {ssh_port} refused on {ctx.config.target}"
        bastion_state, _ = ctx.inspect_container(ctx.config.bastion_container)
        if bastion_state in ("unavailable", "timeout"):
            return "skip", f"port {ssh_port} reachable, but Docker unavailable to confirm {ctx.config.bastion_container} ownership"
        if bastion_state != "running":
            return "fail", f"port {ssh_port} reachable on host while {ctx.config.bastion_container} is {bastion_state} (unrelated listener)"
        valid = [b for b in (bastion_bindings or []) if b.container_port == "22/tcp" and b.host_ip in LOOPBACK_IPS]
        if not valid:
            return "fail", f"port {ssh_port} reachable on host but not bound to loopback 22/tcp by {ctx.config.bastion_container}"
        try:
            banner = (ctx.ssh_banner or _read_ssh_banner)(ctx.config.connect_host, ssh_port, ctx.config.connect_timeout)
        except OSError as exc:
            return "fail", f"SSH banner unavailable on {ssh_port} ({type(exc).__name__})"
        if not banner.startswith(b"SSH-2.0-"):
            return "fail", f"missing SSH-2.0 banner on {ssh_port}"
        return "pass", f"bastion SSH port {ssh_port} reachable and owned by {ctx.config.bastion_container} ({valid[0].host_ip}:{ssh_port}->22/tcp)"

    # Baseline mode omits bastion; report absence as fail so baseline vs hardened scores stay comparable (P6).
    if reachable:
        if ctx.config.bastion_container and bastion_bindings:
            return "pass", f"SSH port {ssh_port} reachable in baseline mode (owned by {ctx.config.bastion_container})"
        owner = ctx.config.bastion_container or "bastion"
        return "fail", f"SSH port {ssh_port} reachable in baseline mode but not owned by {owner}"
    if detail != "refused":
        return "skip", f"SSH port {ssh_port} probe inconclusive in baseline mode ({detail})"
    return "fail", f"bastion SSH absent in baseline mode (port {ssh_port} refused)"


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
