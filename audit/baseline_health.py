"""Bounded readiness waiter and sanitized status snapshot for aegis-baseline (P6-02.3).

Python standard library only. Keeps project matching scoped to Compose labels so
hardened `aegis` containers are never confused with `aegis-baseline`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from typing import Callable
from urllib.parse import urlsplit

BASELINE_PROJECT = "aegis-baseline"
BASELINE_EDGE_SERVICE = "edge-baseline"
BASELINE_APP_SERVICE = "app"
BASELINE_MARKER = "BASELINE"
EXPECTED_EDGE_HTTP_PORT = 8080
EXPECTED_EDGE_BINDINGS = frozenset({
    "127.0.0.1:8080->8080/tcp",
    "127.0.0.1:8443->8443/tcp",
})
EXPECTED_APP_BINDINGS = frozenset({
    "127.0.0.1:3001->3080/tcp",
})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
MAX_HEADER_BYTES = 16384
MAX_HTTP_BYTES = 65536


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    error: str | None = None


@dataclass(frozen=True)
class HttpProbeResponse:
    status: int
    body_text: str
    error: str | None = None


@dataclass(frozen=True)
class BaselineHealthConfig:
    project: str = BASELINE_PROJECT
    edge_service: str = BASELINE_EDGE_SERVICE
    app_service: str = BASELINE_APP_SERVICE
    edge_http_url: str = "http://127.0.0.1:8080"
    marker: str = BASELINE_MARKER
    timeout_seconds: float = 60.0
    poll_interval_seconds: float = 1.0
    http_timeout_seconds: float = 3.0
    docker_timeout_seconds: float = 10.0

    def __post_init__(self) -> None:
        if not self.project or not self.edge_service or not self.app_service or not self.marker:
            raise ValueError("project, services, and marker must be non-empty")
        for name in (
            "timeout_seconds",
            "poll_interval_seconds",
            "http_timeout_seconds",
            "docker_timeout_seconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a finite positive number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a finite positive number")
        parsed = urlsplit(self.edge_http_url)
        host = (parsed.hostname or "").lower()
        if (
            parsed.scheme != "http"
            or host not in LOOPBACK_HOSTS
            or parsed.port != EXPECTED_EDGE_HTTP_PORT
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                f"edge_http_url must be http://127.0.0.1:{EXPECTED_EDGE_HTTP_PORT} or localhost:{EXPECTED_EDGE_HTTP_PORT}"
            )


@dataclass(frozen=True)
class ReadinessResult:
    ready: bool
    reason: str
    snapshot: dict[str, object]
    cleanup_called: bool = False
    cleanup_error: str | None = None
    snapshot_error: str | None = None


DockerRunner = Callable[[list[str], float], ExecResult]
HttpGetter = Callable[[str, float], HttpProbeResponse]
CleanupFn = Callable[[], None]


def default_docker_runner(args: list[str], timeout: float) -> ExecResult:
    try:
        proc = subprocess.run(
            ["docker", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return ExecResult(127, "", "", error="docker_missing")
    except subprocess.TimeoutExpired:
        return ExecResult(124, "", "", error="timeout")
    except OSError as exc:
        return ExecResult(1, "", type(exc).__name__, error="os_error")
    return ExecResult(proc.returncode, proc.stdout, proc.stderr)


def _deadline_remaining(deadline: float, monotonic: Callable[[], float]) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("deadline exceeded")
    return remaining


class _DeadlineReader:
    """Buffered TCP reader enforcing a single absolute monotonic deadline."""

    def __init__(
        self,
        sock: socket.socket,
        deadline: float,
        monotonic: Callable[[], float],
        initial: bytes = b"",
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._monotonic = monotonic
        self._buf = bytearray(initial)

    def _recv_more(self, max_bytes: int = 4096) -> bytes:
        remaining = _deadline_remaining(self._deadline, self._monotonic)
        self._sock.settimeout(remaining)
        chunk = self._sock.recv(max_bytes)
        if self._monotonic() >= self._deadline:
            raise TimeoutError("deadline exceeded")
        return chunk

    def read_headers(self) -> tuple[bytes, bytes]:
        while True:
            for sep in (b"\r\n\r\n", b"\n\n"):
                idx = self._buf.find(sep)
                if idx != -1:
                    raw_headers = bytes(self._buf[:idx])
                    del self._buf[: idx + len(sep)]
                    return raw_headers, bytes(self._buf)
            if len(self._buf) >= MAX_HEADER_BYTES:
                raise ValueError("HeadersTooLarge")
            chunk = self._recv_more(min(4096, MAX_HEADER_BYTES - len(self._buf)))
            if not chunk:
                raise ValueError("IncompleteHeaders")
            self._buf.extend(chunk)

    def read_line(self) -> bytes:
        while True:
            idx = self._buf.find(b"\n")
            if idx != -1:
                line = bytes(self._buf[: idx + 1])
                del self._buf[: idx + 1]
                return line.rstrip(b"\r\n")
            if len(self._buf) >= MAX_HEADER_BYTES:
                raise ValueError("ChunkHeaderTooLarge")
            chunk = self._recv_more(4096)
            if not chunk:
                raise ValueError("IncompleteChunk")
            self._buf.extend(chunk)

    def read_exact(self, length: int) -> bytes:
        while len(self._buf) < length:
            chunk = self._recv_more(min(4096, length - len(self._buf)))
            if not chunk:
                break
            self._buf.extend(chunk)
        data = bytes(self._buf[:length])
        del self._buf[:length]
        return data

    def read_until_eof(self, cap: int) -> bytes:
        while len(self._buf) <= cap:
            chunk = self._recv_more(min(4096, cap + 1 - len(self._buf)))
            if not chunk:
                break
            self._buf.extend(chunk)
        if len(self._buf) > cap:
            raise ValueError("BodyTooLarge")
        return bytes(self._buf)

    def read_chunked(self, cap: int) -> bytes:
        out = bytearray()
        while True:
            size_line = self.read_line()
            size_token = size_line.split(b";", 1)[0].strip()
            try:
                size = int(size_token, 16)
            except ValueError as exc:
                raise ValueError("InvalidChunkSize") from exc
            if size < 0:
                raise ValueError("InvalidChunkSize")
            if size == 0:
                trailer_bytes = 0
                while True:
                    trailer_line = self.read_line()
                    if not trailer_line:
                        return bytes(out)
                    trailer_bytes += len(trailer_line) + 2
                    if trailer_bytes > MAX_HEADER_BYTES:
                        raise ValueError("TrailersTooLarge")
            if len(out) + size > cap:
                raise ValueError("BodyTooLarge")
            remaining_to_read = size
            while remaining_to_read > 0:
                need = min(4096, remaining_to_read)
                data = self.read_exact(need)
                if len(data) < need:
                    raise ValueError("IncompleteChunk")
                remaining_to_read -= len(data)
                out.extend(data)
            terminator = self.read_line()
            if terminator:
                raise ValueError("InvalidChunkTerminator")


def _parse_http_head(raw_headers: bytes) -> tuple[int, int | None, bool]:
    lines = raw_headers.decode("latin-1").splitlines()
    if not lines:
        raise ValueError("EmptyStatusLine")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or parts[0] not in ("HTTP/1.0", "HTTP/1.1") or not parts[1].isdigit():
        raise ValueError("BadStatusLine")
    status = int(parts[1])
    content_length: int | None = None
    chunked = False
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if not sep:
            continue
        name = key.strip().lower()
        val = value.strip()
        if name == "content-length":
            if not val.isdigit():
                raise ValueError("InvalidContentLength")
            parsed_len = int(val)
            if content_length is not None and content_length != parsed_len:
                raise ValueError("ConflictingContentLength")
            content_length = parsed_len
        elif name == "transfer-encoding" and "chunked" in val.lower():
            chunked = True
    return status, content_length, chunked


def default_http_getter(
    url: str,
    timeout: float,
    *,
    monotonic: Callable[[], float] = time.monotonic,
) -> HttpProbeResponse:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        return HttpProbeResponse(0, "", error="TimeoutError")

    deadline = monotonic() + timeout
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    connect_host = "127.0.0.1" if host.lower() == "localhost" else host
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = f"{host}:{port}" if parsed.port is not None else host
    request_bytes = f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode("latin-1")

    sock: socket.socket | None = None
    try:
        remaining = _deadline_remaining(deadline, monotonic)
        sock = socket.create_connection((connect_host, port), timeout=remaining)
        view = memoryview(request_bytes)
        sent = 0
        while sent < len(request_bytes):
            remaining = _deadline_remaining(deadline, monotonic)
            sock.settimeout(remaining)
            written = sock.send(view[sent:])
            if written <= 0:
                raise ConnectionError("socket send returned 0")
            sent += written
            if monotonic() >= deadline:
                raise TimeoutError("deadline exceeded")

        reader = _DeadlineReader(sock, deadline, monotonic)
        raw_headers, _ = reader.read_headers()
        status, content_length, chunked = _parse_http_head(raw_headers)
        if status in (204, 304) or 100 <= status < 200:
            body_bytes = b""
        elif chunked:
            body_bytes = reader.read_chunked(MAX_HTTP_BYTES)
        elif content_length is not None:
            if content_length > MAX_HTTP_BYTES:
                raise ValueError("BodyTooLarge")
            body_bytes = reader.read_exact(content_length)
            if len(body_bytes) < content_length:
                raise ValueError("IncompleteBody")
        else:
            body_bytes = reader.read_until_eof(MAX_HTTP_BYTES)
        if monotonic() >= deadline:
            raise TimeoutError("deadline exceeded")
        return HttpProbeResponse(status, body_bytes.decode("utf-8", errors="replace"))
    except ValueError as exc:
        return HttpProbeResponse(0, "", error=str(exc) or "InvalidResponse")
    except (TimeoutError, ConnectionRefusedError, OSError) as exc:
        return HttpProbeResponse(0, "", error=type(exc).__name__)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def expected_baseline_bindings(config: BaselineHealthConfig) -> dict[str, frozenset[str]]:
    """Canonical service-to-TCP-binding contract shared by readiness checks and Sprint B."""
    return {
        config.edge_service: EXPECTED_EDGE_BINDINGS,
        config.app_service: EXPECTED_APP_BINDINGS,
    }


def _extract_ports(info: dict[str, object]) -> tuple[list[str], str | None]:
    net = info.get("NetworkSettings")
    ports = net.get("Ports") if isinstance(net, dict) else None
    if not isinstance(ports, dict):
        return [], "malformed Docker Ports metadata"
    formatted: list[str] = []
    for cport, bindings in ports.items():
        if bindings is None:
            continue
        if not isinstance(bindings, list):
            return [], f"malformed port bindings for {cport}"
        for item in bindings:
            if not isinstance(item, dict):
                return [], f"malformed binding entry for {cport}"
            host_ip = str(item.get("HostIp", "")).strip() or "0.0.0.0"
            if ":" in host_ip and not host_ip.startswith("["):
                host_ip = f"[{host_ip}]"
            host_port = str(item.get("HostPort", "")).strip()
            if not host_port.isdigit() or not 1 <= int(host_port) <= 65535:
                return [], f"invalid host port for {cport}"
            formatted.append(f"{host_ip}:{host_port}->{cport}")
    return sorted(formatted), None


def _sanitized_service_entry(info: dict[str, object]) -> dict[str, object]:
    name = str(info.get("Name", "")).lstrip("/")
    state_obj = info.get("State")
    running = isinstance(state_obj, dict) and state_obj.get("Running") is True
    status_raw = state_obj.get("Status") if isinstance(state_obj, dict) else None
    state = str(status_raw) if isinstance(status_raw, str) and status_raw else ("running" if running else "unknown")
    health_obj = state_obj.get("Health") if isinstance(state_obj, dict) else None
    health = str(health_obj.get("Status")) if isinstance(health_obj, dict) and health_obj.get("Status") else "none"
    ports, ports_error = _extract_ports(info)
    entry: dict[str, object] = {
        "name": name,
        "state": state,
        "health": health,
        "ports": ports,
    }
    if ports_error is not None:
        entry["ports_error"] = ports_error
    return entry


def validate_baseline_services(
    config: BaselineHealthConfig,
    services: dict[str, dict[str, object]],
) -> tuple[bool, str, bool]:
    """Validate exact service set, running/healthy state, and exact TCP bindings.

    Returns (valid, reason, fatal). fatal=True marks topology or binding mismatches
    that will not resolve by polling and must stop readiness immediately.
    """
    expected = expected_baseline_bindings(config)
    extras = sorted(set(services.keys()) - set(expected.keys()))
    if extras:
        return False, f"unexpected service(s) in {config.project}: {', '.join(extras)}", True

    for service_name, expected_ports in expected.items():
        entry = services.get(service_name)
        if entry is None:
            return False, f"missing service {service_name}", False
        if entry["state"] != "running":
            return False, f"{service_name} not ready (state={entry['state']}, health={entry['health']})", False
        ports_error = entry.get("ports_error")
        if ports_error:
            return False, f"{service_name} {ports_error}", True
        raw_ports = entry.get("ports", [])
        actual_ports = frozenset(str(p) for p in raw_ports) if isinstance(raw_ports, list) else frozenset()
        if actual_ports != expected_ports:
            got_text = ",".join(sorted(actual_ports)) or "none"
            exp_text = ",".join(sorted(expected_ports))
            return False, f"{service_name} port binding mismatch (got={got_text}; expected={exp_text})", True
        if entry["health"] != "healthy":
            return False, f"{service_name} not ready (state={entry['state']}, health={entry['health']})", False

    return True, "ok", False


def _remaining_budget(deadline: float, monotonic: Callable[[], float], cap: float) -> float | None:
    remaining = deadline - monotonic()
    if remaining <= 0:
        return None
    return min(cap, remaining)


def inspect_baseline_services(
    config: BaselineHealthConfig,
    docker_runner: DockerRunner,
    *,
    deadline: float | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> tuple[dict[str, dict[str, object]], str | None]:
    """Return (service_map, error) containing only sanitized metadata for config.project."""
    active_deadline = monotonic() + config.timeout_seconds if deadline is None else deadline
    ps_timeout = _remaining_budget(active_deadline, monotonic, config.docker_timeout_seconds)
    if ps_timeout is None:
        return {}, "deadline exceeded before docker ps"
    listed = docker_runner(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={config.project}", "--format", "{{.ID}}"],
        ps_timeout,
    )
    if listed.error is not None:
        return {}, f"docker ps failed ({listed.error})"
    if listed.returncode != 0:
        return {}, f"docker ps exited {listed.returncode}"
    if monotonic() >= active_deadline:
        return {}, "docker ps finished after deadline"

    ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    if not ids:
        return {}, f"no containers found for project {config.project}"

    inspect_timeout = _remaining_budget(active_deadline, monotonic, config.docker_timeout_seconds)
    if inspect_timeout is None:
        return {}, "deadline exceeded before docker inspect"
    inspected = docker_runner(["inspect", *ids], inspect_timeout)
    if inspected.error is not None:
        return {}, f"docker inspect failed ({inspected.error})"
    if inspected.returncode != 0:
        return {}, f"docker inspect exited {inspected.returncode}"
    if monotonic() >= active_deadline:
        return {}, "docker inspect finished after deadline"

    try:
        items = json.loads(inspected.stdout)
    except json.JSONDecodeError:
        return {}, "docker inspect returned invalid JSON"
    if not isinstance(items, list):
        return {}, "docker inspect returned unexpected payload"

    services: dict[str, dict[str, object]] = {}
    for obj in items:
        if not isinstance(obj, dict):
            continue
        cfg_obj = obj.get("Config")
        labels = cfg_obj.get("Labels") if isinstance(cfg_obj, dict) else None
        if not isinstance(labels, dict):
            continue
        if labels.get("com.docker.compose.project") != config.project:
            continue
        service = labels.get("com.docker.compose.service")
        if not isinstance(service, str) or not service:
            continue
        if service in services:
            return {}, f"duplicate container found for {config.project}/{service}"
        services[service] = _sanitized_service_entry(obj)

    return services, None


def check_baseline_readiness(
    config: BaselineHealthConfig,
    docker_runner: DockerRunner = default_docker_runner,
    http_getter: HttpGetter = default_http_getter,
    *,
    deadline: float | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> tuple[bool, str, dict[str, object]]:
    """Run one sanitized readiness probe against the baseline project."""
    active_deadline = monotonic() + config.timeout_seconds if deadline is None else deadline
    services, inspect_error = inspect_baseline_services(
        config,
        docker_runner,
        deadline=active_deadline,
        monotonic=monotonic,
    )
    baseline_marker_ok = False
    app_health_ok = False
    reason = ""

    if inspect_error is not None:
        reason = inspect_error
    else:
        valid_services, service_reason, _ = validate_baseline_services(config, services)
        if not valid_services:
            reason = service_reason

    if not reason:
        marker_timeout = _remaining_budget(active_deadline, monotonic, config.http_timeout_seconds)
        if marker_timeout is None:
            reason = "deadline exceeded before baseline marker probe"
        else:
            base_url = config.edge_http_url.rstrip("/")
            marker_resp = http_getter(f"{base_url}/", marker_timeout)
            if marker_resp.error is not None:
                reason = f"baseline marker probe failed ({marker_resp.error})"
            elif monotonic() >= active_deadline:
                reason = "baseline marker probe finished after deadline"
            elif marker_resp.status != 200 or config.marker not in marker_resp.body_text:
                reason = f"baseline marker missing on / (status={marker_resp.status})"
            else:
                baseline_marker_ok = True

    if not reason:
        health_timeout = _remaining_budget(active_deadline, monotonic, config.http_timeout_seconds)
        if health_timeout is None:
            reason = "deadline exceeded before app health probe"
        else:
            base_url = config.edge_http_url.rstrip("/")
            health_resp = http_getter(f"{base_url}/api/health", health_timeout)
            if health_resp.error is not None:
                reason = f"app health probe failed ({health_resp.error})"
            elif monotonic() >= active_deadline:
                reason = "app health probe finished after deadline"
            elif health_resp.status != 200:
                reason = f"app health returned status {health_resp.status}"
            else:
                try:
                    payload = json.loads(health_resp.body_text)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict) and payload.get("status") == "ok":
                    app_health_ok = True
                    reason = "ready"
                else:
                    reason = "app health payload missing status=ok"

    ready = (
        inspect_error is None
        and reason == "ready"
        and baseline_marker_ok
        and app_health_ok
        and monotonic() < active_deadline
    )
    if not ready and reason == "ready":
        reason = "readiness check finished after deadline"
    snapshot: dict[str, object] = {
        "project": config.project,
        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "services": {k: services[k] for k in sorted(services)},
        "baseline_marker_ok": baseline_marker_ok,
        "app_health_ok": app_health_ok,
        "ready": ready,
        "reason": reason,
    }
    return ready, reason, snapshot


def write_snapshot(path: Path, snapshot: dict[str, object]) -> None:
    """Atomically write the sanitized readiness snapshot JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n"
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


def wait_for_baseline_ready(
    config: BaselineHealthConfig,
    *,
    docker_runner: DockerRunner = default_docker_runner,
    http_getter: HttpGetter = default_http_getter,
    on_cleanup: CleanupFn | None = None,
    snapshot_path: Path | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> ReadinessResult:
    """Poll until baseline is ready or timeout expires, persisting snapshot before cleanup."""
    deadline = monotonic() + config.timeout_seconds
    last_snapshot: dict[str, object] = {}
    last_reason = f"timeout after {config.timeout_seconds}s"
    ready = False
    cleanup_called = False
    cleanup_error: str | None = None
    snapshot_error: str | None = None

    try:
        while True:
            if monotonic() >= deadline:
                last_reason = f"timeout after {config.timeout_seconds}s: deadline exceeded before probe"
                if last_snapshot:
                    last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
                else:
                    last_snapshot = {
                        "project": config.project,
                        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "services": {},
                        "baseline_marker_ok": False,
                        "app_health_ok": False,
                        "ready": False,
                        "reason": last_reason,
                    }
                break
            ready, last_reason, last_snapshot = check_baseline_readiness(
                config,
                docker_runner=docker_runner,
                http_getter=http_getter,
                deadline=deadline,
                monotonic=monotonic,
            )
            if ready:
                if monotonic() >= deadline:
                    ready = False
                    last_reason = f"timeout after {config.timeout_seconds}s: readiness finished after deadline"
                    last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
                break
            remaining = deadline - monotonic()
            services_snap = last_snapshot.get("services")
            _, _, is_fatal_topology = (
                validate_baseline_services(config, services_snap)
                if isinstance(services_snap, dict) and services_snap and "duplicate container" not in last_reason
                else (False, last_reason, "duplicate container" in last_reason)
            )
            if is_fatal_topology:
                last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
                break
            if remaining <= 0 or "deadline" in last_reason:
                last_reason = f"timeout after {config.timeout_seconds}s: {last_reason}"
                last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
                break
            sleeper(min(config.poll_interval_seconds, remaining))
            if monotonic() >= deadline:
                last_reason = f"timeout after {config.timeout_seconds}s: {last_reason}"
                last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
                break
    except Exception as exc:
        ready = False
        last_reason = f"readiness check error: {type(exc).__name__}"
        if not last_snapshot:
            last_snapshot = {
                "project": config.project,
                "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "services": {},
                "baseline_marker_ok": False,
                "app_health_ok": False,
                "ready": False,
                "reason": last_reason,
            }
        else:
            last_snapshot = {**last_snapshot, "ready": False, "reason": last_reason}
    finally:
        if snapshot_path is not None and last_snapshot:
            try:
                write_snapshot(snapshot_path, last_snapshot)
            except OSError as exc:
                snapshot_error = f"snapshot write failed: {type(exc).__name__}"
        if not ready and on_cleanup is not None:
            cleanup_called = True
            try:
                on_cleanup()
            except Exception as exc:
                cleanup_error = f"cleanup failed: {type(exc).__name__}"

    return ReadinessResult(
        ready=ready,
        reason=last_reason,
        snapshot=last_snapshot,
        cleanup_called=cleanup_called,
        cleanup_error=cleanup_error,
        snapshot_error=snapshot_error,
    )
