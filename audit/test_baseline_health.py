"""Unit tests for baseline readiness checks, bounded waiting, and snapshot hygiene (P6-02.3)."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "audit"
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import baseline_health as bh  # noqa: E402


EDGE_PORTS = {
    "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
    "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
}
APP_PORTS = {
    "3080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "3001"}],
}


def _make_container(
    container_id: str,
    name: str,
    project: str,
    service: str,
    *,
    running: bool = True,
    status: str = "running",
    health: str = "healthy",
    ports: object = None,
    env: list[str] | None = None,
) -> dict[str, object]:
    if ports is None:
        if service == "edge-baseline":
            resolved_ports: object = EDGE_PORTS
        elif service == "app":
            resolved_ports = APP_PORTS
        else:
            resolved_ports = {}
    else:
        resolved_ports = ports
    return {
        "Id": container_id,
        "Name": f"/{name}",
        "Config": {
            "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.service": service,
            },
            "Env": env or [],
        },
        "State": {
            "Running": running,
            "Status": status,
            "Health": {"Status": health},
        },
        "NetworkSettings": {"Ports": resolved_ports},
    }


def _fake_docker(containers: list[dict[str, object]]):
    def runner(args: list[str], timeout: float) -> bh.ExecResult:
        if args[:2] == ["ps", "-a"]:
            return bh.ExecResult(0, "\n".join(str(c["Id"]) for c in containers) + "\n", "")
        if args[0] == "inspect":
            wanted = set(args[1:])
            matched = [c for c in containers if c["Id"] in wanted]
            return bh.ExecResult(0, json.dumps(matched), "")
        return bh.ExecResult(1, "", "unexpected command")

    return runner


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class BaselineHealthTests(unittest.TestCase):
    def test_config_rejects_invalid_bounds_and_non_loopback(self) -> None:
        for bad_timeout in (0, -1, float("inf"), float("nan"), True):
            with self.assertRaises(ValueError):
                bh.BaselineHealthConfig(timeout_seconds=bad_timeout)  # type: ignore[arg-type]
        for bad_poll in (0, -0.5, float("inf"), False):
            with self.assertRaises(ValueError):
                bh.BaselineHealthConfig(poll_interval_seconds=bad_poll)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            bh.BaselineHealthConfig(edge_http_url="http://example.com:8080")
        with self.assertRaises(ValueError):
            bh.BaselineHealthConfig(edge_http_url="https://127.0.0.1:8443")
        with self.assertRaises(ValueError):
            bh.BaselineHealthConfig(edge_http_url="http://127.0.0.1:8081")
        with self.assertRaises(ValueError):
            bh.BaselineHealthConfig(edge_http_url="http://[::1]:8080")
        with self.assertRaises(ValueError):
            bh.BaselineHealthConfig(edge_http_url="http://127.0.0.1:8080/api")

    def test_ready_snapshot_ignores_other_project_and_strips_env_secrets(self) -> None:
        secret = "SUPER-FAKE-UNIT-TEST-TOKEN-VALUE"
        containers = [
            _make_container("h1", "aegis-app", "aegis", "app", health="unhealthy", env=[f"API_TOKEN={secret}"]),
            _make_container(
                "b1",
                "aegis-baseline-edge",
                "aegis-baseline",
                "edge-baseline",
                ports=EDGE_PORTS,
            ),
            _make_container(
                "b2",
                "aegis-baseline-app",
                "aegis-baseline",
                "app",
                ports=APP_PORTS,
                env=[f"API_TOKEN={secret}"],
            ),
        ]

        def http_get(url: str, timeout: float) -> bh.HttpProbeResponse:
            if url.endswith("/api/health"):
                return bh.HttpProbeResponse(200, '{"status":"ok"}')
            return bh.HttpProbeResponse(200, "<h1>BASELINE - LAB ONLY</h1>")

        cleaned = []
        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=5, poll_interval_seconds=1),
            docker_runner=_fake_docker(containers),
            http_getter=http_get,
            on_cleanup=lambda: cleaned.append(True),
        )
        self.assertTrue(res.ready)
        self.assertEqual(res.reason, "ready")
        self.assertFalse(res.cleanup_called)
        self.assertEqual(cleaned, [])
        self.assertEqual(set(res.snapshot["services"].keys()), {"edge-baseline", "app"})
        self.assertEqual(res.snapshot["services"]["app"]["name"], "aegis-baseline-app")
        self.assertNotIn(secret, json.dumps(res.snapshot))

    def test_duplicate_service_container_fails_and_cleans_up(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app-1", "aegis-baseline", "app"),
            _make_container("b3", "aegis-baseline-app-2", "aegis-baseline", "app"),
        ]
        clock = _FakeClock()
        cleaned = []
        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=2, poll_interval_seconds=1),
            docker_runner=_fake_docker(containers),
            http_getter=lambda url, timeout: bh.HttpProbeResponse(200, "BASELINE"),
            on_cleanup=lambda: cleaned.append(True),
            monotonic=clock.monotonic,
            sleeper=clock.sleep,
        )
        self.assertFalse(res.ready)
        self.assertIn("duplicate container", res.reason)
        self.assertTrue(res.cleanup_called)
        self.assertEqual(len(cleaned), 1)

    def test_unhealthy_service_times_out_saves_snapshot_before_cleanup(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline", health="healthy"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", health="starting"),
        ]
        clock = _FakeClock()
        order: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "baseline-status.json"

            def cleanup() -> None:
                self.assertTrue(snap_path.is_file(), "snapshot must be saved before cleanup")
                saved = json.loads(snap_path.read_text(encoding="utf-8"))
                self.assertFalse(saved["ready"])
                self.assertEqual(saved["services"]["app"]["health"], "starting")
                order.append("cleanup")

            res = bh.wait_for_baseline_ready(
                bh.BaselineHealthConfig(timeout_seconds=3, poll_interval_seconds=1),
                docker_runner=_fake_docker(containers),
                http_getter=lambda url, timeout: bh.HttpProbeResponse(200, "BASELINE"),
                on_cleanup=cleanup,
                snapshot_path=snap_path,
                monotonic=clock.monotonic,
                sleeper=clock.sleep,
            )
        self.assertFalse(res.ready)
        self.assertTrue(res.reason.startswith("timeout after 3s:"))
        self.assertIn("app not ready", res.reason)
        self.assertEqual(clock.sleeps, [1, 1, 1])
        self.assertTrue(res.cleanup_called)
        self.assertIsNone(res.cleanup_error)
        self.assertIsNone(res.snapshot_error)
        self.assertEqual(order, ["cleanup"])

    def test_missing_marker_or_failed_app_health_triggers_cleanup(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
        ]
        for label, getter, expected in (
            (
                "missing_marker",
                lambda url, timeout: bh.HttpProbeResponse(200, "<h1>hardened page</h1>"),
                "baseline marker missing",
            ),
            (
                "app_health_502",
                lambda url, timeout: bh.HttpProbeResponse(502, "bad gateway")
                if url.endswith("/api/health")
                else bh.HttpProbeResponse(200, "BASELINE"),
                "app health returned status 502",
            ),
        ):
            with self.subTest(label=label):
                clock = _FakeClock()
                cleaned = []
                res = bh.wait_for_baseline_ready(
                    bh.BaselineHealthConfig(timeout_seconds=1, poll_interval_seconds=1),
                    docker_runner=_fake_docker(containers),
                    http_getter=getter,
                    on_cleanup=lambda: cleaned.append(True),
                    monotonic=clock.monotonic,
                    sleeper=clock.sleep,
                )
                self.assertFalse(res.ready)
                self.assertIn(expected, res.reason)
                self.assertTrue(res.cleanup_called)
                self.assertEqual(len(cleaned), 1)

    def test_cleanup_exception_preserves_original_reason(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", health="unhealthy"),
        ]
        clock = _FakeClock()

        def failing_cleanup() -> None:
            raise RuntimeError("compose down failed")

        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=1, poll_interval_seconds=1),
            docker_runner=_fake_docker(containers),
            http_getter=lambda url, timeout: bh.HttpProbeResponse(200, "BASELINE"),
            on_cleanup=failing_cleanup,
            monotonic=clock.monotonic,
            sleeper=clock.sleep,
        )
        self.assertFalse(res.ready)
        self.assertIn("app not ready", res.reason)
        self.assertTrue(res.cleanup_called)
        self.assertEqual(res.cleanup_error, "cleanup failed: RuntimeError")

    def test_recovers_before_timeout_without_cleanup(self) -> None:
        starting = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", health="starting"),
        ]
        healthy = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", health="healthy"),
        ]
        calls = {"ps": 0}

        def runner(args: list[str], timeout: float) -> bh.ExecResult:
            if args[:2] == ["ps", "-a"]:
                calls["ps"] += 1
            pool = starting if calls["ps"] == 1 else healthy
            return _fake_docker(pool)(args, timeout)

        clock = _FakeClock()
        cleaned = []
        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=5, poll_interval_seconds=1),
            docker_runner=runner,
            http_getter=lambda url, timeout: bh.HttpProbeResponse(
                200, '{"status":"ok"}' if url.endswith("/api/health") else "BASELINE"
            ),
            on_cleanup=lambda: cleaned.append(True),
            monotonic=clock.monotonic,
            sleeper=clock.sleep,
        )
        self.assertTrue(res.ready)
        self.assertEqual(clock.sleeps, [1])
        self.assertFalse(res.cleanup_called)
        self.assertEqual(cleaned, [])

    def test_r1_late_http_get_cannot_report_ready_and_caps_timeouts(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
        ]
        clock = _FakeClock()
        http_timeouts: list[float] = []
        docker_timeouts: list[float] = []
        order: list[str] = []

        def runner(args: list[str], timeout: float) -> bh.ExecResult:
            docker_timeouts.append(timeout)
            return _fake_docker(containers)(args, timeout)

        def slow_http(url: str, timeout: float) -> bh.HttpProbeResponse:
            http_timeouts.append(timeout)
            clock.now += 0.7
            if url.endswith("/api/health"):
                return bh.HttpProbeResponse(200, '{"status":"ok"}')
            return bh.HttpProbeResponse(200, "BASELINE")

        with tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "status.json"

            def cleanup() -> None:
                self.assertTrue(snap_path.is_file(), "snapshot must be saved before cleanup")
                saved = json.loads(snap_path.read_text(encoding="utf-8"))
                self.assertFalse(saved["ready"])
                self.assertIn("deadline", saved["reason"])
                order.append("cleanup")

            res = bh.wait_for_baseline_ready(
                bh.BaselineHealthConfig(timeout_seconds=1.0, poll_interval_seconds=1.0),
                docker_runner=runner,
                http_getter=slow_http,
                on_cleanup=cleanup,
                snapshot_path=snap_path,
                monotonic=clock.monotonic,
                sleeper=clock.sleep,
            )

        self.assertFalse(res.ready)
        self.assertIn("timeout after 1.0s:", res.reason)
        self.assertIn("app health probe finished after deadline", res.reason)
        self.assertEqual(len(docker_timeouts), 2)
        self.assertAlmostEqual(docker_timeouts[0], 1.0, places=6)
        self.assertAlmostEqual(docker_timeouts[1], 1.0, places=6)
        self.assertEqual(len(http_timeouts), 2)
        self.assertAlmostEqual(http_timeouts[0], 1.0, places=6)
        self.assertAlmostEqual(http_timeouts[1], 0.3, places=6)
        self.assertTrue(res.cleanup_called)
        self.assertEqual(order, ["cleanup"])

    def test_r1_slow_inspect_skips_http_and_cleans_up_once(self) -> None:
        containers = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
        ]
        clock = _FakeClock()
        http_calls: list[str] = []
        cleaned = []

        def slow_runner(args: list[str], timeout: float) -> bh.ExecResult:
            if args[0] == "inspect":
                clock.now += 1.2
            return _fake_docker(containers)(args, timeout)

        def http_get(url: str, timeout: float) -> bh.HttpProbeResponse:
            http_calls.append(url)
            return bh.HttpProbeResponse(200, "BASELINE")

        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=1.0, poll_interval_seconds=0.5),
            docker_runner=slow_runner,
            http_getter=http_get,
            on_cleanup=lambda: cleaned.append(True),
            monotonic=clock.monotonic,
            sleeper=clock.sleep,
        )
        self.assertFalse(res.ready)
        self.assertIn("docker inspect finished after deadline", res.reason)
        self.assertEqual(http_calls, [])
        self.assertTrue(res.cleanup_called)
        self.assertEqual(len(cleaned), 1)

    def test_r1_sleep_overshoot_never_starts_late_probe(self) -> None:
        starting = [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", health="starting"),
        ]
        clock = _FakeClock()
        ps_calls = 0
        cleaned = []

        def runner(args: list[str], timeout: float) -> bh.ExecResult:
            nonlocal ps_calls
            if args[:2] == ["ps", "-a"]:
                ps_calls += 1
            return _fake_docker(starting)(args, timeout)

        def overshoot_sleep(seconds: float) -> None:
            clock.sleeps.append(seconds)
            clock.now += seconds + 0.7

        res = bh.wait_for_baseline_ready(
            bh.BaselineHealthConfig(timeout_seconds=1.0, poll_interval_seconds=0.4),
            docker_runner=runner,
            http_getter=lambda url, timeout: bh.HttpProbeResponse(200, "BASELINE"),
            on_cleanup=lambda: cleaned.append(True),
            monotonic=clock.monotonic,
            sleeper=overshoot_sleep,
        )
        self.assertFalse(res.ready)
        self.assertIn("timeout after 1.0s:", res.reason)
        self.assertEqual(ps_calls, 1)
        self.assertEqual(len(clock.sleeps), 1)
        self.assertTrue(res.cleanup_called)
        self.assertEqual(len(cleaned), 1)

    def test_r2_rejects_topology_and_port_binding_mismatches_before_http(self) -> None:
        cases = [
            (
                "edge_no_ports",
                [
                    _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline", ports={}),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "port binding mismatch",
            ),
            (
                "extra_service",
                [
                    _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                    _make_container("b3", "aegis-baseline-bastion", "aegis-baseline", "bastion", ports={}),
                ],
                "unexpected service(s)",
            ),
            (
                "missing_app_binding",
                [
                    _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", ports={}),
                ],
                "app port binding mismatch",
            ),
            (
                "wrong_owner",
                [
                    _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline", ports=APP_PORTS),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app", ports=EDGE_PORTS),
                ],
                "port binding mismatch",
            ),
            (
                "wildcard_ipv4",
                [
                    _make_container(
                        "b1",
                        "aegis-baseline-edge",
                        "aegis-baseline",
                        "edge-baseline",
                        ports={
                            "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
                            "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                        },
                    ),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "0.0.0.0:8080->8080/tcp",
            ),
            (
                "empty_host_ip_wildcard",
                [
                    _make_container(
                        "b1",
                        "aegis-baseline-edge",
                        "aegis-baseline",
                        "edge-baseline",
                        ports={
                            "8080/tcp": [{"HostIp": "", "HostPort": "8080"}],
                            "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                        },
                    ),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "0.0.0.0:8080->8080/tcp",
            ),
            (
                "wildcard_ipv6",
                [
                    _make_container(
                        "b1",
                        "aegis-baseline-edge",
                        "aegis-baseline",
                        "edge-baseline",
                        ports={
                            "8080/tcp": [{"HostIp": "::", "HostPort": "8080"}],
                            "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                        },
                    ),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "[::]:8080->8080/tcp",
            ),
            (
                "extra_udp_binding",
                [
                    _make_container(
                        "b1",
                        "aegis-baseline-edge",
                        "aegis-baseline",
                        "edge-baseline",
                        ports={
                            **EDGE_PORTS,
                            "8080/udp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                        },
                    ),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "8080/udp",
            ),
            (
                "malformed_ports_metadata",
                [
                    _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline", ports="bad"),
                    _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
                ],
                "malformed Docker Ports metadata",
            ),
        ]
        for label, containers, expected in cases:
            with self.subTest(label=label):
                clock = _FakeClock()
                http_calls: list[str] = []
                cleaned = []
                res = bh.wait_for_baseline_ready(
                    bh.BaselineHealthConfig(timeout_seconds=10, poll_interval_seconds=1),
                    docker_runner=_fake_docker(containers),
                    http_getter=lambda url, timeout: (
                        http_calls.append(url) or bh.HttpProbeResponse(200, "BASELINE")
                    ),
                    on_cleanup=lambda: cleaned.append(True),
                    monotonic=clock.monotonic,
                    sleeper=clock.sleep,
                )
                self.assertFalse(res.ready)
                self.assertIn(expected, res.reason)
                self.assertEqual(http_calls, [], "HTTP must not be probed on bad topology/bindings")
                self.assertEqual(clock.sleeps, [], "fatal topology/binding mismatch must fail immediately")
                self.assertTrue(res.cleanup_called)
                self.assertEqual(len(cleaned), 1)

    def test_r2_validate_baseline_services_positive_control(self) -> None:
        cfg = bh.BaselineHealthConfig()
        services = {
            "edge-baseline": {
                "name": "aegis-baseline-edge",
                "state": "running",
                "health": "healthy",
                "ports": sorted(bh.EXPECTED_EDGE_BINDINGS),
            },
            "app": {
                "name": "aegis-baseline-app",
                "state": "running",
                "health": "healthy",
                "ports": sorted(bh.EXPECTED_APP_BINDINGS),
            },
        }
        self.assertEqual(bh.validate_baseline_services(cfg, services), (True, "ok", False))


class _RawHttpTestServer:
    """Minimal loopback TCP server for deterministic slow-header and trickle-body tests."""

    def __init__(self, handler):
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "_RawHttpTestServer":
        self._accept_thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        self._accept_thread.join(timeout=2.0)
        self._sock.close()
        for thread in self._threads:
            thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            self._threads.append(thread)
            thread.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.0)
            req = bytearray()
            while b"\r\n\r\n" not in req and len(req) < 8192:
                chunk = conn.recv(1024)
                if not chunk:
                    return
                req.extend(chunk)
            first_line = req.split(b"\r\n", 1)[0].decode("latin-1")
            parts = first_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            self._handler(conn, path, self._stop)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _send_trickle(conn: socket.socket, data: bytes, delay: float, stop: threading.Event) -> None:
    for idx in range(len(data)):
        if stop.is_set():
            return
        conn.sendall(data[idx : idx + 1])
        time.sleep(delay)


def _rewrite_loopback_getter(target_port: int):
    def getter(url: str, timeout: float) -> bh.HttpProbeResponse:
        parsed = urlsplit(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return bh.default_http_getter(f"http://127.0.0.1:{target_port}{path}", timeout)

    return getter


class RealSocketDeadlineTests(unittest.TestCase):
    def _containers(self) -> list[dict[str, object]]:
        return [
            _make_container("b1", "aegis-baseline-edge", "aegis-baseline", "edge-baseline"),
            _make_container("b2", "aegis-baseline-app", "aegis-baseline", "app"),
        ]

    def test_default_http_getter_reads_standard_framings(self) -> None:
        def handler(conn: socket.socket, path: str, stop: threading.Event) -> None:
            if path == "/cl":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")
            elif path == "/chunked":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    b"4\r\nBASE\r\n4\r\nLINE\r\n0\r\n\r\n"
                )
            elif path == "/eof":
                conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nBASELINE")
            elif path == "/truncated":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASE")
            elif path == "/204":
                conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        with _RawHttpTestServer(handler) as srv:
            getter = _rewrite_loopback_getter(srv.port)
            for path in ("/cl", "/chunked", "/eof"):
                resp = getter(f"http://127.0.0.1:8080{path}", 2.0)
                self.assertEqual(resp, bh.HttpProbeResponse(200, "BASELINE"), path)
            trunc = getter("http://127.0.0.1:8080/truncated", 2.0)
            self.assertEqual(trunc.error, "IncompleteBody")
            empty = getter("http://127.0.0.1:8080/204", 2.0)
            self.assertEqual(empty, bh.HttpProbeResponse(204, ""))

    def test_r1_real_socket_positive_readiness(self) -> None:
        def handler(conn: socket.socket, path: str, stop: threading.Event) -> None:
            if path == "/api/health":
                body = b'{"status":"ok"}'
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    f"{len(body):x}\r\n".encode("ascii")
                    + body
                    + b"\r\n0\r\n\r\n"
                )
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")

        with _RawHttpTestServer(handler) as srv:
            cleaned = []
            res = bh.wait_for_baseline_ready(
                bh.BaselineHealthConfig(timeout_seconds=2.0, poll_interval_seconds=0.5),
                docker_runner=_fake_docker(self._containers()),
                http_getter=_rewrite_loopback_getter(srv.port),
                on_cleanup=lambda: cleaned.append(True),
            )
        self.assertTrue(res.ready)
        self.assertFalse(res.cleanup_called)
        self.assertEqual(cleaned, [])

    def test_r1_real_socket_slow_headers_and_trickle_bodies_stop_at_deadline(self) -> None:
        cases = [
            ("root_slow_headers", "root_slow_headers", "baseline marker probe", False),
            ("root_trickle_body", "root_trickle_body", "baseline marker probe", False),
            ("health_slow_headers", "health_slow_headers", "app health probe", True),
            ("health_trickle_cl", "health_trickle_cl", "app health probe", True),
            ("health_trickle_chunked", "health_trickle_chunked", "app health probe", True),
            ("shared_budget_root_plus_health", "shared_budget", "app health probe", True),
        ]
        for label, mode, expected_probe, expect_health_called in cases:
            with self.subTest(label=label):
                health_called = threading.Event()

                def handler(conn: socket.socket, path: str, stop: threading.Event, mode: str = mode, hc: threading.Event = health_called) -> None:
                    if path == "/":
                        if mode == "root_slow_headers":
                            conn.sendall(b"HTTP/1.1 200 OK\r\n")
                            _send_trickle(conn, b"X-Slow: 1234567890\r\nContent-Length: 8\r\n\r\nBASELINE", 0.08, stop)
                        elif mode == "root_trickle_body":
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n")
                            _send_trickle(conn, b"BASELINE", 0.08, stop)
                        elif mode == "shared_budget":
                            time.sleep(0.10)
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")
                        else:
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")
                    elif path == "/api/health":
                        hc.set()
                        if mode == "health_slow_headers":
                            conn.sendall(b"HTTP/1.1 200 OK\r\n")
                            _send_trickle(conn, b"X-Slow: 1234567890\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}", 0.08, stop)
                        elif mode == "health_trickle_cl":
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n")
                            _send_trickle(conn, b'{"status":"ok"}', 0.08, stop)
                        elif mode in ("health_trickle_chunked", "shared_budget"):
                            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            for byte in b'{"status":"ok"}':
                                if stop.is_set():
                                    return
                                conn.sendall(b"1\r\n" + bytes([byte]) + b"\r\n")
                                time.sleep(0.08)
                            conn.sendall(b"0\r\n\r\n")

                budget = 0.25
                with _RawHttpTestServer(handler) as srv, tempfile.TemporaryDirectory() as tmp:
                    snap_path = Path(tmp) / "status.json"
                    cleanup_times: list[float] = []
                    start = time.monotonic()

                    def cleanup() -> None:
                        cleanup_times.append(time.monotonic() - start)
                        self.assertTrue(snap_path.is_file(), "snapshot must exist before cleanup")
                        saved = json.loads(snap_path.read_text(encoding="utf-8"))
                        self.assertFalse(saved["ready"])
                        self.assertIn(expected_probe, saved["reason"])

                    res = bh.wait_for_baseline_ready(
                        bh.BaselineHealthConfig(timeout_seconds=budget, poll_interval_seconds=0.1),
                        docker_runner=_fake_docker(self._containers()),
                        http_getter=_rewrite_loopback_getter(srv.port),
                        on_cleanup=cleanup,
                        snapshot_path=snap_path,
                    )

                self.assertFalse(res.ready)
                self.assertIn("timeout after 0.25s:", res.reason)
                self.assertIn(expected_probe, res.reason)
                self.assertTrue(res.cleanup_called)
                self.assertEqual(len(cleanup_times), 1)
                self.assertLess(
                    cleanup_times[0],
                    0.45,
                    f"{label}: cleanup fired too late at {cleanup_times[0]:.3f}s (budget {budget}s)",
                )
                self.assertEqual(health_called.is_set(), expect_health_called)

    def test_r6_rejects_incomplete_or_oversized_health_responses(self) -> None:
        ok_json = b'{"status":"ok"}'
        eof_overflow = ok_json + (b" " * (bh.MAX_HTTP_BYTES - len(ok_json))) + b"invalid"
        cases = [
            ("cl_exact_15", b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n" + ok_json, True, ""),
            ("cl_16_sent_15", b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n" + ok_json, False, "IncompleteBody"),
            ("cl_65537_sent_15", b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n" + ok_json, False, "BodyTooLarge"),
            ("eof_65536_plus_invalid", b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + eof_overflow, False, "BodyTooLarge"),
            ("chunked_missing_final_blank_line", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nf\r\n" + ok_json + b"\r\n0\r\n", False, "IncompleteChunk"),
            ("chunked_valid_trailer", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nf\r\n" + ok_json + b"\r\n0\r\nX-Footer: 1\r\n\r\n", True, ""),
            ("chunked_trailer_missing_blank_line", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nf\r\n" + ok_json + b"\r\n0\r\nX-Footer: 1\r\n", False, "IncompleteChunk"),
            (
                "chunked_trailer_too_large",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nf\r\n"
                + ok_json
                + b"\r\n0\r\nX-Big: "
                + (b"a" * bh.MAX_HEADER_BYTES)
                + b"\r\n\r\n",
                False,
                "TrailersTooLarge",
            ),
        ]
        for label, health_raw, expect_ready, expected_err in cases:
            with self.subTest(label=label):
                def handler(conn: socket.socket, path: str, stop: threading.Event, raw: bytes = health_raw) -> None:
                    if path == "/":
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")
                    elif path == "/api/health":
                        conn.sendall(raw)

                with _RawHttpTestServer(handler) as srv, tempfile.TemporaryDirectory() as tmp:
                    snap_path = Path(tmp) / "status.json"
                    cleaned = []

                    def cleanup() -> None:
                        self.assertTrue(snap_path.is_file(), "snapshot must exist before cleanup")
                        saved = json.loads(snap_path.read_text(encoding="utf-8"))
                        self.assertFalse(saved["ready"])
                        cleaned.append(saved["reason"])

                    res = bh.wait_for_baseline_ready(
                        bh.BaselineHealthConfig(timeout_seconds=0.25, poll_interval_seconds=0.1),
                        docker_runner=_fake_docker(self._containers()),
                        http_getter=_rewrite_loopback_getter(srv.port),
                        on_cleanup=cleanup,
                        snapshot_path=snap_path,
                    )

                self.assertEqual(res.ready, expect_ready, f"{label}: {res.reason}")
                if expect_ready:
                    self.assertFalse(res.cleanup_called)
                    self.assertEqual(cleaned, [])
                else:
                    self.assertIn(expected_err, res.reason)
                    self.assertTrue(res.cleanup_called)
                    self.assertEqual(len(cleaned), 1)
                    self.assertIn(expected_err, cleaned[0])

    def test_r6_body_size_boundaries_across_all_framings(self) -> None:
        sizes = (bh.MAX_HTTP_BYTES - 1, bh.MAX_HTTP_BYTES, bh.MAX_HTTP_BYTES + 1)
        for framing in ("content-length", "eof", "chunked"):
            for size in sizes:
                with self.subTest(framing=framing, size=size):
                    payload = b"x" * size
                    if framing == "content-length":
                        raw = (
                            f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode("ascii")
                            + payload
                        )
                    elif framing == "eof":
                        raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + payload
                    else:
                        first = size // 2
                        second = size - first
                        raw = (
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            + f"{first:x}\r\n".encode("ascii")
                            + payload[:first]
                            + b"\r\n"
                            + f"{second:x}\r\n".encode("ascii")
                            + payload[first:]
                            + b"\r\n0\r\n\r\n"
                        )

                    def handler(conn: socket.socket, path: str, stop: threading.Event, body: bytes = raw) -> None:
                        conn.sendall(body)

                    with _RawHttpTestServer(handler) as srv:
                        resp = _rewrite_loopback_getter(srv.port)("http://127.0.0.1:8080/", 2.0)

                    if size <= bh.MAX_HTTP_BYTES:
                        self.assertIsNone(resp.error)
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(len(resp.body_text), size)
                    else:
                        self.assertEqual(resp.status, 0)
                        self.assertEqual(resp.body_text, "")
                        self.assertEqual(resp.error, "BodyTooLarge")

    def test_r6_slow_chunked_trailer_stops_at_deadline(self) -> None:
        def handler(conn: socket.socket, path: str, stop: threading.Event) -> None:
            if path == "/":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBASELINE")
            elif path == "/api/health":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    b'f\r\n{"status":"ok"}\r\n0\r\n'
                )
                _send_trickle(conn, b"X-Slow-Trailer: 1234567890\r\n\r\n", 0.08, stop)

        with _RawHttpTestServer(handler) as srv, tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "status.json"
            start = time.monotonic()
            cleanup_times: list[float] = []

            def cleanup() -> None:
                cleanup_times.append(time.monotonic() - start)
                saved = json.loads(snap_path.read_text(encoding="utf-8"))
                self.assertFalse(saved["ready"])
                self.assertIn("TimeoutError", saved["reason"])

            res = bh.wait_for_baseline_ready(
                bh.BaselineHealthConfig(timeout_seconds=0.25, poll_interval_seconds=0.1),
                docker_runner=_fake_docker(self._containers()),
                http_getter=_rewrite_loopback_getter(srv.port),
                on_cleanup=cleanup,
                snapshot_path=snap_path,
            )

        self.assertFalse(res.ready)
        self.assertIn("TimeoutError", res.reason)
        self.assertTrue(res.cleanup_called)
        self.assertEqual(len(cleanup_times), 1)
        self.assertLess(cleanup_times[0], 0.45)


if __name__ == "__main__":
    unittest.main()
