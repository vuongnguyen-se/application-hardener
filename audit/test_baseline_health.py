"""Unit tests for baseline readiness checks, bounded waiting, and snapshot hygiene (P6-02.3)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
