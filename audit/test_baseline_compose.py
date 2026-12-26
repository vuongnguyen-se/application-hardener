"""Unit tests for compose.baseline.yaml isolation and lab boundaries (P6-02.1, P6-02.2)."""

from __future__ import annotations

from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_COMPOSE = REPO_ROOT / "compose.baseline.yaml"
HARDENED_COMPOSE = REPO_ROOT / "compose.yaml"


def _parse_minimal_yaml_sections(text: str) -> dict[str, object]:
    """Parse top-level scalar/map blocks used in compose files (stdlib only, no PyYAML)."""
    root: dict[str, object] = {}
    stack: list[tuple[int, object]] = [(-1, root)]
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if stripped.startswith("- "):
            item = stripped[2:].strip().strip('"').strip("'")
            if isinstance(parent, list):
                parent.append(item)
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip()
        val = rest.strip()
        if val == "":
            # Peek whether next meaningful line is a list item happens lazily below.
            container: dict[str, object] | list[str] = {}
            if isinstance(parent, dict):
                parent[key] = container
            stack.append((indent, container))
        else:
            cleaned = val.strip('"').strip("'")
            if isinstance(parent, dict):
                parent[key] = cleaned
    return root


def _extract_service_list_items(text: str, service: str, field: str) -> list[str]:
    in_services = False
    in_service = False
    in_field = False
    field_indent = -1
    service_indent = -1
    items: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            in_service = False
            in_field = False
            continue
        if not in_services:
            continue
        if service_indent == -1 and indent > 0:
            service_indent = indent
        if indent == service_indent:
            in_service = stripped == f"{service}:"
            in_field = False
            continue
        if not in_service:
            continue
        if in_field and indent <= field_indent:
            in_field = False
        if not in_field and stripped == f"{field}:":
            in_field = True
            field_indent = indent
            continue
        if in_field and stripped.startswith("- "):
            items.append(stripped[2:].strip().strip('"').strip("'"))
    return items


class BaselineComposeIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = BASELINE_COMPOSE.read_text(encoding="utf-8")
        self.code_text = "\n".join(
            line for line in self.text.splitlines() if not line.lstrip().startswith("#")
        )
        self.hardened_text = HARDENED_COMPOSE.read_text(encoding="utf-8")
        self.parsed = _parse_minimal_yaml_sections(self.text)

    def test_p6_02_1_project_services_and_network_are_isolated(self) -> None:
        self.assertEqual(self.parsed.get("name"), "aegis-baseline")
        services = self.parsed.get("services")
        self.assertIsInstance(services, dict)
        self.assertEqual(set(services.keys()), {"edge-baseline", "app"})
        self.assertNotIn("bastion", services)

        networks = self.parsed.get("networks")
        self.assertIsInstance(networks, dict)
        self.assertEqual(set(networks.keys()), {"baseline-net"})
        self.assertNotIn("volumes", self.parsed)

        for shared_net in ("edge-net", "app-net", "mgmt-net"):
            self.assertNotIn(shared_net, self.code_text)
        self.assertNotIn("external:", self.code_text)
        for shared_vol in ("edge-logs", "bastion-hostkeys", "bastion-logs"):
            self.assertNotIn(shared_vol, self.code_text)

        self.assertEqual(
            _extract_service_list_items(self.text, "edge-baseline", "networks"),
            ["baseline-net"],
        )
        self.assertEqual(
            _extract_service_list_items(self.text, "app", "networks"),
            ["baseline-net"],
        )

    def test_p6_02_2_loopback_ports_leaf_mounts_and_no_dangerous_grants(self) -> None:
        edge_ports = _extract_service_list_items(self.text, "edge-baseline", "ports")
        app_ports = _extract_service_list_items(self.text, "app", "ports")
        self.assertEqual(edge_ports, ["127.0.0.1:8080:8080", "127.0.0.1:8443:8443"])
        self.assertEqual(app_ports, ["127.0.0.1:3001:3080"])

        for binding in edge_ports + app_ports:
            self.assertTrue(binding.startswith("127.0.0.1:"), binding)
            self.assertNotIn("0.0.0.0", binding)
            self.assertNotIn("[::]", binding)

        edge_vols = _extract_service_list_items(self.text, "edge-baseline", "volumes")
        self.assertEqual(
            edge_vols,
            [
                "./pki/out/edge.crt:/etc/nginx/pki/edge.crt:ro",
                "./pki/out/edge.key:/etc/nginx/pki/edge.key:ro",
            ],
        )
        self.assertEqual(_extract_service_list_items(self.text, "app", "volumes"), [])

        for forbidden in (
            "docker.sock",
            "ca.key",
            "id_ed25519",
            "network_mode",
            "privileged:",
            "./pki/out:/etc/nginx/pki",
        ):
            self.assertNotIn(forbidden, self.code_text, f"forbidden grant found: {forbidden}")

        # Same app build context and hardened runtime profile as compose.yaml.
        services = self.parsed.get("services")
        hardened = _parse_minimal_yaml_sections(self.hardened_text)
        hardened_services = hardened.get("services")
        self.assertIsInstance(services, dict)
        self.assertIsInstance(hardened_services, dict)
        self.assertEqual(
            services["app"]["build"]["context"],
            hardened_services["app"]["build"]["context"],
        )
        self.assertEqual(
            services["app"]["build"]["context"],
            "./app",
        )
        self.assertEqual(services["app"]["image"], "${APP_IMAGE:-aegis-baseline-app}")
        self.assertEqual(hardened_services["app"]["image"], "${APP_IMAGE:-aegis-app}")
        self.assertEqual(services["edge-baseline"]["depends_on"]["app"]["condition"], "service_healthy")
        self.assertIn("BASELINE", services["edge-baseline"]["healthcheck"]["test"])
        self.assertIn("http://127.0.0.1:8080/api/health", services["edge-baseline"]["healthcheck"]["test"])
        self.assertIn("http://127.0.0.1:3080/api/health", services["app"]["healthcheck"]["test"])
        self.assertEqual(services["edge-baseline"]["restart"], "no")
        self.assertEqual(services["app"]["restart"], "no")

    def test_r4_baseline_uses_dedicated_token_var(self) -> None:
        self.assertIn("${BASELINE_API_TOKEN:?", self.code_text)
        self.assertNotIn("${API_TOKEN", self.code_text)
        self.assertIn("${API_TOKEN:?", self.hardened_text)

        if shutil.which("docker") is None:
            self.skipTest("docker CLI not available")

        fake_hardened = "fake-hardened-token-for-unit-test-0001"
        fake_baseline = "fake-baseline-token-for-unit-test-0002"
        base_env = {k: v for k, v in os.environ.items() if k not in ("API_TOKEN", "BASELINE_API_TOKEN")}

        with tempfile.TemporaryDirectory() as tmp:
            empty_env = Path(tmp) / "empty.env"
            empty_env.write_text("", encoding="utf-8")

            only_hardened = subprocess.run(
                [
                    "docker",
                    "compose",
                    "--env-file",
                    str(empty_env),
                    "-p",
                    "aegis-baseline",
                    "-f",
                    str(BASELINE_COMPOSE),
                    "config",
                    "--format",
                    "json",
                ],
                env={**base_env, "API_TOKEN": fake_hardened},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if only_hardened.returncode != 0 and "unknown flag" in only_hardened.stderr.lower():
                self.skipTest("docker compose lacks expected flags")
            self.assertNotEqual(only_hardened.returncode, 0, "baseline must reject hardened-only API_TOKEN")
            self.assertIn("BASELINE_API_TOKEN", only_hardened.stderr)
            self.assertNotIn(fake_hardened, only_hardened.stdout + only_hardened.stderr)

            both_set = subprocess.run(
                [
                    "docker",
                    "compose",
                    "--env-file",
                    str(empty_env),
                    "-p",
                    "aegis-baseline",
                    "-f",
                    str(BASELINE_COMPOSE),
                    "config",
                    "--format",
                    "json",
                ],
                env={**base_env, "API_TOKEN": fake_hardened, "BASELINE_API_TOKEN": fake_baseline},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(both_set.returncode, 0, "baseline should render when BASELINE_API_TOKEN is provided")
            resolved = json.loads(both_set.stdout)
            app_token = resolved["services"]["app"]["environment"]["API_TOKEN"]
            self.assertEqual(app_token, fake_baseline)
            self.assertNotEqual(app_token, fake_hardened)


if __name__ == "__main__":
    unittest.main()
