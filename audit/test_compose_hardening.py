"""compose.yaml keeps its container hardening.

Trivy does not read Compose files, so nothing else fails the build when a
service loses its read-only root, its dropped capabilities, or gains a
host-level grant. Text checks only (stdlib, no PyYAML, no Docker).
"""

from __future__ import annotations

import unittest

from test_baseline_compose import (
    HARDENED_COMPOSE,
    _extract_service_list_items,
    _parse_minimal_yaml_sections,
)

# sshd needs CHOWN..SYS_CHROOT and KILL; fail2ban needs NET_ADMIN and NET_RAW.
BASTION_CAPS = [
    "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID",
    "SYS_CHROOT", "KILL", "NET_ADMIN", "NET_RAW",
]
SERVICES = ("edge", "app", "bastion")


class ComposeHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = HARDENED_COMPOSE.read_text(encoding="utf-8")
        self.code_lines = [
            line.split("#", 1)[0] for line in self.text.splitlines()
        ]
        services = _parse_minimal_yaml_sections(self.text).get("services")
        self.assertIsInstance(services, dict)
        self.services: dict = services  # type: ignore[assignment]

    def items(self, service: str, field: str) -> list[str]:
        return _extract_service_list_items(self.text, service, field)

    def test_exactly_the_three_contract_services(self) -> None:
        self.assertEqual(sorted(self.services), sorted(SERVICES))

    def test_edge_and_app_have_read_only_root(self) -> None:
        for svc in ("edge", "app"):
            self.assertEqual(self.services[svc].get("read_only"), "true", svc)

    def test_every_service_drops_all_capabilities(self) -> None:
        for svc in SERVICES:
            self.assertEqual(self.items(svc, "cap_drop"), ["ALL"], svc)

    def test_only_the_bastion_adds_capabilities_and_only_the_documented_ones(self) -> None:
        self.assertEqual(self.items("edge", "cap_add"), [])
        self.assertEqual(self.items("app", "cap_add"), [])
        self.assertEqual(self.items("bastion", "cap_add"), BASTION_CAPS)

    def test_every_service_sets_no_new_privileges_and_limits(self) -> None:
        for svc in SERVICES:
            self.assertIn("no-new-privileges:true", self.items(svc, "security_opt"), svc)
            self.assertIn("mem_limit", self.services[svc], svc)
            self.assertIn("pids_limit", self.services[svc], svc)

    def test_published_ports_are_loopback_only_and_app_has_none(self) -> None:
        self.assertEqual(self.items("app", "ports"), [])
        for svc in ("edge", "bastion"):
            ports = self.items(svc, "ports")
            self.assertTrue(ports, svc)
            for binding in ports:
                self.assertTrue(binding.startswith("127.0.0.1:"), binding)

    def test_no_host_level_grants(self) -> None:
        code = "\n".join(self.code_lines)
        for forbidden in (
            "privileged:",
            "network_mode:",
            "pid:",
            "ipc:",
            "userns_mode:",
            "devices:",
            "docker.sock",
        ):
            self.assertNotIn(forbidden, code, f"forbidden grant found: {forbidden}")


if __name__ == "__main__":
    unittest.main()
