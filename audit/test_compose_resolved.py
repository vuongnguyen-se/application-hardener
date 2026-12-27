"""The resolved Compose model keeps each service's isolation and hardening.

The text checks in test_tunnel_compose.py read the tunnel's shared anchor, so
a service-level override (read_only: false, an extra network or mount) would
still pass them. This test asks Docker Compose for the final model of
compose.yaml plus compose.tunnel.yaml with both tunnel profiles on, and checks
every service as it would run: networks, mounts, read-only root, capabilities,
no-new-privileges and published ports.

It needs the docker compose CLI (no daemon). Without it the test is skipped,
unless AEGIS_REQUIRE_COMPOSE=1 (set in CI) turns that into a failure. Variables
come from dummy values only: an empty env file replaces the local one, so a
real token never reaches the model.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ("compose.yaml", "compose.tunnel.yaml")
PROFILES = ("tunnel", "tunnel-quick")
# Every variable the two files read: any value from the caller's shell is replaced.
FILE_VARIABLES = (
    "API_TOKEN", "APP_IMAGE", "BASTION_SSH_PORT", "CF_TUNNEL_TOKEN",
    "EDGE_HTTP_PORT", "FAIL2BAN_BANACTION", "TRUST_PROXY",
)
DUMMY = {"API_TOKEN": "dummy-api-token", "CF_TUNNEL_TOKEN": "dummy-tunnel-token"}

NNP = "no-new-privileges:true"
TUNNEL_IP = "10.89.250.10"
CA_MOUNT = {("bind", "pki/out/ca.crt", "/etc/cloudflared/ca.crt", True)}
BASTION_CAPS = {
    "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID",
    "SYS_CHROOT", "KILL", "NET_ADMIN", "NET_RAW",
}

# What each service may have once Compose has merged everything.
EXPECTED = {
    "edge": {
        "networks": {"edge-net", "app-net"},
        "mounts": {
            ("bind", "pki/out/edge", "/etc/nginx/pki", True),
            ("volume", "edge-logs", "/var/log/nginx", False),
        },
        "read_only": True,
        "cap_add": set(),
        "ports": {8080, 8443},
    },
    "app": {
        "networks": {"app-net"},
        "mounts": set(),
        "read_only": True,
        "cap_add": set(),
        "ports": set(),
    },
    "bastion": {
        "networks": {"mgmt-net", "app-net"},
        "mounts": {
            ("bind", "pki/out/authorized_keys", "/opt/aegis/authorized_keys", True),
            ("volume", "bastion-hostkeys", "/etc/ssh/keys", False),
            ("volume", "bastion-logs", "/var/log", False),
        },
        # Not read-only: sshd writes runtime files and fail2ban its database.
        "read_only": False,
        "cap_add": BASTION_CAPS,
        "ports": {22},
    },
    "tunnel": {
        "networks": {"edge-net"},
        "mounts": CA_MOUNT,
        "read_only": True,
        "cap_add": set(),
        "ports": set(),
    },
    "tunnel-quick": {
        "networks": {"edge-net"},
        "mounts": CA_MOUNT,
        "read_only": True,
        "cap_add": set(),
        "ports": set(),
    },
}


def _compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "compose", "version"], capture_output=True, text=True, check=False
    )
    return probe.returncode == 0


def _resolved_model() -> dict:
    env = {
        key: value for key, value in os.environ.items()
        if key not in FILE_VARIABLES and not key.startswith("COMPOSE_")
    }
    env.update(DUMMY)
    with tempfile.TemporaryDirectory() as tmp:
        empty_env = Path(tmp) / "empty.env"
        empty_env.write_text("", encoding="utf-8")
        cmd = ["docker", "compose", "--env-file", str(empty_env)]
        for name in FILES:
            cmd += ["-f", name]
        for profile in PROFILES:
            cmd += ["--profile", profile]
        cmd += ["config", "--format", "json"]
        result = subprocess.run(
            cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False
        )
    if result.returncode != 0:
        raise AssertionError(f"docker compose config failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def _mount(entry: dict) -> tuple[str, str, str, bool]:
    source = entry.get("source", "")
    if entry.get("type") == "bind":
        source = Path(os.path.relpath(source, ROOT)).as_posix()
    return (entry.get("type", ""), source, entry.get("target", ""), bool(entry.get("read_only")))


@unittest.skipUnless(
    _compose_available() or os.environ.get("AEGIS_REQUIRE_COMPOSE") == "1",
    "docker compose CLI not found (CI sets AEGIS_REQUIRE_COMPOSE=1 and runs this)",
)
class ResolvedComposeTests(unittest.TestCase):
    services: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.services = _resolved_model()["services"]

    def test_exactly_the_expected_services(self) -> None:
        self.assertEqual(sorted(self.services), sorted(EXPECTED))

    def test_networks(self) -> None:
        for name, want in EXPECTED.items():
            self.assertEqual(set(self.services[name].get("networks") or {}), want["networks"], name)

    def test_tunnel_keeps_the_one_address_the_edge_trusts(self) -> None:
        for name in PROFILES:
            edge_net = self.services[name]["networks"]["edge-net"] or {}
            self.assertEqual(edge_net.get("ipv4_address"), TUNNEL_IP, name)

    def test_mounts(self) -> None:
        for name, want in EXPECTED.items():
            got = {_mount(entry) for entry in self.services[name].get("volumes") or []}
            self.assertEqual(got, want["mounts"], name)

    def test_read_only_root(self) -> None:
        for name, want in EXPECTED.items():
            self.assertEqual(bool(self.services[name].get("read_only")), want["read_only"], name)

    def test_capabilities(self) -> None:
        for name, want in EXPECTED.items():
            svc = self.services[name]
            self.assertEqual(svc.get("cap_drop"), ["ALL"], name)
            self.assertEqual(set(svc.get("cap_add") or []), want["cap_add"], name)

    def test_no_new_privileges(self) -> None:
        for name in EXPECTED:
            self.assertIn(NNP, self.services[name].get("security_opt") or [], name)

    def test_published_ports_are_loopback_only(self) -> None:
        for name, want in EXPECTED.items():
            ports = self.services[name].get("ports") or []
            self.assertEqual({int(p["target"]) for p in ports}, want["ports"], name)
            for port in ports:
                self.assertEqual(port.get("host_ip"), "127.0.0.1", f"{name} {port.get('target')}")


if __name__ == "__main__":
    unittest.main()
