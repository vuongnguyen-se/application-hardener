"""The optional Cloudflare Tunnel cannot widen what the stack exposes.

compose.tunnel.yaml adds cloudflared to the aegis project. These text checks
(stdlib only, no Docker) hold the properties the tunnel's safety rests on:
it publishes no port, sits on edge-net only (never app-net or mgmt-net, so it
reaches the edge and nothing else), keeps the same container hardening, mounts
only the public CA certificate, and has the one fixed address that the edge
trusts for CF-Connecting-IP. The edge must trust exactly that address, not a
range, or any peer could set its own client address and dodge the rate limits.
"""

from __future__ import annotations

import ipaddress
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TUNNEL_COMPOSE = ROOT / "compose.tunnel.yaml"
HARDENED_COMPOSE = ROOT / "compose.yaml"
NGINX_CONF = ROOT / "edge" / "nginx.conf"
TUNNEL_SERVICES = ("tunnel", "tunnel-quick")


def _code(path: Path) -> str:
    """File text with comments removed."""
    return "\n".join(line.split("#", 1)[0].rstrip() for line in path.read_text(encoding="utf-8").splitlines())


def _block(text: str, header: str, indent: int) -> str:
    """Lines under `header:` until the next key at the same or lower indent."""
    lines = text.splitlines()
    pad = " " * indent
    for i, line in enumerate(lines):
        if line == f"{pad}{header}:" or line.startswith(f"{pad}{header}: &"):
            out = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                out.append(nxt)
            return "\n".join(out)
    raise AssertionError(f"{header}: not found at indent {indent}")


class TunnelComposeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _code(TUNNEL_COMPOSE)
        self.anchor = _block(self.text, "x-tunnel", 0)
        services = _block(self.text, "services", 0)
        self.services = {name: _block(services, name, 2) for name in TUNNEL_SERVICES}
        match = re.search(r"ipv4_address:\s*([0-9.]+)", self.anchor)
        self.assertIsNotNone(match, "the tunnel needs a fixed ipv4_address")
        self.tunnel_ip = ipaddress.ip_address(match.group(1))  # type: ignore[union-attr]

    def test_both_services_use_the_shared_definition(self) -> None:
        for name, body in self.services.items():
            self.assertIn("<<: *tunnel", body, name)
            self.assertRegex(body, r"profiles:\s*\[" + re.escape(name) + r"\]", name)

    def test_no_published_ports(self) -> None:
        self.assertNotIn("ports:", self.text)

    def test_on_edge_net_only(self) -> None:
        networks = _block(self.anchor, "networks", 2)
        names = re.findall(r"^    ([a-z-]+):", networks, re.M)
        self.assertEqual(names, ["edge-net"])
        for body in self.services.values():
            self.assertNotIn("networks:", body)
            self.assertNotIn("app-net", body)
            self.assertNotIn("mgmt-net", body)

    def test_container_hardening(self) -> None:
        self.assertRegex(self.anchor, r"read_only:\s*true")
        self.assertRegex(self.anchor, r"cap_drop:\s*\n\s*-\s*ALL")
        self.assertIn("no-new-privileges:true", self.anchor)
        self.assertRegex(self.anchor, r"mem_limit:\s*\d+m")
        self.assertRegex(self.anchor, r"pids_limit:\s*\d+")
        for key in ("privileged", "cap_add", "network_mode", "pid:", "docker.sock", "user: root", 'user: "0'):
            self.assertNotIn(key, self.text, key)

    def test_image_pinned_to_a_release(self) -> None:
        self.assertRegex(self.anchor, re.compile(r"image:\s*cloudflare/cloudflared:\d{4}\.\d+\.\d+\s*$", re.M))

    def test_mounts_only_the_public_ca_certificate(self) -> None:
        volumes = re.findall(r"^\s*-\s*(\S+:\S+)", _block(self.anchor, "volumes", 2), re.M)
        self.assertEqual(volumes, ["./pki/out/ca.crt:/etc/cloudflared/ca.crt:ro"])

    def test_forwards_to_the_edge_over_tls_with_verification(self) -> None:
        self.assertIn("https://edge:8443", self.services["tunnel-quick"])
        for body in self.services.values():
            self.assertIn("--origin-ca-pool", body)
            self.assertNotIn("no-tls-verify", body)

    def test_token_is_never_inline(self) -> None:
        self.assertRegex(self.services["tunnel"], r"TUNNEL_TOKEN:\s*\$\{CF_TUNNEL_TOKEN:-\}")

    def test_address_is_reserved_on_edge_net(self) -> None:
        net = _block(_code(HARDENED_COMPOSE), "edge-net", 2)
        subnet = ipaddress.ip_network(re.search(r"subnet:\s*(\S+)", net).group(1))  # type: ignore[union-attr]
        pool = ipaddress.ip_network(re.search(r"ip_range:\s*(\S+)", net).group(1))  # type: ignore[union-attr]
        self.assertIn(self.tunnel_ip, subnet)
        self.assertNotIn(self.tunnel_ip, pool, "dynamic addresses must never reach the tunnel's")
        self.assertTrue(pool.subnet_of(subnet))

    def test_edge_trusts_exactly_the_tunnel_address(self) -> None:
        conf = _code(NGINX_CONF)
        trusted = re.findall(r"^\s*set_real_ip_from\s+(\S+);", conf, re.M)
        self.assertEqual(trusted, [str(self.tunnel_ip)])
        self.assertRegex(conf, re.compile(r"^\s*real_ip_header\s+CF-Connecting-IP;", re.M))
        self.assertNotRegex(conf, r"real_ip_recursive\s+on")


if __name__ == "__main__":
    unittest.main()
