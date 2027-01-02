"""compose.release.yaml changes where the images come from and nothing else.

The resolved model of compose.yaml plus compose.release.yaml must equal the model
of compose.yaml alone once the image references are set aside, so running the
published images can never drop a hardening setting. It needs the docker compose
CLI (no daemon); AEGIS_REQUIRE_COMPOSE=1 (set in CI) turns a skip into a failure.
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
REGISTRY = "ghcr.io/vuongnguyen-se"
SERVICES = ("edge", "app", "bastion")
# Every variable the two files read: any value from the caller's shell is replaced.
FILE_VARIABLES = (
    "AEGIS_VERSION", "API_TOKEN", "APP_IMAGE", "BASTION_SSH_PORT",
    "EDGE_HTTP_PORT", "FAIL2BAN_BANACTION", "TRUST_PROXY",
)


def _compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "compose", "version"], capture_output=True, text=True, check=False
    )
    return probe.returncode == 0


def _model(*files: str, version: str | None = None) -> dict:
    env = {
        key: value for key, value in os.environ.items()
        if key not in FILE_VARIABLES and not key.startswith("COMPOSE_")
    }
    env["API_TOKEN"] = "dummy-api-token"
    if version is not None:
        env["AEGIS_VERSION"] = version
    with tempfile.TemporaryDirectory() as tmp:
        empty_env = Path(tmp) / "empty.env"
        empty_env.write_text("", encoding="utf-8")
        cmd = ["docker", "compose", "--env-file", str(empty_env)]
        for name in files:
            cmd += ["-f", name]
        cmd += ["config", "--format", "json"]
        result = subprocess.run(
            cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False
        )
    if result.returncode != 0:
        raise AssertionError(f"docker compose config failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def _without_images(model: dict) -> dict:
    services = {}
    for name, service in model["services"].items():
        services[name] = {key: value for key, value in service.items() if key != "image"}
    return {**model, "services": services}


@unittest.skipUnless(
    _compose_available() or os.environ.get("AEGIS_REQUIRE_COMPOSE") == "1",
    "docker compose CLI not found (CI sets AEGIS_REQUIRE_COMPOSE=1 and runs this)",
)
class ReleaseComposeTests(unittest.TestCase):
    def test_only_the_images_change(self) -> None:
        built = _model("compose.yaml")
        released = _model("compose.yaml", "compose.release.yaml")
        self.assertEqual(_without_images(released), _without_images(built))

    def test_images_come_from_the_registry_at_the_chosen_version(self) -> None:
        services = _model("compose.yaml", "compose.release.yaml", version="v9.9.9")["services"]
        for name in SERVICES:
            self.assertEqual(services[name]["image"], f"{REGISTRY}/aegis-{name}:v9.9.9")

    def test_version_defaults_to_latest(self) -> None:
        services = _model("compose.yaml", "compose.release.yaml")["services"]
        for name in SERVICES:
            self.assertEqual(services[name]["image"], f"{REGISTRY}/aegis-{name}:latest")


if __name__ == "__main__":
    unittest.main()
