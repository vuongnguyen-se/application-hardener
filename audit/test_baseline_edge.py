"""Unit tests for the deliberately insecure edge-baseline fixture (P6-01.3)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
EDGE_BASE = REPO_ROOT / "edge-baseline"


class EdgeBaselineFixtureTests(unittest.TestCase):
    def test_required_files_and_no_dot_env_tracked_fixture(self) -> None:
        expected = {
            ".dockerignore",
            "Dockerfile",
            "nginx.conf",
            "site/index.html",
            "site/env.fixture",
        }
        actual = {
            p.relative_to(EDGE_BASE).as_posix()
            for p in EDGE_BASE.rglob("*")
            if p.is_file()
        }
        self.assertEqual(actual, expected)
        self.assertFalse((EDGE_BASE / "site" / ".env").exists())

    def test_dockerignore_uses_explicit_allowlist(self) -> None:
        lines = [
            line.strip()
            for line in (EDGE_BASE / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertEqual(
            lines,
            [
                "*",
                "!Dockerfile",
                "!nginx.conf",
                "!site/",
                "site/**",
                "!site/index.html",
                "!site/env.fixture",
            ],
        )

    def test_dockerfile_runs_stock_root_nginx_and_replaces_log_symlinks(self) -> None:
        text = (EDGE_BASE / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM nginx:1.27-alpine", text)
        self.assertNotRegex(text, re.compile(r"(?m)^USER\s+(?!root\b)\S+"))
        self.assertIn("rm -f /var/log/nginx/access.log /var/log/nginx/error.log", text)
        self.assertIn("touch /var/log/nginx/access.log /var/log/nginx/error.log", text)
        self.assertIn("COPY site/env.fixture /srv/.env", text)
        self.assertIn("COPY site/index.html /srv/index.html", text)

    def test_env_fixture_has_only_synthetic_values(self) -> None:
        text = (EDGE_BASE / "site" / "env.fixture").read_text(encoding="utf-8")
        self.assertIn("AEGIS_BASELINE_FIXTURE=true", text)
        self.assertNotIn("API_TOKEN", text)
        self.assertNotRegex(text, re.compile(r"\b[0-9a-fA-F]{32,}\b"))

    def test_index_html_has_baseline_marker(self) -> None:
        text = (EDGE_BASE / "site" / "index.html").read_text(encoding="utf-8")
        self.assertIn("BASELINE", text)
        self.assertIn("LAB-ONLY", text)

    def test_nginx_conf_disables_controls_with_audit_id_comments(self) -> None:
        conf = (EDGE_BASE / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("server_tokens on;", conf)
        self.assertIn("autoindex on;", conf)
        self.assertIn("ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;", conf)
        self.assertIn("ssl_ciphers DEFAULT:@SECLEVEL=0;", conf)
        self.assertNotIn("add_header", conf)
        self.assertNotIn("return 308", conf)
        self.assertNotRegex(conf, re.compile(r"(?m)^\s*limit_req\b"))
        self.assertNotRegex(conf, re.compile(r"(?m)^\s*limit_conn\b"))
        self.assertNotRegex(conf, re.compile(r"(?m)^\s*log_format\s+aegis_json\b"))
        self.assertNotIn("$http_authorization", conf)
        self.assertIn("error_page 405 = @allow_trace;", conf)

        for audit_id in ("HDR-01", "HDR-08", "TLS-01", "TLS-02", "HTTP-01", "HTTP-02", "HTTP-04", "HTTP-08", "LOG-01"):
            self.assertIn(audit_id, conf, f"missing audit ID comment {audit_id}")

    def test_r3_buildkit_context_excludes_unexpected_files(self) -> None:
        if shutil.which("docker") is None:
            self.skipTest("docker CLI not available")
        with tempfile.TemporaryDirectory() as tmp:
            ctx_dir = Path(tmp) / "ctx"
            out_dir = Path(tmp) / "out"
            shutil.copytree(EDGE_BASE, ctx_dir)
            (ctx_dir / "extra.txt").write_text("must-not-enter", encoding="utf-8")
            (ctx_dir / "site" / "sentinel.txt").write_text("must-not-enter", encoding="utf-8")
            nested = ctx_dir / "site" / "nested"
            nested.mkdir()
            (nested / "secret.txt").write_text("must-not-enter", encoding="utf-8")
            (ctx_dir / "Dockerfile").write_text("FROM scratch\nCOPY . /\n", encoding="utf-8")
            proc = subprocess.run(
                ["docker", "build", "--output", f"type=local,dest={out_dir}", str(ctx_dir)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            stderr_lower = proc.stderr.lower()
            if proc.returncode != 0 and any(
                marker in stderr_lower
                for marker in (
                    "cannot connect to the docker daemon",
                    "failed to connect to the docker api",
                    "is the docker daemon running",
                )
            ):
                self.skipTest("docker daemon not available")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            exported = {p.relative_to(out_dir).as_posix() for p in out_dir.rglob("*") if p.is_file()}
            self.assertEqual(exported, {"Dockerfile", "nginx.conf", "site/index.html", "site/env.fixture"})


if __name__ == "__main__":
    unittest.main()
