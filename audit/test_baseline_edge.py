"""Unit tests for the deliberately insecure edge-baseline fixture (P6-01.3)."""

from __future__ import annotations

from pathlib import Path
import re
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
        self.assertEqual(lines[0], "*")
        self.assertIn("!Dockerfile", lines)
        self.assertIn("!nginx.conf", lines)
        self.assertIn("!site/index.html", lines)
        self.assertIn("!site/env.fixture", lines)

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


if __name__ == "__main__":
    unittest.main()
