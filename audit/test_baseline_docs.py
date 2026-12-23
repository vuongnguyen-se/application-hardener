"""Unit tests for Phase 6 Sprint A documentation (P6-01.1 and P6-01.2)."""

from __future__ import annotations

from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DOC = REPO_ROOT / "docs" / "BASELINE.md"


class BaselineInputsDocTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = BASELINE_DOC.read_text(encoding="utf-8")

    def test_lab_only_warning_is_present(self) -> None:
        self.assertIn("DO NOT DEPLOY", self.text)
        self.assertIn("127.0.0.1", self.text)
        self.assertIn("synthetic", self.text.lower())

    def test_p6_01_1_records_shas_components_and_blockers(self) -> None:
        for sha in ("5936def", "2ed948b", "8082cb0", "7e2322e", "6a626a3", "0050741", "0b043cc", "edc498d", "a771cd1"):
            self.assertIn(sha, self.text, f"missing SHA {sha}")

        for ref in ("P2-09", "P4-05", "P5-07", "dev-b/feat/p06-baseline-evidence"):
            self.assertIn(ref, self.text, f"missing reference {ref}")

        for component in ("`app`", "`edge`", "`bastion`", "`audit`", "`certs`", "`keys`"):
            self.assertIn(component, self.text, f"missing component {component}")

        for sync_file in ("Makefile", "aegis.ps1", "audit/checks_http.py", "audit/test_audit.py", "docs/AUDIT.md"):
            self.assertIn(sync_file, self.text, f"missing sync file {sync_file}")

        self.assertIn("BLOCKED", self.text)
        self.assertIn("pki/out/", self.text)
        self.assertIn(".env", self.text)


if __name__ == "__main__":
    unittest.main()
