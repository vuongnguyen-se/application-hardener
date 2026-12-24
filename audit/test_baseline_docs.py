"""Unit tests for Phase 6 Sprint A documentation (P6-01.1 and P6-01.2)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "audit"
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import aegis_audit  # noqa: E402

BASELINE_DOC = REPO_ROOT / "docs" / "BASELINE.md"
MANDATORY_BASELINE_FAIL_IDS = frozenset(
    {"NET-02", "TLS-01", "TLS-02", "HDR-01", "HDR-08", "HTTP-01", "HTTP-04"}
)


def _parse_matrix_rows(markdown_text: str) -> list[list[str]]:
    in_section = False
    rows: list[list[str]] = []
    for raw_line in markdown_text.splitlines():
        line = raw_line.strip()
        if line.startswith("## 2. 34-ID Comparison Matrix"):
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if not in_section or not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells or cells[0] in ("ID", "---"):
            continue
        rows.append(cells)
    return rows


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
        self.assertIn("BASELINE_API_TOKEN", self.text)
        self.assertIn("issues/10#issuecomment-7990215640", self.text)
        self.assertNotIn("Pending Dev A sign-off on P5 items #4 and #12", self.text)
        self.assertIn("34/34", self.text)
        self.assertIn("0b043cc", self.text)

    def test_p6_08_1_runbook_covers_commands_exit_codes_and_recovery(self) -> None:
        for marker in (
            "## 3. Clean-Checkout Preparation",
            "## 4. Commands, Side Effects, and Exit Codes",
            "## 5. Teardown Proof and Recovery",
            "## 6. Offline Verification",
            "aegis.ps1 baseline",
            "aegis.ps1 evidence",
            "make baseline",
            "make evidence",
            "audit/compare.py",
            ".aegis-evidence.lock",
            "Do not populate `README.md` with hand-written numbers",
        ):
            self.assertIn(marker, self.text, f"missing runbook section/marker: {marker}")
        self.assertNotIn("Sprint B–E not yet implemented", self.text)
        self.assertNotIn("placeholder `audit:baseline` exiting `2`.", self.text)
        self.assertIn("baseline_only", self.text)
        self.assertIn("evidence_pair", self.text)
        self.assertIn("COMPOSE_PROJECT_NAME", self.text)

    def test_p6_01_2_matrix_matches_p5_catalogue_and_mandatory_ids(self) -> None:
        registry = aegis_audit.build_default_registry()
        expected_checks = {chk.id: chk for chk in registry.ordered()}

        self.assertIn("Design expectation only — NOT measured data", self.text)
        rows = _parse_matrix_rows(self.text)
        self.assertEqual(len(rows), 34)

        seen_ids: list[str] = []
        total_weight = 0
        mandatory_ids: set[str] = set()
        for row in rows:
            self.assertEqual(len(row), 7, f"unexpected column count in row: {row}")
            check_id, category, severity, cfg, before_exp, after_exp, skip_note = row
            seen_ids.append(check_id)
            self.assertIn(check_id, expected_checks)
            chk = expected_checks[check_id]
            self.assertEqual(category, chk.category, check_id)
            self.assertEqual(severity, chk.severity, check_id)
            self.assertTrue(cfg and before_exp and after_exp and skip_note, check_id)
            total_weight += aegis_audit.SEVERITY_WEIGHTS[severity]
            if "**mandatory**" in before_exp.lower():
                mandatory_ids.add(check_id)
                self.assertIn("none for baseline sign-off", skip_note.lower(), check_id)

        self.assertEqual(len(set(seen_ids)), 34)
        self.assertEqual(seen_ids, [chk.id for chk in registry.ordered()])
        self.assertEqual(total_weight, 96)
        self.assertEqual(mandatory_ids, MANDATORY_BASELINE_FAIL_IDS)

        for non_mandatory_skip in ("ISO-01", "LOG-03"):
            match = next(r for r in rows if r[0] == non_mandatory_skip)
            self.assertIn("skip", match[4].lower())


if __name__ == "__main__":
    unittest.main()
