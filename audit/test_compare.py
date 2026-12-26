"""Unit and negative tests for audit/compare.py (P6-05.2, P6-06.2, P6-07.1..P6-07.2)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "audit"
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import aegis_audit as p5  # noqa: E402
import compare  # noqa: E402


MANDATORY_EVIDENCE = {
    "NET-02": "app port 3001 is reachable on localhost (synthetic baseline)",
    "TLS-01": "server accepted deprecated TLSv1.0 (TLSv1 ECDHE-ECDSA-AES256-SHA)",
    "TLS-02": "server accepted deprecated TLSv1.1 (TLSv1.1 ECDHE-ECDSA-AES256-SHA)",
    "HDR-01": "1/1 responses failed: /api/health (200): missing Strict-Transport-Security",
    "HDR-08": "1/1 responses failed: /api/health (200): Server exposes version: nginx/1.27.5",
    "HTTP-01": "expected 308 redirect on plain HTTP, got 404",
    "HTTP-04": "expected 405 for disallowed methods; got TRACE /api/health=200",
}


def _make_report(
    mode: str,
    lost: int = 38,
    changes: dict[str, str] | None = None,
    *,
    generated_at: str = "2026-12-23T00:00:00Z",
    evidence: str = "synthetic | FAKE_TOKEN",
    evidence_overrides: dict[str, str] | None = None,
) -> dict[str, object]:
    # Seven mandatory fails cost 23 (NET-02=5 + 6*3=18).
    # Add NET-01(5)+TLS-03(5)+HDR-03(2)+HDR-04(2) = +14 (total 37 -> score 61, delta 39).
    # Add HDR-06(1) = +1 (total 38 -> score 60, delta 40).
    failed = set(compare.REQUIRED_BASELINE_FAIL_IDS) | {"NET-01", "TLS-03", "HDR-03", "HDR-04"}
    if lost == 38:
        failed.add("HDR-06")
    overrides = changes or {}
    ev_overrides = evidence_overrides or {}
    rows = []
    for check_id, chk in compare.CATALOG.items():
        default_status = "fail" if mode == "baseline" and check_id in failed else "pass"
        row_ev = ev_overrides.get(
            check_id,
            MANDATORY_EVIDENCE[check_id] if (mode == "baseline" and check_id in MANDATORY_EVIDENCE) else evidence,
        )
        rows.append(
            p5.CheckResult(
                check_id,
                chk.title,
                chk.category,
                chk.severity,
                overrides.get(check_id, default_status),
                row_ev,
            )
        )
    return p5.build_report(p5.AuditConfig(mode=mode), rows, generated_at)


class CompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.out = self.root / "score.md"
        self.out.write_text("previous-good", encoding="utf-8")
        self.before = _make_report("baseline", lost=38)
        self.after = _make_report("hardened", generated_at="2026-12-23T00:01:00Z")

    def _stage(self, *, tamper_receipt: bool = False) -> None:
        receipt: dict[str, str] = {"run_id": "run-001"}
        for name, report in (("before.json", self.before), ("after.json", self.after)):
            data = json.dumps(report, indent=2).encode("utf-8")
            (self.root / name).write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            receipt[name] = ("0" * 64) if (tamper_receipt and name == "after.json") else digest
        (self.root / "run.json").write_text(json.dumps(receipt), encoding="utf-8")

    def _run_cli(self, expected_code: int) -> str:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = compare.main([str(self.root)])
        self.assertEqual(rc, expected_code, buf.getvalue())
        self.assertNotIn("FAKE_TOKEN", buf.getvalue())
        if expected_code != 0:
            self.assertEqual(self.out.read_text(encoding="utf-8"), "previous-good")
        else:
            self.assertNotIn("FAKE_TOKEN", self.out.read_text(encoding="utf-8"))
        return buf.getvalue()

    def test_threshold_boundary_39_fails_and_40_passes(self) -> None:
        for lost, expected_delta, expected_rc in ((37, 39, 1), (38, 40, 0)):
            with self.subTest(lost=lost):
                self.before = _make_report("baseline", lost=lost)
                _, delta = compare.compare_reports(self.before, self.after)
                self.assertEqual(delta, expected_delta)
                self._stage()
                self._run_cli(expected_rc)

    def test_rejects_bad_files_receipt_mismatch_and_duplicate_keys(self) -> None:
        self._stage()
        (self.root / "after.json").unlink()
        self._run_cli(2)

        (self.root / "after.json").write_bytes(b"corrupt FAKE_TOKEN")
        self._run_cli(2)

        self._stage(tamper_receipt=True)
        self._run_cli(2)

        # Duplicate JSON key must be rejected.
        dup_path = self.root / "after.json"
        dup_raw = b'{"mode":"hardened","mode":"baseline"}'
        dup_path.write_bytes(dup_raw)
        receipt = json.loads((self.root / "run.json").read_text(encoding="utf-8"))
        receipt["after.json"] = hashlib.sha256(dup_raw).hexdigest()
        (self.root / "run.json").write_text(json.dumps(receipt), encoding="utf-8")
        self._run_cli(2)

    def test_rejects_invalid_pairs_and_swapped_modes(self) -> None:
        mutations = [
            lambda r: r["results"].pop(),  # type: ignore[union-attr]
            lambda r: r["results"].__setitem__(1, r["results"][0]),  # type: ignore[index]
            lambda r: r["results"][0].update(id="EXTRA-99"),  # type: ignore[index]
            lambda r: r["results"][0].update(status="unknown"),  # type: ignore[index]
            lambda r: r["results"][0].update(severity="low"),  # type: ignore[index]
            lambda r: r["results"][0].update(evidence="   "),  # type: ignore[index]
            lambda r: r["summary"].update(score=99),  # type: ignore[union-attr]
            lambda r: r["summary"].update(score=True),  # type: ignore[union-attr]
            lambda r: r.update(mode="baseline"),
            lambda r: r.update(target="::1"),
            lambda r: r["tool"].update(version="FAKE_TOKEN"),  # type: ignore[union-attr]
            lambda r: r.update(generatedAt="2026-12-22T23:59:59Z"),
        ]
        for idx, mutate in enumerate(mutations):
            with self.subTest(idx=idx):
                self.after = _make_report("hardened", generated_at="2026-12-23T00:01:00Z")
                mutate(self.after)
                self._stage()
                self._run_cli(2)

        with self.assertRaisesRegex(compare.InvalidPair, "mode"):
            compare.compare_reports(_make_report("hardened"), _make_report("baseline"))

    def test_rejects_missing_pass_or_skip_for_all_7_mandatory_baseline_ids(self) -> None:
        for req_id in sorted(compare.REQUIRED_BASELINE_FAIL_IDS):
            for bad_status in ("pass", "skip"):
                with self.subTest(id=req_id, status=bad_status):
                    bad_before = _make_report("baseline", changes={req_id: bad_status})
                    with self.assertRaisesRegex(compare.InvalidPair, "required failures"):
                        compare.compare_reports(bad_before, self.after)

    def test_r10_rejects_infra_or_timeout_evidence_for_each_mandatory_id(self) -> None:
        bad_evidences = (
            "connection timeout",
            "plain HTTP probe failed: TimeoutError",
            "cannot confirm: TLS 1.2/1.3 endpoint unreachable",
            "check error: RuntimeError",
            "expected 405 for disallowed methods; got TRACE /api/health:TimeoutError",
            "docker unavailable",
        )
        for req_id in sorted(compare.REQUIRED_BASELINE_FAIL_IDS):
            for bad_ev in bad_evidences:
                with self.subTest(id=req_id, evidence=bad_ev):
                    bad_before = _make_report("baseline", evidence_overrides={req_id: bad_ev})
                    with self.assertRaisesRegex(compare.InvalidPair, "non-conclusive baseline evidence"):
                        compare.compare_reports(bad_before, self.after)

        # Positive control: all 7 realistic protocol failures pass validation.
        _, delta = compare.compare_reports(_make_report("baseline"), self.after)
        self.assertEqual(delta, 40)

    def test_r10_rejects_contradictory_semantic_values_in_mandatory_evidence(self) -> None:
        contradictory = (
            ("HTTP-04", "expected 405 for disallowed methods; got TRACE /api/health=405"),
            ("HTTP-04", "expected 405 for disallowed methods; got TRACE /api/health=200, PUT /api/items=405"),
            ("HTTP-04", "expected 405 for disallowed methods; got TRACE /api/health=429"),
            ("HTTP-01", "expected 308 redirect on plain HTTP, got 308"),
            ("HTTP-01", "308 redirect port mismatch: got 8443, expected 8443 (https://localhost:8443/)"),
            ("HTTP-01", "308 redirect did not preserve path/query: got /a?x=1, expected /a?x=1"),
            ("HTTP-01", "redirect Location is not https:// (https://localhost:8443/)"),
            ("HDR-01", "0/0 responses failed: missing Strict-Transport-Security"),
            ("HDR-01", "2/1 responses failed: missing Strict-Transport-Security"),
            ("HDR-01", "1/1 responses failed: HSTS max-age=31536000 < 15552000"),
            ("HDR-01", "1/1 responses failed: duplicate Strict-Transport-Security headers (1)"),
            ("HDR-08", "0/1 responses failed: Server exposes version: nginx/1.27.5"),
            ("HDR-08", "1/1 responses failed: Server exposes version: nginx"),
            ("TLS-01", "server accepted deprecated TLSv1.0 (TLSv1)"),
            ("TLS-02", "server accepted deprecated TLSv1.1 (TLSv1.1)"),
        )
        for req_id, bad_ev in contradictory:
            with self.subTest(id=req_id, evidence=bad_ev):
                bad_before = _make_report("baseline", evidence_overrides={req_id: bad_ev})
                with self.assertRaisesRegex(compare.InvalidPair, "non-conclusive baseline evidence"):
                    compare.compare_reports(bad_before, self.after)

        valid_variants = (
            ("HTTP-01", "308 redirect port mismatch: got 443, expected 8443 (https://localhost/)"),
            ("HTTP-01", "308 redirect did not preserve path/query: got /, expected /aegis-redirect-check?x=1"),
            ("HTTP-01", "redirect Location is not https:// (http://localhost:8080/)"),
            ("HTTP-01", "308 response missing Location header"),
            ("HDR-01", "2/4 responses failed: /a (200): HSTS max-age=60 < 15552000"),
            ("HDR-01", "1/2 responses failed: /a (200): duplicate Strict-Transport-Security headers (2)"),
            ("HTTP-04", "expected 405 for disallowed methods; got TRACE /api/health=200, PUT /api/items=404"),
        )
        for req_id, ok_ev in valid_variants:
            with self.subTest(valid_id=req_id, evidence=ok_ev):
                ok_before = _make_report("baseline", evidence_overrides={req_id: ok_ev})
                _, delta = compare.compare_reports(ok_before, self.after)
                self.assertEqual(delta, 40)

    def test_rejects_hardened_critical_skip_high_skip_high_fail_and_all_skip(self) -> None:
        for bad_changes in (
            {"NET-01": "skip"},  # critical skip
            {"TLS-01": "skip"},  # high skip
            {"TLS-01": "fail"},  # high fail
            dict.fromkeys(compare.CATALOG, "skip"),  # all skip
        ):
            with self.subTest(changes=list(bad_changes.keys())[:2]):
                with self.assertRaises(compare.InvalidPair):
                    compare.compare_reports(self.before, _make_report("hardened", changes=bad_changes))

    def test_medium_fail_allowed_and_transitions_order_invariant_and_deterministic(self) -> None:
        before = _make_report("baseline", changes={"LOG-03": "skip"})
        after = _make_report("hardened", changes={"HDR-05": "fail"}, generated_at="2026-12-23T00:01:00Z")
        md1, delta1 = compare.compare_reports(before, after)

        before_rev = dict(before)
        before_rev["results"] = list(reversed(before["results"]))  # type: ignore[arg-type]
        after_rev = dict(after)
        after_rev["results"] = list(reversed(after["results"]))  # type: ignore[arg-type]
        md2, delta2 = compare.compare_reports(before_rev, after_rev)

        self.assertEqual((md1, delta1), (md2, delta2))
        self.assertIn("**fail → pass** (Improvements): NET-01", md1)
        self.assertIn("**skip → pass** (Coverage gained): LOG-03", md1)
        self.assertIn("**pass → fail** (Regressions): HDR-05", md1)
        self.assertNotIn("FAKE_TOKEN", md1)

        # Two runs with different timestamps differ strictly on the Generated line.
        later = _make_report("hardened", changes={"HDR-05": "fail"}, generated_at="2026-12-23T01:02:03Z")
        md3, delta3 = compare.compare_reports(before, later)
        self.assertEqual(delta1, delta3)
        diff_lines = [(a, b) for a, b in zip(md1.splitlines(), md3.splitlines()) if a != b]
        self.assertEqual(len(diff_lines), 1)
        self.assertIn("Generated (UTC)", diff_lines[0][0])

    def test_r14_rejects_standalone_receipt_and_mismatched_parity_metadata(self) -> None:
        self._stage()
        receipt = json.loads((self.root / "run.json").read_text(encoding="utf-8"))
        for bad_patch, expected_err in (
            ({"kind": "baseline_only"}, "standalone baseline receipt"),
            ({"baseline_app_image": "sha256:a", "hardened_app_image": "sha256:b"}, "app image mismatch"),
            ({"baseline_leaf_sha256": "a" * 64, "hardened_leaf_sha256": "b" * 64}, "leaf mismatch"),
        ):
            with self.subTest(patch=bad_patch):
                patched = {**receipt, **bad_patch}
                (self.root / "run.json").write_text(json.dumps(patched), encoding="utf-8")
                msg = self._run_cli(2)
                self.assertIn(expected_err, msg)


if __name__ == "__main__":
    unittest.main()
