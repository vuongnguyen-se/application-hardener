"""Fail unless an audit report is PASS with all 34 checks passing (no fails, no skips).

Used by CI (smoke) and CD (release) after `aegis_audit.py --no-fail`, which always
writes the report first so it can be uploaded even when this gate fails.
    python3 scripts/audit-verdict-gate.py [reports/after.json]
"""

import json
import sys

EXPECTED_CHECKS = 34

path = sys.argv[1] if len(sys.argv) > 1 else "reports/after.json"
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)
summary = report["summary"]
ids = {check["id"] for check in report["results"]}
not_passing = [check["id"] for check in report["results"] if check["status"] != "pass"]
if len(ids) != EXPECTED_CHECKS:
    sys.exit(f"Expected {EXPECTED_CHECKS} distinct audit checks, found {len(ids)}")
print(f"verdict={summary['verdict']} score={summary['score']} not passing={not_passing or 'none'}")
sys.exit(0 if summary["verdict"] == "PASS" and not not_passing else 1)
