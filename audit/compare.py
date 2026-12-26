#!/usr/bin/env python3
"""Deterministic baseline-vs-hardened report comparator.

Validates a same-run pair of P5 JSON reports against a SHA-256 run receipt
(`run.json`), enforces all 7 mandatory baseline failures and hardened coverage,
and writes `score.md` atomically only when the score delta meets >= 40 points.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import aegis_audit as p5  # noqa: E402

REQUIRED_BASELINE_FAIL_IDS = frozenset(
    {"HDR-01", "TLS-01", "TLS-02", "NET-02", "HTTP-01", "HTTP-04", "HDR-08"}
)
INFRA_ERROR_MARKERS = (
    "timeout",
    "timed out",
    "unreachable",
    "cannot confirm",
    "plain http probe failed",
    "https probe error",
    "connection_reset",
    "response_error",
    "check error:",
    "docker unavailable",
    "inconclusive",
    "os_error",
)
MIN_HSTS_MAX_AGE = 15_552_000
HDR_SUMMARY_RE = re.compile(r"^(\d+)/(\d+) responses failed:\s*(.+)$")
HDR_DUP_HSTS_RE = re.compile(r"duplicate Strict-Transport-Security headers \((\d+)\)")
HDR_LOW_HSTS_RE = re.compile(r"HSTS max-age=(\d+) < (\d+)")
HDR_SERVER_VAL_RE = re.compile(r"Server exposes version:\s*(\S+)")
SERVER_VERSION_RE = re.compile(r"(?:/|\s)v?\d+(?:\.\d+)*|\d+\.\d+")
HTTP_01_STATUS_RE = re.compile(r"^expected 308 redirect on plain HTTP, got (\d{3})\b")
HTTP_01_SCHEME_RE = re.compile(r"^redirect Location is not https:// \((.+)\)$")
HTTP_01_PORT_RE = re.compile(r"^308 redirect port mismatch: got (\d+), expected (\d+)\b")
HTTP_01_PATH_RE = re.compile(r"^308 redirect did not preserve path/query: got (\S+), expected (\S+)\b")
HTTP_04_PREFIX_RE = re.compile(r"^expected 405 for disallowed methods; got (.+)$")
HTTP_04_ENTRY_RE = re.compile(r"^(?:TRACE|PUT|DELETE) /\S+=(\d{3})$")
MANDATORY_BASELINE_EVIDENCE_PATTERNS: dict[str, re.Pattern[str]] = {
    "NET-02": re.compile(r"^app port 3001 is reachable on (?:localhost|127\.0\.0\.1|::1)\b"),
    "TLS-01": re.compile(r"^server accepted deprecated TLSv1\.0 \(TLSv1 \S+\)"),
    "TLS-02": re.compile(r"^server accepted deprecated TLSv1\.1 \(TLSv1\.1 \S+\)"),
}
MIN_SCORE_DELTA = 40
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CATALOG = {chk.id: chk for chk in p5.build_default_registry().ordered()}
CATALOG_ORDER = tuple(CATALOG.keys())


class InvalidPair(ValueError):
    """Fixed, sanitized diagnostic message safe to emit on stderr."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise InvalidPair(reason)


def _no_duplicate_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidPair("duplicate JSON key")
        obj[key] = value
    return obj


def load_json_strict(raw: bytes) -> object:
    try:
        text = raw.decode("utf-8")
        return json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except InvalidPair:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InvalidPair("invalid JSON") from exc


def _valid_hdr_counts(evidence: str) -> str | None:
    match = HDR_SUMMARY_RE.match(evidence)
    if not match:
        return None
    failed = int(match.group(1))
    total = int(match.group(2))
    if total < 1 or failed < 1 or failed > total:
        return None
    return match.group(3)


def _mandatory_evidence_ok(check_id: str, evidence: str) -> bool:
    if check_id in MANDATORY_BASELINE_EVIDENCE_PATTERNS:
        return bool(MANDATORY_BASELINE_EVIDENCE_PATTERNS[check_id].search(evidence))
    if check_id == "HDR-01":
        detail = _valid_hdr_counts(evidence)
        if detail is None:
            return False
        if any(
            token in detail
            for token in (
                "missing Strict-Transport-Security",
                "Strict-Transport-Security missing max-age",
                "Strict-Transport-Security has duplicate max-age directives",
                "invalid HSTS directive:",
            )
        ):
            return True
        dup = HDR_DUP_HSTS_RE.search(detail)
        if dup and int(dup.group(1)) >= 2:
            return True
        low = HDR_LOW_HSTS_RE.search(detail)
        return bool(low and int(low.group(2)) == MIN_HSTS_MAX_AGE and int(low.group(1)) < int(low.group(2)))
    if check_id == "HDR-08":
        detail = _valid_hdr_counts(evidence)
        if detail is None:
            return False
        srv = HDR_SERVER_VAL_RE.search(detail)
        return bool(srv and SERVER_VERSION_RE.search(srv.group(1)))
    if check_id == "HTTP-01":
        if evidence == "308 response missing Location header":
            return True
        st = HTTP_01_STATUS_RE.match(evidence)
        if st:
            code = int(st.group(1))
            return 100 <= code <= 599 and code != 308
        sch = HTTP_01_SCHEME_RE.match(evidence)
        if sch:
            loc = sch.group(1).strip().lower()
            return bool(loc) and not loc.startswith("https://")
        pm = HTTP_01_PORT_RE.match(evidence)
        if pm:
            return int(pm.group(1)) != int(pm.group(2))
        pa = HTTP_01_PATH_RE.match(evidence)
        if pa:
            return pa.group(1) != pa.group(2)
        return False
    if check_id == "HTTP-04":
        match = HTTP_04_PREFIX_RE.match(evidence)
        if not match:
            return False
        entries = [part.strip() for part in match.group(1).split(",") if part.strip()]
        if not entries:
            return False
        for entry in entries:
            em = HTTP_04_ENTRY_RE.match(entry)
            if not em:
                return False
            code = int(em.group(1))
            if not (100 <= code <= 599) or code in (405, 429):
                return False
        return True
    return False


def validate_mandatory_baseline_evidence(index: dict[str, p5.CheckResult]) -> None:
    """Reject infrastructure/timeout/client errors and contradictory values in baseline fails."""
    for check_id in sorted(REQUIRED_BASELINE_FAIL_IDS):
        result = index[check_id]
        _require(result.status == "fail", "required failures")
        evidence = result.evidence.strip()
        lower = evidence.lower()
        for marker in INFRA_ERROR_MARKERS:
            _require(marker not in lower, f"non-conclusive baseline evidence ({check_id})")
        _require(
            _mandatory_evidence_ok(check_id, evidence),
            f"non-conclusive baseline evidence ({check_id})",
        )


def validated_results(report: object, mode: str) -> dict[str, p5.CheckResult]:
    """Check schema, catalogue and recomputed summary before applying verdict gates."""
    _require(isinstance(report, dict), "schema")
    assert isinstance(report, dict)
    _require(
        set(report.keys()) == {"mode", "target", "tool", "generatedAt", "results", "summary"},
        "schema",
    )
    _require(report["mode"] == mode, "mode")
    _require(report["target"] in p5.ALLOWED_TARGETS, "target")
    _require(
        isinstance(report["tool"], dict)
        and report["tool"] == {"name": p5.TOOL_NAME, "version": p5.TOOL_VERSION},
        "tool",
    )
    generated_at = report["generatedAt"]
    _require(isinstance(generated_at, str), "timestamp")
    try:
        parsed_ts = datetime.strptime(generated_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise InvalidPair("timestamp") from exc
    _require(parsed_ts.strftime("%Y-%m-%dT%H:%M:%SZ") == generated_at, "timestamp")

    rows = report["results"]
    _require(isinstance(rows, list) and len(rows) == len(CATALOG), "count")
    assert isinstance(rows, list)

    index: dict[str, p5.CheckResult] = {}
    required_row_keys = {"id", "title", "severity", "category", "status", "evidence"}
    for row in rows:
        _require(
            isinstance(row, dict)
            and set(row.keys()) == required_row_keys
            and all(isinstance(v, str) for v in row.values()),
            "result schema",
        )
        assert isinstance(row, dict)
        check_id = row["id"]
        _require(check_id in CATALOG and check_id not in index, "ID")
        expected = CATALOG[check_id]
        _require(
            row["severity"] == expected.severity
            and row["category"] == expected.category
            and row["title"] == expected.title,
            "catalog",
        )
        _require(row["status"] in p5.VALID_STATUSES and bool(row["evidence"].strip()), "status/evidence")
        index[check_id] = p5.CheckResult(
            id=check_id,
            title=row["title"],
            category=row["category"],
            severity=row["severity"],
            status=row["status"],
            evidence=row["evidence"],
        )

    expected_summary = p5.compute_summary([index[k] for k in CATALOG_ORDER])
    actual_summary = report["summary"]
    _require(
        expected_summary["score"] is not None
        and isinstance(actual_summary, dict)
        and actual_summary == expected_summary
        and all(type(actual_summary[k]) is type(v) for k, v in expected_summary.items()),
        "summary",
    )

    return index


def validate_report(report: object, mode: str) -> dict[str, p5.CheckResult]:
    """Validate a report for use in a published evidence pair."""
    index = validated_results(report, mode)
    assert isinstance(report, dict)
    actual_summary = report["summary"]
    if mode == "baseline":
        _require(actual_summary["verdict"] == "FAIL", "baseline verdict")
        validate_mandatory_baseline_evidence(index)
    else:
        _require(actual_summary["verdict"] == "PASS", "hardened verdict")
        _require(
            not any(r.severity in ("critical", "high") and r.status == "skip" for r in index.values()),
            "incomplete critical/high coverage",
        )

    return index


def compare_reports(before: object, after: object) -> tuple[str, int]:
    """Validate a pair and return deterministic `(markdown, score_delta)`."""
    before_idx = validate_report(before, "baseline")
    after_idx = validate_report(after, "hardened")
    assert isinstance(before, dict) and isinstance(after, dict)

    _require(before["target"] == after["target"], "target mismatch")
    _require(before["generatedAt"] <= after["generatedAt"], "time order")

    before_score = before["summary"]["score"]
    after_score = after["summary"]["score"]
    assert isinstance(before_score, int) and isinstance(after_score, int)
    delta = after_score - before_score
    threshold_label = "MET" if delta >= MIN_SCORE_DELTA else "NOT MET"

    lines = [
        "# Aegis Baseline vs Hardened Score Report",
        "",
        f"- **Generated (UTC)**: `{after['generatedAt']}`",
        f"- **Target**: `{p5._md_escape(str(after['target']))}`",
        f"- **Tool**: `{p5.TOOL_NAME}` `{p5.TOOL_VERSION}`",
        f"- **Score**: **{before_score}** → **{after_score}** (**{delta:+d}** percentage points; threshold >= {MIN_SCORE_DELTA}: **{threshold_label}**)",
        "",
        "Weights: `critical=5`, `high=3`, `medium=2`, `low=1` (max 96; skips excluded from numerator and denominator; ties round half up).",
        "",
        "## Results by Category",
        "",
        "| Group | Before pass/total | Skip | After pass/total | Skip | Δ pass |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]

    for group in p5.CATEGORY_ORDER:
        keys = [k for k in CATALOG_ORDER if before_idx[k].category == group]
        left = [before_idx[k].status for k in keys]
        right = [after_idx[k].status for k in keys]
        b_pass = left.count("pass")
        a_pass = right.count("pass")
        lines.append(
            f"| {group} | {b_pass}/{len(keys)} | {left.count('skip')} | "
            f"{a_pass}/{len(keys)} | {right.count('skip')} | {a_pass - b_pass:+d} |"
        )

    lines.extend(["", "## Status Transitions", ""])
    transitions = (
        ("fail", "pass", "Improvements"),
        ("skip", "pass", "Coverage gained"),
        ("pass", "fail", "Regressions"),
        ("fail", "skip", "Unverified after"),
        ("pass", "skip", "Coverage lost"),
        ("skip", "fail", "New failures"),
    )
    for old_status, new_status, label in transitions:
        ids = [k for k in CATALOG_ORDER if (before_idx[k].status, after_idx[k].status) == (old_status, new_status)]
        joined = ", ".join(ids) if ids else "—"
        lines.append(f"- **{old_status} → {new_status}** ({label}): {joined}")

    return "\n".join(lines) + "\n", delta


def _load_verified_pair(run_dir: Path) -> tuple[object, object]:
    receipt_path = run_dir / "run.json"
    _require(receipt_path.is_file(), "missing receipt")
    receipt = load_json_strict(receipt_path.read_bytes())
    _require(isinstance(receipt, dict), "receipt schema")
    assert isinstance(receipt, dict)
    run_id = receipt.get("run_id")
    _require(isinstance(run_id, str) and bool(run_id.strip()), "run_id")
    kind = receipt.get("kind")
    if kind is not None:
        _require(kind == "evidence_pair", "standalone baseline receipt")
    for left_key, right_key, reason in (
        ("baseline_app_image", "hardened_app_image", "app image mismatch"),
        ("baseline_leaf_sha256", "hardened_leaf_sha256", "leaf mismatch"),
    ):
        if left_key in receipt or right_key in receipt:
            left_val = receipt.get(left_key)
            right_val = receipt.get(right_key)
            _require(
                isinstance(left_val, str) and bool(left_val.strip())
                and isinstance(right_val, str) and bool(right_val.strip())
                and left_val == right_val,
                reason,
            )

    reports: list[object] = []
    for name in ("before.json", "after.json"):
        expected_hash = receipt.get(name)
        _require(isinstance(expected_hash, str) and bool(SHA256_HEX_RE.match(expected_hash)), "receipt hash")
        file_path = run_dir / name
        _require(file_path.is_file(), "missing report")
        raw = file_path.read_bytes()
        _require(hashlib.sha256(raw).hexdigest() == expected_hash, "receipt mismatch")
        reports.append(load_json_strict(raw))

    return reports[0], reports[1]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compare.py",
        description="Compare same-run before/after Aegis audit JSON reports into score.md.",
    )
    parser.add_argument("run_dir", type=Path, help="Staging directory containing run.json, before.json, after.json.")
    parser.add_argument("--out", type=Path, default=None, help="Output Markdown path (default: <run_dir>/score.md).")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    run_dir: Path = args.run_dir
    out_path: Path = args.out if args.out is not None else (run_dir / "score.md")

    try:
        before, after = _load_verified_pair(run_dir)
        markdown, delta = compare_reports(before, after)
        if delta < MIN_SCORE_DELTA:
            print(
                f"Comparison rejected: score delta {delta:+d} is below required minimum {MIN_SCORE_DELTA}",
                file=sys.stderr,
            )
            return 1
        p5.atomic_write_text(out_path, markdown)
        return 0
    except InvalidPair as exc:
        print(f"Comparison stopped ({exc})", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("Comparison stopped (invalid data or I/O error)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
