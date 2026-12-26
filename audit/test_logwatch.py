"""Offline tests for the traffic report and the status helper."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import contextlib
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest

AUDIT_DIR = Path(__file__).resolve().parent
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import logwatch  # noqa: E402
import status_info  # noqa: E402

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


def line(minutes_ago: int = 0, **fields: object) -> str:
    row = {
        "time": (NOW - timedelta(minutes=minutes_ago)).isoformat(),
        "request_id": "r",
        "remote_addr": "172.18.0.1",
        "method": "GET",
        "uri": "/api/health",
        "status": 200,
        "user_agent": "curl/8.5",
    }
    row.update(fields)
    return json.dumps(row)


def sample_log() -> str:
    rows = [line(5) for _ in range(3)]
    rows += [line(4, status=429) for _ in range(2)]
    rows += [
        line(3, method="TRACE", status=405),
        line(3, method="POST", uri="/api/items", status=401),
        line(3, method="POST", uri="/api/items", status=413),
        line(2, uri="/.env", status=404, user_agent="sqlmap/1.8"),
        line(2, uri="/wp-login.php?x=1", status=404, remote_addr="10.0.0.9"),
        line(1, uri="/api/items?token=s3cret", status=200),
        line(90, status=502),
        "not json at all",
        "[1, 2]",
        "",
    ]
    return "\n".join(rows) + "\n"


class ParseTests(unittest.TestCase):
    def test_skips_lines_that_are_not_json_objects(self) -> None:
        parsed = logwatch.parse_log(sample_log())
        self.assertEqual(parsed.lines, 14)
        self.assertEqual(parsed.skipped, 2)
        self.assertEqual(len(parsed.rows), 12)

    def test_query_strings_are_dropped_from_paths(self) -> None:
        paths = {row.path for row in logwatch.parse_log(sample_log()).rows}
        self.assertIn("/api/items", paths)
        self.assertIn("/wp-login.php", paths)
        self.assertFalse(any("?" in p for p in paths))

    def test_since_leaves_out_older_and_untimed_lines(self) -> None:
        text = sample_log() + json.dumps({"uri": "/no-time", "status": 200}) + "\n"
        parsed = logwatch.parse_log(text, since=NOW - timedelta(minutes=30))
        self.assertEqual(len(parsed.rows), 11)
        self.assertEqual(parsed.filtered_out, 2)

    def test_parse_since_accepts_durations_and_iso_times(self) -> None:
        self.assertEqual(logwatch.parse_since("30m", NOW), NOW - timedelta(minutes=30))
        self.assertEqual(logwatch.parse_since("2h", NOW), NOW - timedelta(hours=2))
        self.assertEqual(logwatch.parse_since("1d", NOW), NOW - timedelta(days=1))
        self.assertEqual(logwatch.parse_since("2026-12-26T10:00:00Z", NOW), NOW - timedelta(hours=2))
        self.assertEqual(logwatch.parse_since("2026-12-26T10:00:00", NOW), NOW - timedelta(hours=2))
        with self.assertRaises(Exception):
            logwatch.parse_since("yesterday", NOW)

    def test_string_status_is_accepted_and_bool_is_not(self) -> None:
        rows = logwatch.parse_log(line(status="404") + "\n" + line(status=True)).rows
        self.assertEqual([r.status for r in rows], [404, None])


class RenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = logwatch.render(logwatch.parse_log(sample_log()), "test")

    def test_has_all_sections_and_the_privacy_note(self) -> None:
        for heading in (
            "## 1. Requests by hour (UTC)",
            "## 2. Status classes",
            "## 3. Controls firing",
            "## 4. Top clients, paths and user agents",
            "## 5. Scanner and bot fingerprints",
            "## 6. Methods",
        ):
            self.assertIn(heading, self.report)
        self.assertIn("> **Privacy**", self.report)
        self.assertEqual(self.report.count("**What this means**"), 6)

    def test_counts_each_control(self) -> None:
        for code, count in ((401, 1), (404, 2), (405, 1), (413, 1), (429, 2)):
            self.assertRegex(self.report, rf"\| {code} \| [^|]+ \| {count} \|")

    def test_status_classes(self) -> None:
        self.assertIn("| 2xx | 4 | 33.3% |", self.report)
        self.assertIn("| 4xx | 7 | 58.3% |", self.report)
        self.assertIn("| 5xx | 1 | 8.3% |", self.report)
        self.assertIn("1 server error(s)", self.report)

    def test_scanner_fingerprints(self) -> None:
        self.assertIn("scanner paths (`/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`, ...): **2**", self.report)
        self.assertIn("known scanner user agent (sqlmap, nikto, nmap, nuclei, ...): **1**", self.report)
        self.assertIn("TRACE", self.report)

    def test_secret_in_a_query_string_never_reaches_the_report(self) -> None:
        self.assertNotIn("s3cret", self.report)

    def test_output_is_deterministic_and_ties_sort_by_name(self) -> None:
        again = logwatch.render(logwatch.parse_log(sample_log()), "test")
        self.assertEqual(self.report, again)
        text = "\n".join([line(uri="/b"), line(uri="/a")])
        report = logwatch.render(logwatch.parse_log(text), "test")
        self.assertLess(report.index("`/a`"), report.index("`/b`"))

    def test_hostile_log_text_cannot_break_the_table(self) -> None:
        text = line(uri="/x|y`z", user_agent="evil\u0007|`ua`" + "A" * 200)
        report = logwatch.render(logwatch.parse_log(text), "test")
        self.assertIn("`/x\\|y'z`", report)
        self.assertIn("`evil?\\|'ua'", report)
        self.assertNotIn("A" * 100, report)

    def test_empty_log_still_renders(self) -> None:
        report = logwatch.render(logwatch.parse_log(""), "test")
        self.assertIn("no traffic in this window", report)
        self.assertIn("no control fired", report)


class MainTests(unittest.TestCase):
    def test_file_source_writes_the_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "access.log"
            log.write_text(sample_log(), encoding="utf-8")
            out = Path(tmp) / "out" / "traffic.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = logwatch.main(["--file", str(log), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertIn("429=2", buf.getvalue())
            self.assertIn("# Edge traffic report", out.read_text(encoding="utf-8"))

    def test_missing_file_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stderr(io.StringIO()):
                code = logwatch.main(["--file", str(Path(tmp) / "nope.log"), "--out", str(Path(tmp) / "t.md")])
            self.assertEqual(code, 2)


class StatusInfoTests(unittest.TestCase):
    def test_describe_cert(self) -> None:
        self.assertEqual(status_info.describe_cert(NOW + timedelta(days=100), NOW), "100 days left (expires 2027-04-05)")
        self.assertIn("rotate it with certs --force", status_info.describe_cert(NOW + timedelta(days=3), NOW))
        self.assertTrue(status_info.describe_cert(NOW - timedelta(days=1), NOW).startswith("EXPIRED"))

    def test_closed_port_is_reported_not_raised(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.assertIn("not reachable", status_info.cert_line("127.0.0.1", port, NOW))

    def test_audit_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "after.json"
            self.assertEqual(status_info.audit_line(report), "no report yet (run audit)")
            report.write_text("{oops", encoding="utf-8")
            self.assertIn("not a readable audit report", status_info.audit_line(report))
            report.write_text(json.dumps({
                "generatedAt": "2026-12-26T12:00:00Z",
                "summary": {"verdict": "FAIL", "score": 97},
                "results": [{"id": "HDR-01", "status": "fail"}, {"id": "TLS-01", "status": "pass"}],
            }), encoding="utf-8")
            self.assertEqual(status_info.audit_line(report), "FAIL 97/100 at 2026-12-26T12:00:00Z (failing: HDR-01)")


if __name__ == "__main__":
    unittest.main()
