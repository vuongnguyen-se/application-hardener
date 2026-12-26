#!/usr/bin/env python3
"""Print the edge certificate's days left and the last audit verdict (stdlib only).

Used by `aegis.ps1 status` and `make status`. The certificate is read from the
live HTTPS listener, so the answer is about the certificate the edge serves,
not a file on disk that may not be loaded yet.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import ssl
import sys

AUDIT_DIR = Path(__file__).resolve().parent
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from checks_tls import MIN_VALIDITY_DAYS, parse_leaf_cert_info  # noqa: E402

DEFAULT_REPORT = AUDIT_DIR.parent / "reports" / "after.json"


def fetch_leaf_der(host: str, port: int, timeout: float = 5.0) -> bytes:
    # Not verified on purpose: this reads the dates of whatever certificate is
    # served, including an expired or wrongly signed one. TLS-05 verifies trust.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("server sent no certificate")
    return der


def describe_cert(not_after: datetime, now: datetime) -> str:
    days = (not_after - now).days
    expires = f"expires {not_after:%Y-%m-%d}"
    if now >= not_after:
        return f"EXPIRED ({expires}): rotate it with certs --force"
    if days < MIN_VALIDITY_DAYS:
        return f"{days} days left, rotate it with certs --force ({expires})"
    return f"{days} days left ({expires})"


def cert_line(host: str, port: int, now: datetime) -> str:
    try:
        info = parse_leaf_cert_info(fetch_leaf_der(host, port))
    except (OSError, ssl.SSLError) as exc:
        return f"not reachable on {host}:{port} ({type(exc).__name__})"
    except ValueError as exc:
        return f"unreadable certificate ({exc})"
    return describe_cert(info["not_after"], now)


def audit_line(report: Path) -> str:
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        summary = data["summary"]
        verdict, score = summary["verdict"], summary["score"]
    except FileNotFoundError:
        return "no report yet (run audit)"
    except (OSError, ValueError, KeyError, TypeError):
        return f"{report.name} is not a readable audit report"
    failing = [r.get("id", "?") for r in data.get("results", []) if isinstance(r, dict) and r.get("status") == "fail"]
    line = f"{verdict} {score}/100 at {data.get('generatedAt', 'unknown time')}"
    if failing:
        line += " (failing: " + ", ".join(failing) + ")"
    return line


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Edge certificate days left and last audit verdict.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    print(f"edge certificate   : {cert_line(args.host, args.port, now)}")
    print(f"last audit         : {audit_line(args.report)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
