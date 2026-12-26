#!/usr/bin/env python3
"""Summarize the edge JSON access log into reports/traffic.md (stdlib only).

The log is read from the running edge container (`docker exec aegis-edge cat
/var/log/nginx/access.log`) or from a file with --file. Only aggregate counts
are written: query strings are dropped before paths are counted, so a token or
id carried in a URL never reaches the report.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

DEFAULT_CONTAINER = "aegis-edge"
DEFAULT_LOG_PATH = "/var/log/nginx/access.log"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "reports" / "traffic.md"
TOP_N = 10
UA_MAX = 80

# The same paths the edge answers with 404 (edge/conf.d/aegis.conf).
DOTFILE_RE = re.compile(r"/\.")
SCANNER_PATH_RE = re.compile(r"wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php", re.IGNORECASE)
# User agents of common scanners. The edge does not block on these; they are
# counted so an operator can see who is probing.
SCANNER_UA_RE = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|wpscan|feroxbuster|ffuf",
    re.IGNORECASE,
)

CONTROLS = (
    (401, "API token missing or wrong (app)"),
    (404, "Not found, including dotfile and scanner paths (edge)"),
    (405, "Method not allowed: only GET, HEAD, POST (edge)"),
    (413, "Body too large: 1 MiB at the edge, 4 KiB at the app"),
    (429, "Rate limit: 30 requests a minute per IP, burst 10 (edge)"),
)

SINCE_RE = re.compile(r"^(\d+)([mhd])$")


@dataclass
class Row:
    time: datetime | None
    remote_addr: str
    method: str
    path: str
    status: int | None
    user_agent: str


@dataclass
class Parsed:
    rows: list[Row] = field(default_factory=list)
    lines: int = 0
    skipped: int = 0
    filtered_out: int = 0


def parse_since(value: str, now: datetime) -> datetime:
    """'30m', '2h', '1d', or an ISO 8601 time; naive times are UTC."""
    match = SINCE_RE.match(value.strip())
    if match:
        amount, unit = int(match.group(1)), match.group(2)
        delta = {"m": timedelta(minutes=amount), "h": timedelta(hours=amount), "d": timedelta(days=amount)}[unit]
        return now - delta
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"--since: use 30m, 2h, 1d or an ISO 8601 time, not {value!r}") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_status(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def parse_log(text: str, since: datetime | None = None) -> Parsed:
    parsed = Parsed()
    for line in text.splitlines():
        if not line.strip():
            continue
        parsed.lines += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            parsed.skipped += 1
            continue
        if not isinstance(obj, dict):
            parsed.skipped += 1
            continue
        moment = _parse_time(obj.get("time"))
        if since is not None and (moment is None or moment < since):
            parsed.filtered_out += 1
            continue
        uri = str(obj.get("uri") or "")
        parsed.rows.append(
            Row(
                time=moment,
                remote_addr=str(obj.get("remote_addr") or "-"),
                method=str(obj.get("method") or "-"),
                path=uri.split("?", 1)[0] or "-",
                status=_parse_status(obj.get("status")),
                user_agent=str(obj.get("user_agent") or "-"),
            )
        )
    return parsed


def is_scanner_path(path: str) -> bool:
    return bool(DOTFILE_RE.search(path) or SCANNER_PATH_RE.search(path))


def cell(value: str, limit: int | None = None) -> str:
    """Make untrusted log text safe inside a Markdown table code span."""
    text = "".join(ch if ch.isprintable() else "?" for ch in value)
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    text = text.replace("`", "'").replace("|", "\\|")
    return f"`{text}`"


def _top(counter: Counter[str], n: int = TOP_N) -> list[tuple[str, int]]:
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:n]


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "0.0%"


def _table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return out


def render(parsed: Parsed, source: str, since: datetime | None = None) -> str:
    rows = parsed.rows
    total = len(rows)
    times = sorted(r.time for r in rows if r.time is not None)
    statuses = Counter(r.status for r in rows if r.status is not None)
    out: list[str] = ["# Edge traffic report", ""]

    out += [
        f"- **Source**: {source}",
        f"- **Log lines read**: {parsed.lines} ({parsed.skipped} not JSON, skipped)",
        f"- **Requests counted**: {total}",
    ]
    if since is not None:
        out.append(f"- **Since**: `{since.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%SZ}` ({parsed.filtered_out} older lines left out)")
    if times:
        out.append(f"- **Time range (UTC)**: `{times[0]:%Y-%m-%dT%H:%M:%SZ}` to `{times[-1]:%Y-%m-%dT%H:%M:%SZ}`")
    out += [
        "",
        "> **Privacy**: this report holds counts only. Query strings are removed before paths are",
        "> counted, so a token or id in a URL never appears here. The edge does not log request",
        "> bodies, cookies or headers other than User-Agent. Client IPs and user agents appear in",
        "> the top-10 tables because they are what an operator acts on; in the lab they are local",
        "> Docker addresses. Do not commit a report made from real users' traffic.",
        "",
    ]

    # 1. Volume by hour
    out += ["## 1. Requests by hour (UTC)", ""]
    by_hour = Counter(r.time.strftime("%Y-%m-%d %H:00") for r in rows if r.time is not None)
    if by_hour:
        out += _table(("Hour", "Requests"), [(hour, str(n)) for hour, n in sorted(by_hour.items())])
    else:
        out.append("No timestamped requests.")
    busiest = max(by_hour.items(), key=lambda item: (item[1], item[0]))[0] if by_hour else None
    out += ["", f"**What this means**: {'the busiest hour was ' + busiest + '; a sudden jump against the usual level is the first sign of a scan or a flood.' if busiest else 'no traffic in this window.'}", ""]

    # 2. Status classes
    out += ["## 2. Status classes", ""]
    classes = Counter(f"{s // 100}xx" for s in statuses.elements() if 100 <= s < 600)
    out += _table(
        ("Class", "Requests", "Share"),
        [(c, str(classes.get(c, 0)), _pct(classes.get(c, 0), total)) for c in ("2xx", "3xx", "4xx", "5xx")],
    )
    if classes.get("5xx", 0):
        meaning = f"{classes['5xx']} server error(s): check `logs app` and `logs edge` first."
    elif classes.get("4xx", 0):
        meaning = "4xx answers are the edge and app refusing requests; section 3 shows which control refused them."
    else:
        meaning = "no refusals and no server errors."
    out += ["", f"**What this means**: {meaning}", ""]

    # 3. Controls firing
    out += ["## 3. Controls firing", ""]
    out += _table(("Status", "Control", "Count"), [(str(code), label, str(statuses.get(code, 0))) for code, label in CONTROLS])
    fired = [str(code) for code, _ in CONTROLS if statuses.get(code, 0)]
    meaning = (
        "each count is a request the hardening stopped; " + ", ".join(fired) + " fired in this window."
        if fired
        else "no control fired: either the traffic was clean or nothing reached the edge."
    )
    out += ["", f"**What this means**: {meaning}", ""]

    # 4. Top talkers
    out += ["## 4. Top clients, paths and user agents", ""]
    ips = Counter(r.remote_addr for r in rows)
    paths = Counter(r.path for r in rows)
    agents = Counter(r.user_agent for r in rows)
    out += ["### Client IPs", ""]
    out += _table(("Client IP", "Requests", "Share"), [(cell(k), str(n), _pct(n, total)) for k, n in _top(ips)]) if ips else ["None."]
    out += ["", "### Paths (query string removed)", ""]
    out += _table(("Path", "Requests"), [(cell(k, UA_MAX), str(n)) for k, n in _top(paths)]) if paths else ["None."]
    out += ["", "### User agents", ""]
    out += _table(("User agent", "Requests"), [(cell(k, UA_MAX), str(n)) for k, n in _top(agents)]) if agents else ["None."]
    if ips:
        top_ip, top_n = _top(ips, 1)[0]
        meaning = f"the top client sent {_pct(top_n, total)} of requests; one address far ahead of the rest is the one to rate-limit or ban."
    else:
        meaning = "no clients in this window."
    out += ["", f"**What this means**: {meaning}", ""]

    # 5. Scanner fingerprints
    out += ["## 5. Scanner and bot fingerprints", ""]
    path_hits = Counter(r.path for r in rows if is_scanner_path(r.path))
    ua_hits = Counter(r.user_agent for r in rows if SCANNER_UA_RE.search(r.user_agent))
    out += [
        f"- Requests for dotfiles or scanner paths (`/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`, ...): **{sum(path_hits.values())}**",
        f"- Requests with a known scanner user agent (sqlmap, nikto, nmap, nuclei, ...): **{sum(ua_hits.values())}**",
        "",
    ]
    if path_hits:
        out += _table(("Probed path", "Requests"), [(cell(k, UA_MAX), str(n)) for k, n in _top(path_hits)])
        out.append("")
    if ua_hits:
        out += _table(("Scanner user agent", "Requests"), [(cell(k, UA_MAX), str(n)) for k, n in _top(ua_hits)])
        out.append("")
    if path_hits or ua_hits:
        meaning = "something is looking for software or files this server does not have; the edge answered 404, so the probe learned nothing."
    else:
        meaning = "no probing seen in this window."
    out += [f"**What this means**: {meaning}", ""]

    # 6. Methods
    out += ["## 6. Methods", ""]
    methods = Counter(r.method for r in rows)
    out += _table(("Method", "Requests"), [(cell(k, 16), str(n)) for k, n in _top(methods)]) if methods else ["None."]
    odd = sorted(m for m in methods if m not in ("GET", "HEAD", "POST"))
    meaning = (
        "methods outside GET, HEAD and POST (" + ", ".join(odd) + ") were sent; the edge answers them with 405."
        if odd
        else "only the allowed methods were used."
    )
    out += ["", f"**What this means**: {meaning}", ""]
    return "\n".join(out)


def read_from_docker(container: str, log_path: str) -> str:
    try:
        res = subprocess.run(
            ["docker", "exec", container, "cat", log_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("docker CLI not found in PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"docker exec timed out reading {log_path}") from exc
    if res.returncode != 0:
        detail = res.stderr.strip().splitlines()[-1] if res.stderr.strip() else f"exit {res.returncode}"
        raise RuntimeError(f"cannot read {log_path} from {container}: {detail} (is the stack up?)")
    return res.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize the edge access log into a Markdown traffic report.")
    parser.add_argument("--file", type=Path, help="read this log file instead of the running edge container")
    parser.add_argument("--container", default=DEFAULT_CONTAINER, help=f"edge container (default {DEFAULT_CONTAINER})")
    parser.add_argument("--since", help="only count requests newer than this: 30m, 2h, 1d or an ISO 8601 time")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="report path (default reports/traffic.md)")
    args = parser.parse_args(argv)

    since = None
    if args.since:
        try:
            since = parse_since(args.since, datetime.now(timezone.utc))
        except argparse.ArgumentTypeError as exc:
            parser.error(str(exc))

    try:
        if args.file is not None:
            text = args.file.read_text(encoding="utf-8", errors="replace")
            source = f"file `{args.file.name}`"
        else:
            text = read_from_docker(args.container, DEFAULT_LOG_PATH)
            source = f"`{args.container}:{DEFAULT_LOG_PATH}`"
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    parsed = parse_log(text, since)
    report = render(parsed, source, since)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report + "\n", encoding="utf-8", newline="\n")
    statuses = Counter(r.status for r in parsed.rows)
    print(
        f"traffic: {len(parsed.rows)} requests, {parsed.skipped} skipped lines; "
        f"401={statuses.get(401, 0)} 405={statuses.get(405, 0)} 413={statuses.get(413, 0)} 429={statuses.get(429, 0)}; "
        f"wrote {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
