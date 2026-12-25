"""Edge JSON access log and bastion fail2ban checks (LOG-01..LOG-03)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

FAILED_RE = re.compile(r"Currently failed:\s*(\d+)", re.IGNORECASE)
BANNED_RE = re.compile(r"Currently banned:\s*(\d+)", re.IGNORECASE)


def load_edge_log(ctx: AuditContext, refresh: bool = False) -> tuple[str | None, str | None]:
    if not refresh and (ctx.edge_log_text is not None or ctx.edge_log_error is not None):
        return ctx.edge_log_text, ctx.edge_log_error

    ctx.edge_log_text = None
    ctx.edge_log_error = None
    container = ctx.config.edge_container
    state, _ = ctx.inspect_container(container)
    if state in ("unavailable", "timeout", "missing", "stopped", "duplicate"):
        ctx.edge_log_error = f"container {container} {state}"
        return None, ctx.edge_log_error

    exec_target = ctx.resolved_container(container)
    res = ctx.run_docker(["exec", exec_target, "cat", ctx.config.log_path])
    if res.error == "docker_missing":
        ctx.edge_log_error = "docker CLI unavailable"
    elif res.error == "timeout":
        ctx.edge_log_error = f"docker exec timed out reading {ctx.config.log_path}"
    elif res.returncode != 0:
        ctx.edge_log_error = f"unable to read {ctx.config.log_path} (exit {res.returncode})"
    else:
        ctx.edge_log_text = res.stdout
    return ctx.edge_log_text, ctx.edge_log_error


def _parse_req_ids(text: str) -> tuple[list[str], int, int, set[str]]:
    lines = [line for line in text.splitlines() if line.strip()]
    bad_lines = 0
    rows_with_req_id = 0
    seen_req_ids: set[str] = set()
    for line in lines:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad_lines += 1
            continue
        if not isinstance(obj, dict):
            bad_lines += 1
            continue
        req_id = obj.get("request_id")
        if isinstance(req_id, str) and req_id.strip():
            rows_with_req_id += 1
            seen_req_ids.add(req_id.strip())
    return lines, bad_lines, rows_with_req_id, seen_req_ids


def check_log_01(ctx: AuditContext) -> tuple[str, str]:
    text, err = load_edge_log(ctx, refresh=True)
    if err is not None or text is None:
        return "skip", err or "edge access log unavailable"

    lines, bad_lines, rows_with_req_id, seen_req_ids = _parse_req_ids(text)
    if not lines:
        return "fail", "edge access log is empty (0 lines)"
    if bad_lines > 0:
        return "fail", f"{bad_lines}/{len(lines)} access log line(s) failed JSON parsing"
    if rows_with_req_id == 0:
        return "fail", f"{len(lines)} JSON line(s) parsed, but none contain request_id"
    if not ctx.request_ids:
        return (
            "skip",
            f"{rows_with_req_id}/{len(lines)} JSON line(s) have request_id, but no current request_id captured to correlate",
        )

    matched = [rid for rid in ctx.request_ids if rid in seen_req_ids]
    if not matched:
        return (
            "fail",
            f"{rows_with_req_id}/{len(lines)} JSON line(s) have request_id, but none match current run",
        )
    return (
        "pass",
        f"{len(lines)} JSON line(s) parsed; {len(matched)} current request_id(s) correlated",
    )


def check_log_02(ctx: AuditContext) -> tuple[str, str]:
    if not ctx.config.token:
        return "skip", "API_TOKEN not set; cannot verify token absence in logs"

    text, err = load_edge_log(ctx)
    if err is not None or text is None:
        return "skip", err or "edge access log unavailable"

    lines, _, _, seen_req_ids = _parse_req_ids(text)
    if not lines:
        return "skip", "edge access log is empty; insufficient evidence"

    # Always report a detected token leak even if the authenticated POST control failed or is missing.
    if ctx.config.token in text:
        return "fail", f"API_TOKEN literal detected in edge access log ({len(lines)} lines scanned; redacted)"

    if not ctx.auth_request_id:
        return "skip", "no successful authenticated POST (201 with X-Request-ID) in this run; insufficient evidence"

    if ctx.auth_request_id not in seen_req_ids:
        return (
            "fail",
            f"API_TOKEN absent from {len(lines)} inspected edge log line(s); "
            "authenticated POST request_id not found in edge access log (check log flush delay and retry)",
        )
    return "pass", f"API_TOKEN absent from {len(lines)} inspected edge log line(s); auth POST request_id matched"


def check_log_03(ctx: AuditContext) -> tuple[str, str]:
    container = ctx.config.bastion_container
    if not container:
        return "skip", "bastion omitted in baseline mode"
    state, _ = ctx.inspect_container(container)
    if state in ("unavailable", "timeout", "missing", "stopped", "duplicate"):
        return "skip", f"container {container} {state}"

    exec_target = ctx.resolved_container(container)
    res = ctx.run_docker(["exec", exec_target, "fail2ban-client", "status", "sshd"])
    if res.error == "docker_missing":
        return "skip", "docker CLI unavailable"
    if res.error == "timeout":
        return "skip", f"docker exec timed out for {container}"
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip() or f"exit {res.returncode}"
        return "fail", f"fail2ban sshd jail unavailable: {detail}"

    out = res.stdout
    if "status for the jail: sshd" not in out.lower():
        return "fail", "fail2ban-client output did not confirm active sshd jail"

    failed_m = FAILED_RE.search(out)
    banned_m = BANNED_RE.search(out)
    failed_n = failed_m.group(1) if failed_m else "?"
    banned_n = banned_m.group(1) if banned_m else "?"
    return "pass", f"sshd jail active (currently failed: {failed_n}, currently banned: {banned_n})"


def register(registry: CheckRegistry) -> None:
    registry.check(
        "LOG-01",
        "Edge access log parses as JSON with request_id",
        "LOG",
        "medium",
        remediation="Configure JSON access_log with request_id in edge/nginx.conf.",
    )(check_log_01)
    registry.check(
        "LOG-02",
        "Edge access log does not contain API_TOKEN",
        "LOG",
        "high",
        remediation="Do not log Authorization headers or query secrets in Nginx log_format.",
    )(check_log_02)
    registry.check(
        "LOG-03",
        "Bastion fail2ban sshd jail is active",
        "LOG",
        "medium",
        remediation="Verify bastion entrypoint starts fail2ban and check jail.local sshd configuration.",
    )(check_log_03)
