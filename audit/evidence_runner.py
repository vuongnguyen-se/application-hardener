#!/usr/bin/env python3
"""Sequential Phase 6 runner for `baseline` and `evidence` workflows.

Python standard library only. Coordinates:
1. Strict preflight checks (lock, Docker, Compose, regular-file PKI, ports, leftovers).
2. Disposable `BASELINE_API_TOKEN` generation (never logged or persisted).
3. Isolated `aegis-baseline` startup, bounded readiness (`baseline_health`), leaf check,
   and P5 `--mode baseline` audit (`before.json`/`before.md`).
4. Guaranteed `finally` teardown and verification (zero containers/networks + port 3001 closed).
5. Hardened restore (for standalone `baseline` only if originally running) or full hardened
   startup + P5 `--mode hardened` audit + `compare.py` + atomic publish of all 5 artifacts.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Callable

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import aegis_audit as p5  # noqa: E402
import baseline_health as bh  # noqa: E402
import checks_net  # noqa: E402
import compare  # noqa: E402

BASELINE_PROJECT = bh.BASELINE_PROJECT
HARDENED_PROJECT = "aegis"
BASELINE_APP_PORT = 3001
HARDENED_APP_INTERNAL_PORT = 3080
FIXED_HTTPS_PORT = 8443
TCP_PROBE_TIMEOUT_SECONDS = p5.AuditConfig().connect_timeout
LOCK_FILENAME = ".aegis-evidence.lock"
PEM_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s+(.*?)\s+-----END CERTIFICATE-----", re.S)


@dataclass(frozen=True)
class RunnerConfig:
    repo_root: Path
    reports_dir: Path | None = None
    ready_timeout_seconds: float = 90.0
    poll_interval_seconds: float = 1.0
    command_timeout_seconds: float = 180.0
    audit_timeout_seconds: float = 180.0
    port_release_timeout_seconds: float = 20.0
    python_exe: str = sys.executable

    @property
    def effective_reports_dir(self) -> Path:
        return self.reports_dir if self.reports_dir is not None else (self.repo_root / "reports")


@dataclass
class RunnerDeps:
    run_cmd: Callable[[list[str], dict[str, str], float], bh.ExecResult] = field(default=None)  # type: ignore[assignment]
    tcp_probe: Callable[[str, int, float], tuple[bool, str]] = checks_net.default_tcp_probe
    leaf_fingerprint: Callable[[str, int, float], tuple[str | None, str | None]] = field(default=None)  # type: ignore[assignment]
    wait_baseline: Callable[..., bh.ReadinessResult] = bh.wait_for_baseline_ready
    monotonic: Callable[[], float] = time.monotonic
    sleeper: Callable[[float], None] = time.sleep
    token_factory: Callable[[], str] = lambda: secrets.token_hex(32)

    def __post_init__(self) -> None:
        if self.run_cmd is None:
            self.run_cmd = default_run_cmd
        if self.leaf_fingerprint is None:
            self.leaf_fingerprint = default_leaf_fingerprint


def default_run_cmd(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
    try:
        proc = subprocess.run(
            args,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return bh.ExecResult(127, "", "", error="missing_command")
    except subprocess.TimeoutExpired:
        return bh.ExecResult(124, "", "", error="timeout")
    except OSError as exc:
        return bh.ExecResult(1, "", type(exc).__name__, error="os_error")
    return bh.ExecResult(proc.returncode, proc.stdout, proc.stderr)


def default_leaf_fingerprint(host: str, port: int, timeout: float) -> tuple[str | None, str | None]:
    """Read served leaf DER SHA-256 fingerprint (metadata-only, never used for TLS trust)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                der = tls.getpeercert(binary_form=True)
                if not der:
                    return None, "empty leaf certificate"
                return hashlib.sha256(der).hexdigest(), None
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        return None, f"leaf probe failed ({type(exc).__name__})"


def pem_cert_sha256(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    match = PEM_BLOCK_RE.search(text)
    if not match:
        raise ValueError("invalid PEM certificate")
    der = base64.b64decode("".join(match.group(1).split()), validate=True)
    return hashlib.sha256(der).hexdigest()


def _sanitize(text: str, secrets_to_hide: list[str]) -> str:
    cleaned = str(text)
    for secret in secrets_to_hide:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return p5.sanitize_evidence(cleaned, max_len=400)


def _read_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, raw_val = line.partition("=")
        key = key.strip()
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values


def _valid_token(token: str) -> bool:
    return (
        len(token) >= 32
        and not any(ch.isspace() for ch in token)
        and token != "change-me-to-a-32-char-hex-token"
    )


def _list_project_resources(
    deps: RunnerDeps,
    env: dict[str, str],
    project: str,
    timeout: float,
) -> tuple[list[str], list[str], str | None]:
    ps = deps.run_cmd(
        ["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Names}}"],
        env,
        timeout,
    )
    if ps.error is not None or ps.returncode != 0:
        return [], [], f"docker ps failed ({ps.error or f'exit {ps.returncode}'})"
    net = deps.run_cmd(
        ["docker", "network", "ls", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Name}}"],
        env,
        timeout,
    )
    if net.error is not None or net.returncode != 0:
        return [], [], f"docker network ls failed ({net.error or f'exit {net.returncode}'})"
    containers = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    networks = [line.strip() for line in net.stdout.splitlines() if line.strip()]
    return containers, networks, None


def _inspect_project_services(
    deps: RunnerDeps,
    env: dict[str, str],
    project: str,
    timeout: float,
    *,
    deadline: float | None = None,
    monotonic: Callable[[], float] | None = None,
) -> tuple[dict[str, dict[str, object]], str | None]:
    clock = deps.monotonic if monotonic is None else monotonic
    ps_timeout = bh._remaining_budget(deadline, clock, timeout) if deadline is not None else timeout
    if ps_timeout is None:
        return {}, "deadline exceeded before docker ps"
    listed = deps.run_cmd(
        ["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"],
        env,
        ps_timeout,
    )
    if listed.error is not None or listed.returncode != 0:
        return {}, f"docker ps failed ({listed.error or f'exit {listed.returncode}'})"
    if deadline is not None and clock() >= deadline:
        return {}, "docker ps finished after deadline"
    ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    if not ids:
        return {}, None
    insp_timeout = bh._remaining_budget(deadline, clock, timeout) if deadline is not None else timeout
    if insp_timeout is None:
        return {}, "deadline exceeded before docker inspect"
    insp = deps.run_cmd(["docker", "inspect", *ids], env, insp_timeout)
    if insp.error is not None or insp.returncode != 0:
        return {}, f"docker inspect failed ({insp.error or f'exit {insp.returncode}'})"
    if deadline is not None and clock() >= deadline:
        return {}, "docker inspect finished after deadline"
    try:
        items = json.loads(insp.stdout)
    except json.JSONDecodeError:
        return {}, "docker inspect returned invalid JSON"
    if not isinstance(items, list):
        return {}, "docker inspect returned unexpected payload"
    services: dict[str, dict[str, object]] = {}
    for obj in items:
        if not isinstance(obj, dict):
            return {}, "cannot verify container ownership"
        cfg = obj.get("Config")
        labels = cfg.get("Labels") if isinstance(cfg, dict) else None
        if not isinstance(labels, dict) or labels.get("com.docker.compose.project") != project:
            return {}, "cannot verify container ownership"
        svc = labels.get("com.docker.compose.service")
        if not isinstance(svc, str) or not svc:
            return {}, "cannot verify container ownership"
        if svc in services:
            return {}, f"duplicate container for {project}/{svc}"
        entry = bh._sanitized_service_entry(obj)
        entry["image"] = str(obj.get("Image") or "").strip()
        entry["container_id"] = obj.get("Id")
        services[svc] = entry
    return services, None


def _project_published_ports(services: dict[str, dict[str, object]]) -> set[int]:
    ports: set[int] = set()
    for entry in services.values():
        raw_ports = entry.get("ports")
        if not isinstance(raw_ports, list):
            continue
        for binding in raw_ports:
            text = str(binding)
            if "->" not in text:
                continue
            host_part = text.split("->", 1)[0]
            host_port_str = host_part.rsplit(":", 1)[-1]
            if host_port_str.isdigit():
                ports.add(int(host_port_str))
    return ports


def _wait_ports_closed(
    deps: RunnerDeps,
    ports: tuple[int, ...],
    timeout_seconds: float,
    poll_interval_seconds: float,
) -> tuple[bool, str]:
    deadline = deps.monotonic() + timeout_seconds
    unconfirmed: list[str] = []
    while True:
        unconfirmed = []
        for port in ports:
            probe_timeout = bh._remaining_budget(deadline, deps.monotonic, TCP_PROBE_TIMEOUT_SECONDS)
            if probe_timeout is None:
                unconfirmed.append(f"{port}:deadline")
                continue
            reachable, detail = deps.tcp_probe("127.0.0.1", port, probe_timeout)
            if reachable:
                unconfirmed.append(f"{port}:connected")
            elif detail != "refused":
                unconfirmed.append(f"{port}:{detail or 'inconclusive'}")
        if not unconfirmed:
            if deps.monotonic() >= deadline:
                return False, "port release check finished after deadline"
            return True, "closed"
        remaining = deadline - deps.monotonic()
        if remaining <= 0:
            return False, f"port(s) not confirmed closed: {','.join(unconfirmed)}"
        deps.sleeper(min(poll_interval_seconds, remaining))
        if deps.monotonic() >= deadline:
            return False, f"port(s) not confirmed closed: {','.join(unconfirmed)}"


def _hardened_bindings(http_port: int, ssh_port: int) -> dict[str, frozenset[str]]:
    return {
        "edge": frozenset({f"127.0.0.1:{http_port}->8080/tcp", f"127.0.0.1:{FIXED_HTTPS_PORT}->8443/tcp"}),
        "app": frozenset(),
        "bastion": frozenset({f"127.0.0.1:{ssh_port}->22/tcp"}),
    }


def _wait_hardened_ready(
    cfg: RunnerConfig,
    deps: RunnerDeps,
    env: dict[str, str],
    http_port: int,
    ssh_port: int,
) -> tuple[bool, str, dict[str, dict[str, object]]]:
    deadline = deps.monotonic() + cfg.ready_timeout_seconds
    expected_bindings = _hardened_bindings(http_port, ssh_port)
    services: dict[str, dict[str, object]] = {}
    while True:
        if deps.monotonic() >= deadline:
            return False, "hardened readiness timeout: deadline exceeded before inspect", services
        services, err = _inspect_project_services(
            deps, env, HARDENED_PROJECT, 15.0, deadline=deadline, monotonic=deps.monotonic
        )
        reason = ""
        if err is not None:
            reason = err
        elif set(services.keys()) != set(expected_bindings.keys()):
            missing = sorted(set(expected_bindings.keys()) - set(services.keys()))
            extra = sorted(set(services.keys()) - set(expected_bindings.keys()))
            reason = f"hardened service mismatch (missing={missing}, extra={extra})"
        else:
            for svc, exp_ports in expected_bindings.items():
                entry = services[svc]
                if entry.get("state") != "running" or entry.get("health") != "healthy":
                    reason = f"hardened {svc} not ready (state={entry.get('state')}, health={entry.get('health')})"
                    break
                if entry.get("ports_error"):
                    reason = f"hardened {svc} {entry['ports_error']}"
                    break
                actual = frozenset(str(p) for p in (entry.get("ports") or []))
                if actual != exp_ports:
                    reason = f"hardened {svc} port binding mismatch"
                    break
        if not reason:
            if deps.monotonic() >= deadline:
                return False, "hardened readiness timeout: readiness finished after deadline", services
            return True, "ready", services
        remaining = deadline - deps.monotonic()
        if remaining <= 0 or "deadline" in reason:
            return False, f"hardened readiness timeout: {reason}", services
        deps.sleeper(min(cfg.poll_interval_seconds, remaining))
        if deps.monotonic() >= deadline:
            return False, f"hardened readiness timeout: {reason}", services


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


class _PublishInterrupted(KeyboardInterrupt):
    """Only carries sanitized rollback diagnostics."""


def _atomic_publish(sources: list[tuple[Path, Path]]) -> tuple[bool, str | None]:
    """Validate/preload all sources as strict UTF-8 bytes, then write atomically with byte rollback."""
    payloads: list[tuple[Path, bytes]] = []
    backups: dict[Path, bytes | None] = {}
    created_dirs: list[Path] = []
    try:
        for src, dst in sources:
            if not src.is_file():
                return False, f"publish source missing ({src.name})"
            raw = src.read_bytes()
            raw.decode("utf-8")
            payloads.append((dst, raw))
        for _, dst in sources:
            if not dst.parent.exists():
                created_dirs.append(dst.parent)
                dst.parent.mkdir(parents=True, exist_ok=True)
            backups[dst] = dst.read_bytes() if dst.is_file() else None
    except KeyboardInterrupt:
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        raise
    except UnicodeDecodeError:
        return False, "publish failed (invalid UTF-8 in staged artifact)"
    except Exception as exc:
        return False, f"publish failed before write ({type(exc).__name__})"

    written: list[Path] = []
    try:
        for dst, raw in payloads:
            # replace may commit and then raise before control returns here.
            written.append(dst)
            _atomic_write_bytes(dst, raw)
        return True, None
    except BaseException as exc:
        rollback_errors: list[str] = []
        for dst in reversed(written):
            prev = backups.get(dst)
            try:
                if prev is None:
                    dst.unlink(missing_ok=True)
                else:
                    _atomic_write_bytes(dst, prev)
            except (Exception, KeyboardInterrupt) as rb_exc:
                rollback_errors.append(f"{dst.name}:{type(rb_exc).__name__}")
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        if isinstance(exc, KeyboardInterrupt):
            if rollback_errors:
                raise _PublishInterrupted("rollback failed (" + ",".join(rollback_errors) + ")") from exc
            raise
        if rollback_errors:
            return False, f"publish failed ({type(exc).__name__}); rollback failed ({','.join(rollback_errors)})"
        return False, f"publish failed ({type(exc).__name__})"


def _acquire_lock(reports_dir: Path) -> tuple[Path | None, str | None]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    lock_path = reports_dir / LOCK_FILENAME
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        return None, "another baseline/evidence run is already active (lock file present)"
    except OSError as exc:
        return None, f"cannot create run lock ({type(exc).__name__})"
    try:
        try:
            os.write(fd, f"pid={os.getpid()}\n".encode("ascii"))
        finally:
            os.close(fd)
        return lock_path, None
    except BaseException:
        lock_path.unlink(missing_ok=True)
        raise


def _check_write_access(reports_dir: Path) -> str | None:
    try:
        reports_dir.mkdir(parents=True, exist_ok=True)
        probe = reports_dir / f".write-probe-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            probe.write_text("ok", encoding="utf-8")
        finally:
            probe.unlink(missing_ok=True)
        return None
    except OSError as exc:
        return f"reports directory is not writable ({type(exc).__name__})"


def _git_sha(deps: RunnerDeps, repo_root: Path, env: dict[str, str]) -> str:
    res = deps.run_cmd(["git", "-C", str(repo_root), "rev-parse", "HEAD"], env, 10.0)
    if res.error is None and res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return "unknown"


def _cleanup_baseline(
    cfg: RunnerConfig,
    deps: RunnerDeps,
    baseline_env: dict[str, str],
    *,
    progress: dict[str, bool] | None = None,
) -> tuple[bool, str | None]:
    compose_file = cfg.repo_root / "compose.baseline.yaml"
    down = deps.run_cmd(
        ["docker", "compose", "-p", BASELINE_PROJECT, "-f", str(compose_file), "down", "--remove-orphans"],
        baseline_env,
        cfg.command_timeout_seconds,
    )
    errors: list[str] = []
    down_ok = down.error is None and down.returncode == 0
    if progress is not None:
        progress["down_ok"] = down_ok
    if not down_ok:
        errors.append(f"baseline compose down failed ({down.error or f'exit {down.returncode}'})")

    containers, networks, list_err = _list_project_resources(deps, baseline_env, BASELINE_PROJECT, 15.0)
    if list_err is not None:
        errors.append(f"cleanup verification failed ({list_err})")
    else:
        if containers:
            errors.append(f"baseline container(s) still present: {','.join(containers)}")
        if networks:
            errors.append(f"baseline network(s) still present: {','.join(networks)}")

    closed, port_reason = _wait_ports_closed(
        deps, (BASELINE_APP_PORT,), cfg.port_release_timeout_seconds, cfg.poll_interval_seconds
    )
    if not closed:
        errors.append(f"baseline port release check failed ({port_reason})")

    if errors:
        return False, "; ".join(errors)
    return True, None


def _retire_app_tags(
    deps: RunnerDeps, env: dict[str, str], scope: str, created: dict[str, str],
    active: str | None, sweep_previous: bool,
) -> None:
    """Called under the workflow lock. Unresolved recovery pins never enter this ledger."""
    ledger = Path.home() / ".aegis" / "image-tags" / f"{scope}.json"
    owned = json.loads(ledger.read_bytes()) if ledger.exists() else {}
    if not isinstance(owned, dict):
        raise ValueError("invalid tag ledger")
    # An interrupted check may have observed loss of ownership without
    # committing it. Never reuse that entry, even if the ID matches again.
    if "_pending" in owned:
        pending = owned.pop("_pending")
        if not isinstance(pending, str) or pending not in owned:
            raise ValueError("invalid pending tag")
        del owned[pending]
    owned.update(created)
    if not all(
        re.fullmatch(r"aegis-app-(?:run|restore):[0-9]{8}t[0-9]{6}z-[0-9a-f]{8}", tag)
        and isinstance(image, str) and image.startswith("sha256:") and len(image) > 7
        for tag, image in owned.items()
    ):
        raise ValueError("invalid tag ledger")

    def save(*, pending: str | None = None) -> None:
        snapshot = owned if pending is None else {**owned, "_pending": pending}
        _atomic_write_bytes(ledger, json.dumps(snapshot, sort_keys=True).encode("utf-8"))

    def relinquish(tag: str) -> None:
        del owned[tag]
        try:
            save()
        except (OSError, KeyboardInterrupt):
            # Retry once on either side of replace, then abort this sweep
            # even on success. The previous snapshot already guards this tag.
            save()
            raise

    # Keep unprocessed candidates eligible if a later Docker call fails.
    save()
    candidates = set(owned if sweep_previous else created)
    if active is not None:
        candidates.discard(active)
    if not candidates:
        return
    # Include stopped containers from all projects. Request only image references.
    refs = deps.run_cmd(
        ["docker", "container", "ls", "--all", "--no-trunc", "--format", "{{.Image}}"], env, 15.0
    )
    if refs.error or refs.returncode:
        raise RuntimeError("cannot list image references")
    used = set(refs.stdout.splitlines())
    if any(not ref.strip() or ref in ("<none>", "<no value>") for ref in used):
        raise ValueError("unknown image reference")
    for tag in sorted(candidates):
        expected = owned[tag]
        lookup = ["docker", "image", "ls", "--no-trunc", "-q", tag]
        # Arm the guard before observing Docker. A failed lookup provides
        # no new evidence, so the existing entry remains eligible for retry.
        save(pending=tag)
        try:
            check = deps.run_cmd(lookup, env, 15.0)
        except KeyboardInterrupt:
            save()
            raise
        if check.error or check.returncode:
            save()
            raise RuntimeError("cannot verify image tag")
        actual = check.stdout.strip()
        if actual != expected:
            # Missing or reassigned tags are no longer ours, even on a later run.
            relinquish(tag)
            continue
        aliases = {tag, "docker.io/" + tag, "docker.io/library/" + tag, "library/" + tag}
        if used.intersection(aliases | {expected, expected[7:], expected[7:19]}):
            save()
            continue
        # A lost reply can mean Docker already removed the alias. Never leave
        # stale authority on disk while a destructive command is in flight.
        relinquish(tag)
        result = deps.run_cmd(["docker", "image", "rm", "--no-prune", tag], env, 15.0)
        if not result.error and result.returncode == 0:
            continue
        # Exit 1 alone can also mean a lost connection after removal.
        conflict = result.stderr.strip().lower().startswith("error response from daemon: conflict:")
        if not result.error and result.returncode == 1 and not result.stdout.strip() and conflict:
            # Retry only after an explicit rejection with no partial removal
            # output and a fresh confirmation of the original binding.
            current = deps.run_cmd(lookup, env, 15.0)
            if not current.error and current.returncode == 0 and current.stdout.strip() == expected:
                owned[tag] = expected
                save()
                print(f"WARNING: image tag removal deferred ({tag})", file=sys.stderr)
                continue
        print(f"WARNING: image tag removal unconfirmed, ownership dropped ({tag})", file=sys.stderr)


def _hardened_diagnostics(path: Path) -> str:
    """Expose only validated counts and catalogue IDs, never raw audit output."""
    try:
        report = compare.load_json_strict(path.read_bytes())
        rows = compare.validated_results(report, "hardened")
    except (OSError, ValueError, TypeError, compare.InvalidPair):
        return "summary unavailable (missing or invalid after.json)"
    summary = report["summary"]
    details = [
        f"verdict={summary['verdict']} score={summary['score']}/100 "
        f"pass={summary['pass']} fail={summary['fail']} skip={summary['skip']}"
    ]
    for status in ("fail", "skip"):
        ids = [cid for cid in compare.CATALOG_ORDER if rows[cid].status == status]
        if ids:
            details.append(f"{status}: {', '.join(ids)}")
    return "; ".join(details)


def run_workflow(
    mode: str,
    cfg: RunnerConfig,
    deps: RunnerDeps | None = None,
    *,
    base_env: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Execute 'baseline' or 'evidence'. Returns (exit_code, sanitized_message)."""
    if mode not in ("baseline", "evidence"):
        return 2, "invalid runner mode (expected: baseline, evidence)"

    active_deps = deps or RunnerDeps()
    env = dict(os.environ if base_env is None else base_env)
    reports_dir = cfg.effective_reports_dir
    secrets_list: list[str] = []
    lock_path: Path | None = None
    stage_dir: Path | None = None

    def fail(code: int, message: str) -> tuple[int, str]:
        return code, _sanitize(message, secrets_list)

    created_tags: dict[str, str] = {}
    active_tag = None
    sweep_previous = False
    build_iid = None
    try:
        write_err = _check_write_access(reports_dir)
        if write_err is not None:
            return fail(2, write_err)
        lock_path, lock_err = _acquire_lock(reports_dir)
        if lock_err is not None:
            return fail(2, lock_err)

        # --- Preflight (zero state mutation) ---
        docker_info = active_deps.run_cmd(["docker", "info", "--format", "{{.ID}}"], env, 15.0)
        if docker_info.error is not None or docker_info.returncode != 0:
            return fail(2, f"Docker unavailable ({docker_info.error or f'exit {docker_info.returncode}'})")

        daemon_id = docker_info.stdout.strip()
        if not daemon_id:
            return fail(2, "Docker daemon identity unavailable")
        scope = hashlib.sha256(json.dumps([
            daemon_id, str(cfg.repo_root.resolve()), str(reports_dir.resolve()), HARDENED_PROJECT,
        ]).encode()).hexdigest()

        compose_ver = active_deps.run_cmd(["docker", "compose", "version"], env, 15.0)
        if compose_ver.error is not None or compose_ver.returncode != 0:
            return fail(2, f"Docker Compose unavailable ({compose_ver.error or f'exit {compose_ver.returncode}'})")

        required_repo_files = (
            cfg.repo_root / "compose.yaml",
            cfg.repo_root / "compose.baseline.yaml",
            cfg.repo_root / "edge-baseline" / "Dockerfile",
            cfg.repo_root / "edge-baseline" / "nginx.conf",
        )
        for req_file in required_repo_files:
            if not req_file.is_file():
                return fail(2, f"required file missing: {req_file.name}")

        env_file = cfg.repo_root / ".env"
        if not env_file.is_file():
            return fail(2, ".env not found (copy .env.example to .env and configure API_TOKEN)")
        dotenv = _read_dotenv(env_file)
        for src_label, src_map in (("environment", env), (".env", dotenv)):
            override_project = src_map.get("COMPOSE_PROJECT_NAME", "").strip()
            if override_project and override_project != HARDENED_PROJECT:
                return fail(2, f"conflicting COMPOSE_PROJECT_NAME in {src_label} (expected: {HARDENED_PROJECT})")
            override_file = src_map.get("COMPOSE_FILE", "").strip()
            if override_file:
                return fail(2, f"COMPOSE_FILE override in {src_label} is not allowed")

        hardened_token = env.get("API_TOKEN") or dotenv.get("API_TOKEN", "")
        if not _valid_token(hardened_token):
            return fail(2, "invalid hardened API_TOKEN (must be >= 32 chars, no whitespace, not placeholder)")
        secrets_list.append(hardened_token)

        https_override = env.get("EDGE_HTTPS_PORT") or dotenv.get("EDGE_HTTPS_PORT", str(FIXED_HTTPS_PORT))
        if https_override != str(FIXED_HTTPS_PORT):
            return fail(2, "EDGE_HTTPS_PORT must be 8443")

        try:
            http_port = int(env.get("EDGE_HTTP_PORT") or dotenv.get("EDGE_HTTP_PORT", "8080"))
            ssh_port = int(env.get("BASTION_SSH_PORT") or dotenv.get("BASTION_SSH_PORT", "2222"))
        except ValueError:
            return fail(2, "EDGE_HTTP_PORT and BASTION_SSH_PORT must be integers")
        if http_port != 8080:
            return fail(2, "baseline lab requires EDGE_HTTP_PORT=8080")

        # Require regular files (never directories) before Compose runs create_host_path mounts.
        # The edge's leaf lives in pki/out/edge/, the only folder either edge mounts.
        pki_dir = cfg.repo_root / "pki" / "out"
        required_pki = ["ca.crt", "edge/edge.crt", "edge/edge.key"]
        if mode == "evidence":
            required_pki.append("authorized_keys")
        for name in required_pki:
            pki_file = pki_dir / name
            if not pki_file.is_file():
                task = "keys" if name == "authorized_keys" else "certs"
                return fail(
                    2,
                    f"PKI file missing or not a regular file: pki/out/{name} "
                    f"(run .\\aegis.ps1 {task} or make {task})",
                )

        try:
            expected_leaf_sha = pem_cert_sha256(pki_dir / "edge" / "edge.crt")
        except (OSError, ValueError):
            return fail(2, "unable to parse pki/out/edge/edge.crt")

        # Detect leftovers from a previously killed baseline run.
        left_containers, left_networks, left_err = _list_project_resources(active_deps, env, BASELINE_PROJECT, 15.0)
        if left_err is not None:
            return fail(2, f"preflight baseline check failed ({left_err})")
        if left_containers or left_networks:
            return fail(
                2,
                f"leftover {BASELINE_PROJECT} resources detected "
                f"(containers={left_containers}, networks={left_networks}); verify and clean before retrying",
            )

        app_open, app_detail = active_deps.tcp_probe(
            "127.0.0.1", BASELINE_APP_PORT, TCP_PROBE_TIMEOUT_SECONDS
        )
        if app_open:
            return fail(2, f"port {BASELINE_APP_PORT} is already in use; stop owner before running baseline")
        if app_detail != "refused":
            return fail(2, f"port {BASELINE_APP_PORT} state inconclusive ({app_detail}); cannot confirm free")

        hardened_services, h_err = _inspect_project_services(active_deps, env, HARDENED_PROJECT, 15.0)
        if h_err is not None:
            return fail(2, f"preflight hardened check failed ({h_err})")
        hardened_was_running = any(s.get("state") == "running" for s in hardened_services.values())
        hardened_ports = _project_published_ports(hardened_services)

        for port in (http_port, FIXED_HTTPS_PORT):
            is_open, detail = active_deps.tcp_probe("127.0.0.1", port, TCP_PROBE_TIMEOUT_SECONDS)
            if is_open and port not in hardened_ports:
                return fail(2, f"port {port} is occupied by a process outside project {HARDENED_PROJECT}")
            if not is_open and detail != "refused":
                return fail(2, f"port {port} state inconclusive ({detail})")
        if not hardened_was_running:
            ssh_open, ssh_detail = active_deps.tcp_probe("127.0.0.1", ssh_port, TCP_PROBE_TIMEOUT_SECONDS)
            if ssh_open:
                return fail(2, f"port {ssh_port} is occupied by a process outside project {HARDENED_PROJECT}")
            if ssh_detail != "refused":
                return fail(2, f"port {ssh_port} state inconclusive ({ssh_detail})")

        baseline_token = active_deps.token_factory()
        if not _valid_token(baseline_token) or baseline_token == hardened_token:
            return fail(2, "generated BASELINE_API_TOKEN is invalid or collides with hardened API_TOKEN")
        secrets_list.append(baseline_token)

        # --- Isolated staging directory ---
        started_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
        stage_dir = Path(tempfile.mkdtemp(prefix=f"aegis-{mode}-{run_id}-"))
        archive_dir = reports_dir / "runs" / run_id
        git_sha = _git_sha(active_deps, cfg.repo_root, env)

        sanitized_base = {
            k: v for k, v in env.items()
            if k not in ("API_TOKEN", "BASELINE_API_TOKEN", "COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "APP_IMAGE")
        }
        baseline_env = dict(sanitized_base)
        baseline_env["BASELINE_API_TOKEN"] = baseline_token
        baseline_audit_env = dict(sanitized_base)
        baseline_audit_env["API_TOKEN"] = baseline_token
        restore_env = dict(sanitized_base)
        restore_env["API_TOKEN"] = hardened_token
        hardened_env = dict(restore_env)
        shared_app_tag = f"aegis-app-run:{run_id.lower()}"
        prior_image = str(hardened_services.get("app", {}).get("image", ""))
        restore_tag = f"aegis-app-restore:{run_id.lower()}"

        def image_matches(tag: str, expected: str) -> bool:
            result = active_deps.run_cmd(
                ["docker", "image", "inspect", "--format", "{{.Id}}", tag], sanitized_base, 15.0
            )
            return not result.error and result.returncode == 0 and result.stdout.strip() == expected

        hardened_compose = cfg.repo_root / "compose.yaml"
        baseline_compose = cfg.repo_root / "compose.baseline.yaml"
        audit_script = cfg.repo_root / "audit" / "aegis_audit.py"
        before_json = stage_dir / "before.json"
        before_md = stage_dir / "before.md"
        after_json = stage_dir / "after.json"
        after_md = stage_dir / "after.md"
        score_md = stage_dir / "score.md"
        receipt_path = stage_dir / "run.json"

        # Build the shared app image once per run so both stacks run identical bytes/ID.
        for tag in (shared_app_tag, restore_tag):
            existing = active_deps.run_cmd(["docker", "image", "ls", "--no-trunc", "-q", tag], sanitized_base, 15.0)
            if existing.error or existing.returncode or existing.stdout.strip():
                return fail(2, "cannot confirm unused runner image tag")
        build_iid = stage_dir / "app.iid"
        build_app = active_deps.run_cmd(
            ["docker", "build", "-t", shared_app_tag, "--iidfile", str(build_iid), str(cfg.repo_root / "app")],
            sanitized_base,
            cfg.command_timeout_seconds,
        )
        if build_app.error is not None or build_app.returncode != 0:
            return fail(2, f"shared app image build failed ({build_app.error or f'exit {build_app.returncode}'})")
        img_insp = active_deps.run_cmd(
            ["docker", "image", "inspect", "--format", "{{.Id}}", shared_app_tag], sanitized_base, 15.0
        )
        built_app_image = img_insp.stdout.strip() if not img_insp.error and img_insp.returncode == 0 else ""
        if not built_app_image:
            return fail(2, "shared app image ID is missing after build")
        created_tags[shared_app_tag] = built_app_image
        baseline_env["APP_IMAGE"] = shared_app_tag
        hardened_env["APP_IMAGE"] = shared_app_tag

        if hardened_was_running:
            if not prior_image or not all(s.get("container_id") for s in hardened_services.values()):
                return fail(2, "cannot restore hardened without original container and app image IDs")
            created_tags[restore_tag] = prior_image
            pin = active_deps.run_cmd(["docker", "tag", prior_image, restore_tag], sanitized_base, 15.0)
            if pin.error or pin.returncode or not image_matches(restore_tag, prior_image):
                del created_tags[restore_tag]
                return fail(2, "cannot pin original hardened app image before down")
            restore_env["APP_IMAGE"] = restore_tag

        # --- Lifecycle section with unified cleanup and hardened restore ---
        stop_attempted = False
        evidence_up_attempted = False
        hardened_restored_or_up = False
        baseline_started = False
        baseline_ok = False
        baseline_error = ""
        baseline_exit_code = 2
        baseline_leaf_sha = ""
        baseline_app_image = ""
        # Cleanup state machine: not_started | in_progress | verified_clean | failed.
        cleanup_state = "not_started"
        cleanup_progress: dict[str, bool] = {"down_ok": False}
        cleanup_interrupted = False
        cleanup_error: str | None = None
        restore_error: str | None = None
        interrupted_error: str | None = None

        def cleanup_failure() -> str:
            detail = f"CLEANUP FAILED: {cleanup_error} (see docs/BASELINE.md recovery)"
            if stop_attempted:
                detail += f"; restore pending: APP_IMAGE={restore_tag} expected {prior_image}"
            return detail

        def _recheck_baseline_clean() -> None:
            nonlocal cleanup_state, cleanup_error
            details: list[str] = []
            if not cleanup_progress.get("down_ok"):
                details.append("baseline compose down did not complete")
            try:
                containers, networks, list_err = _list_project_resources(
                    active_deps, baseline_env, BASELINE_PROJECT, 15.0
                )
                if list_err is not None:
                    details.append(f"recheck failed ({list_err})")
                else:
                    if containers:
                        details.append(f"baseline container(s) still present: {','.join(containers)}")
                    if networks:
                        details.append(f"baseline network(s) still present: {','.join(networks)}")
                closed, port_reason = _wait_ports_closed(
                    active_deps, (BASELINE_APP_PORT,), cfg.port_release_timeout_seconds, cfg.poll_interval_seconds
                )
                if not closed:
                    details.append(f"baseline port release check failed ({port_reason})")
            except BaseException as exc:
                details.append(f"recheck interrupted ({type(exc).__name__})")
            if details:
                cleanup_state = "failed"
                cleanup_error = "; ".join(details)
            else:
                cleanup_state = "verified_clean"
                cleanup_error = None

        def _ensure_cleanup(*, after_interrupt: bool = False) -> None:
            nonlocal cleanup_state, cleanup_error, cleanup_interrupted
            if not baseline_started or cleanup_state == "verified_clean":
                return
            if cleanup_state == "failed" and not cleanup_interrupted:
                return
            if after_interrupt and cleanup_interrupted:
                _recheck_baseline_clean()
                return
            cleanup_state = "in_progress"
            try:
                ok, err = _cleanup_baseline(cfg, active_deps, baseline_env, progress=cleanup_progress)
            except BaseException as exc:
                cleanup_state = "failed"
                cleanup_interrupted = True
                cleanup_error = f"cleanup interrupted ({type(exc).__name__})"
                raise
            if ok:
                cleanup_state = "verified_clean"
                cleanup_error = None
            else:
                cleanup_state = "failed"
                cleanup_error = err

        def restore_previous() -> str | None:
            nonlocal active_tag
            # A lost CLI response says nothing about the daemon's state.
            containers, networks, err = _list_project_resources(active_deps, baseline_env, BASELINE_PROJECT, 15.0)
            if err or containers or networks:
                return err or "baseline resources still present"
            current, err = _inspect_project_services(active_deps, restore_env, HARDENED_PROJECT, 15.0)
            if err:
                return err
            expected = _hardened_bindings(http_port, ssh_port)
            running = {}
            for name, service in current.items():
                if name not in expected:
                    return f"unexpected service {name}"
                if not evidence_up_attempted and (
                    not service.get("container_id")
                    or service["container_id"] != hardened_services.get(name, {}).get("container_id")
                ):
                    return f"ownership changed for {name}"
                if service.get("state") == "running":
                    if service.get("ports_error") or not set(service.get("ports") or []) <= expected[name]:
                        return f"unexpected binding for {name}"
                    running[name] = service
            owned = _project_published_ports(running)
            for port in (http_port, FIXED_HTTPS_PORT, ssh_port, BASELINE_APP_PORT):
                opened, detail = active_deps.tcp_probe("127.0.0.1", port, TCP_PROBE_TIMEOUT_SECONDS)
                if (opened and port not in owned) or (not opened and detail != "refused"):
                    return f"port {port} occupied or uncertain ({detail})"
            intact = running.keys() == expected.keys() and all(
                svc.get("health") == "healthy" and set(svc.get("ports") or []) == expected[name]
                for name, svc in running.items()
            )
            if intact and running["app"]["image"] == prior_image:
                return None
            if not image_matches(restore_tag, prior_image):
                return "original app image tag changed or missing"
            rest = active_deps.run_cmd(
                ["docker", "compose", "-p", HARDENED_PROJECT, "-f", str(hardened_compose),
                 "up", "-d", "--no-build", "--pull", "never"],
                restore_env, cfg.command_timeout_seconds,
            )
            if rest.error is not None or rest.returncode != 0:
                return rest.error or f"exit {rest.returncode}"
            ready, reason, restored = _wait_hardened_ready(cfg, active_deps, restore_env, http_port, ssh_port)
            if not ready:
                return reason
            if restored["app"]["image"] != prior_image:
                return "restored app image ID mismatch"
            active_tag = restore_tag
            return None

        def _ensure_hardened_restored() -> None:
            nonlocal hardened_restored_or_up, restore_error, sweep_previous
            if (not stop_attempted or hardened_restored_or_up or restore_error
                    or (baseline_started and cleanup_state != "verified_clean")):
                return
            try:
                reason = restore_previous()
            except (Exception, KeyboardInterrupt) as exc:
                reason = type(exc).__name__
            if reason:
                restore_error = (f"hardened restore failed ({reason}); verify project and ports, "
                                 f"APP_IMAGE={restore_tag} expected {prior_image} (see docs/BASELINE.md recovery)")
                if reason == "KeyboardInterrupt":
                    raise KeyboardInterrupt()
            else:
                hardened_restored_or_up = True
                created_tags[restore_tag] = prior_image
                sweep_previous = True

        def fail_with_restore(message: str, code: int = 2) -> tuple[int, str]:
            # A return value computed before finally would lose restore diagnostics.
            nonlocal baseline_error
            baseline_error = message
            _ensure_hardened_restored()
            return fail(2 if restore_error else code, "; ".join(filter(None, (message, restore_error))))

        try:
            # Stop hardened stack only after confirming ownership.
            if hardened_was_running:
                current, err = _inspect_project_services(active_deps, restore_env, HARDENED_PROJECT, 15.0)
                if err or current != hardened_services:
                    return fail(2, "hardened state changed before down; retry preflight")
                # Keep the recovery reference until either stack is verified.
                del created_tags[restore_tag]
                stop_attempted = True
                stop_res = active_deps.run_cmd(
                    ["docker", "compose", "-p", HARDENED_PROJECT, "-f", str(hardened_compose), "down"],
                    hardened_env,
                    cfg.command_timeout_seconds,
                )
                if stop_res.error is not None or stop_res.returncode != 0:
                    baseline_error = f"failed to stop hardened stack ({stop_res.error or f'exit {stop_res.returncode}'})"
                    return fail_with_restore(baseline_error)
                released, rel_reason = _wait_ports_closed(
                    active_deps,
                    (http_port, FIXED_HTTPS_PORT),
                    cfg.port_release_timeout_seconds,
                    cfg.poll_interval_seconds,
                )
                if not released:
                    baseline_error = f"hardened ports not released before baseline ({rel_reason})"
                    return fail_with_restore(baseline_error)

            # --- Baseline phase ---
            baseline_started = True
            build_base = active_deps.run_cmd(
                ["docker", "compose", "-p", BASELINE_PROJECT, "-f", str(baseline_compose), "build", "edge-baseline"],
                baseline_env,
                cfg.command_timeout_seconds,
            )
            if build_base.error is not None or build_base.returncode != 0:
                up_res = build_base
            else:
                up_res = active_deps.run_cmd(
                    ["docker", "compose", "-p", BASELINE_PROJECT, "-f", str(baseline_compose), "up", "-d", "--no-build"],
                    baseline_env,
                    cfg.command_timeout_seconds,
                )
            if up_res.error is not None or up_res.returncode != 0:
                baseline_error = f"baseline compose up failed ({up_res.error or f'exit {up_res.returncode}'})"
            else:
                health_cfg = bh.BaselineHealthConfig(
                    timeout_seconds=cfg.ready_timeout_seconds,
                    poll_interval_seconds=cfg.poll_interval_seconds,
                )
                ready_res = active_deps.wait_baseline(
                    health_cfg,
                    snapshot_path=stage_dir / "baseline-status.json",
                )
                if not ready_res.ready:
                    baseline_error = f"baseline not ready ({ready_res.reason})"
                else:
                    b_services, b_err = _inspect_project_services(active_deps, baseline_env, BASELINE_PROJECT, 15.0)
                    if b_err is not None or "app" not in b_services:
                        baseline_error = f"unable to inspect baseline app identity ({b_err or 'missing app'})"
                    else:
                        baseline_app_image = str(b_services["app"].get("image", "")).strip()
                        if not baseline_app_image:
                            baseline_error = "baseline app image ID is missing"
                        elif baseline_app_image != built_app_image:
                            baseline_error = (
                                f"baseline app image ({baseline_app_image}) differs from shared build ({built_app_image})"
                            )
                        else:
                            served_leaf, leaf_err = active_deps.leaf_fingerprint("127.0.0.1", FIXED_HTTPS_PORT, 5.0)
                            if leaf_err is not None or served_leaf != expected_leaf_sha:
                                baseline_error = f"baseline leaf certificate mismatch ({leaf_err or 'fingerprint differs from pki/out/edge/edge.crt'})"
                            else:
                                baseline_leaf_sha = served_leaf
                                audit_res = active_deps.run_cmd(
                                    [
                                        cfg.python_exe,
                                        str(audit_script),
                                        "--mode",
                                        "baseline",
                                        "--insecure",
                                        "--ca",
                                        str(pki_dir / "ca.crt"),
                                        "--out",
                                        str(before_json),
                                        "--md",
                                        str(before_md),
                                    ],
                                    baseline_audit_env,
                                    cfg.audit_timeout_seconds,
                                )
                                if audit_res.error is not None:
                                    baseline_error = f"baseline audit failed ({audit_res.error})"
                                elif audit_res.returncode == 2:
                                    baseline_error = "baseline audit exited 2 (configuration or runtime error)"
                                elif audit_res.returncode == 0:
                                    baseline_exit_code = 1
                                    baseline_error = "baseline audit unexpectedly returned PASS (exit 0)"
                                elif audit_res.returncode != 1:
                                    baseline_error = f"baseline audit returned unexpected exit {audit_res.returncode}"
                                elif not before_json.is_file() or not before_md.is_file():
                                    baseline_error = "baseline audit did not write both before.json and before.md"
                                else:
                                    try:
                                        parsed_before = compare.load_json_strict(before_json.read_bytes())
                                        compare.validate_report(parsed_before, "baseline")
                                        baseline_ok = True
                                    except (OSError, compare.InvalidPair) as exc:
                                        baseline_exit_code = 1
                                        baseline_error = f"baseline report validation failed ({exc})"

            _ensure_cleanup()
            if cleanup_state != "verified_clean":
                parts = [p for p in (baseline_error, cleanup_failure()) if p]
                return fail(2, "; ".join(parts))

            # --- Standalone baseline mode ---
            if mode == "baseline":
                if not baseline_ok:
                    return fail_with_restore(baseline_error, baseline_exit_code)
                _ensure_hardened_restored()
                if restore_error is not None:
                    return fail(2, restore_error)

                standalone_receipt = {
                    "kind": "baseline_only",
                    "run_id": run_id,
                    "started_at_utc": started_at_utc,
                    "completed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "git_sha": git_sha,
                    "tool": {"name": p5.TOOL_NAME, "version": p5.TOOL_VERSION},
                    "leaf_cert_sha256": baseline_leaf_sha,
                    "baseline_leaf_sha256": baseline_leaf_sha,
                    "baseline_app_image": baseline_app_image,
                    "before.json": hashlib.sha256(before_json.read_bytes()).hexdigest(),
                }
                p5.atomic_write_text(receipt_path, json.dumps(standalone_receipt, indent=2) + "\n")
                pub_ok, pub_err = _atomic_publish([
                    (before_json, reports_dir / "before.json"),
                    (before_md, reports_dir / "before.md"),
                    (receipt_path, reports_dir / "run.json"),
                    (before_json, archive_dir / "before.json"),
                    (before_md, archive_dir / "before.md"),
                    (receipt_path, archive_dir / "run.json"),
                ])
                if not pub_ok:
                    return fail(2, pub_err or "failed to publish baseline reports")
                return fail(0, f"baseline captured (run_id={run_id}, git_sha={git_sha[:7]}, verdict=FAIL as expected, cleanup=verified)")

            # --- Full evidence mode: requires valid baseline and clean teardown ---
            if not baseline_ok:
                return fail_with_restore(baseline_error, baseline_exit_code)

            build_hard = active_deps.run_cmd(
                ["docker", "compose", "-p", HARDENED_PROJECT, "-f", str(hardened_compose), "build", "edge", "bastion"],
                hardened_env,
                cfg.command_timeout_seconds,
            )
            if build_hard.error is not None or build_hard.returncode != 0:
                up_hard = build_hard
            else:
                evidence_up_attempted = True
                up_hard = active_deps.run_cmd(
                    ["docker", "compose", "-p", HARDENED_PROJECT, "-f", str(hardened_compose), "up", "-d", "--no-build"],
                    hardened_env,
                    cfg.command_timeout_seconds,
                )
            if up_hard.error is not None or up_hard.returncode != 0:
                return fail_with_restore(f"hardened compose up failed ({up_hard.error or f'exit {up_hard.returncode}'})")

            hard_ok, hard_reason, hard_services = _wait_hardened_ready(
                cfg, active_deps, hardened_env, http_port, ssh_port
            )
            if not hard_ok:
                return fail_with_restore(hard_reason)

            hardened_leaf, leaf_err = active_deps.leaf_fingerprint("127.0.0.1", FIXED_HTTPS_PORT, 5.0)
            if leaf_err is not None or hardened_leaf != baseline_leaf_sha:
                return fail_with_restore(f"hardened leaf certificate mismatch ({leaf_err or 'differs from baseline leaf'})")

            hardened_app_image = str(hard_services.get("app", {}).get("image", "")).strip()
            if not hardened_app_image:
                return fail_with_restore("hardened app image ID is missing")
            if hardened_app_image != baseline_app_image:
                return fail_with_restore(
                    f"app image mismatch between baseline ({baseline_app_image}) and hardened ({hardened_app_image})",
                )
            active_tag = shared_app_tag
            sweep_previous = True
            hardened_restored_or_up = True
            if stop_attempted:
                created_tags[restore_tag] = prior_image
            audit_hard = active_deps.run_cmd(
                [
                    cfg.python_exe,
                    str(audit_script),
                    "--mode",
                    "hardened",
                    "--ca",
                    str(pki_dir / "ca.crt"),
                    "--out",
                    str(after_json),
                    "--md",
                    str(after_md),
                ],
                hardened_env,
                cfg.audit_timeout_seconds,
            )
            if audit_hard.error is not None:
                return fail(2, f"hardened audit failed ({audit_hard.error})")
            if audit_hard.returncode == 2:
                return fail(2, "hardened audit exited 2 (configuration or runtime error)")
            if audit_hard.returncode != 0:
                return fail(1, f"hardened audit returned exit {audit_hard.returncode} (expected PASS / exit 0); "
                               f"{_hardened_diagnostics(after_json)}")
            if not after_json.is_file() or not after_md.is_file():
                return fail(2, "hardened audit did not write both after.json and after.md")

            try:
                parsed_after = compare.load_json_strict(after_json.read_bytes())
                compare.validate_report(parsed_after, "hardened")
            except (OSError, compare.InvalidPair) as exc:
                return fail(1, f"hardened report validation failed ({exc}); {_hardened_diagnostics(after_json)}")

            receipt = {
                "kind": "evidence_pair",
                "run_id": run_id,
                "started_at_utc": started_at_utc,
                "completed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "git_sha": git_sha,
                "tool": {"name": p5.TOOL_NAME, "version": p5.TOOL_VERSION},
                "leaf_cert_sha256": baseline_leaf_sha,
                "baseline_leaf_sha256": baseline_leaf_sha,
                "hardened_leaf_sha256": hardened_leaf,
                "baseline_app_image": baseline_app_image,
                "hardened_app_image": hardened_app_image,
                "before.json": hashlib.sha256(before_json.read_bytes()).hexdigest(),
                "after.json": hashlib.sha256(after_json.read_bytes()).hexdigest(),
            }
            p5.atomic_write_text(receipt_path, json.dumps(receipt, indent=2) + "\n")

            cmp_rc = compare.main([str(stage_dir), "--out", str(score_md)])
            if cmp_rc != 0:
                return fail(cmp_rc, f"compare.py failed (exit {cmp_rc}); previous reports preserved")

            pub_ok, pub_err = _atomic_publish([
                (before_json, reports_dir / "before.json"),
                (before_md, reports_dir / "before.md"),
                (after_json, reports_dir / "after.json"),
                (after_md, reports_dir / "after.md"),
                (score_md, reports_dir / "score.md"),
                (receipt_path, reports_dir / "run.json"),
                (before_json, archive_dir / "before.json"),
                (before_md, archive_dir / "before.md"),
                (after_json, archive_dir / "after.json"),
                (after_md, archive_dir / "after.md"),
                (score_md, archive_dir / "score.md"),
                (receipt_path, archive_dir / "run.json"),
            ])
            if not pub_ok:
                return fail(2, pub_err or "failed to publish evidence artifacts")

            return fail(0, f"evidence captured and compared (run_id={run_id}, git_sha={git_sha[:7]}, all 5 artifacts and run.json published)")
        except KeyboardInterrupt as exc:
            interrupted_error = "interrupted by user (KeyboardInterrupt)"
            if isinstance(exc, _PublishInterrupted):
                interrupted_error += f"; {exc}"
        except Exception as exc:
            interrupted_error = f"runner error ({type(exc).__name__})"
        finally:
            try:
                _ensure_cleanup(after_interrupt=True)
            except BaseException as exc:
                if interrupted_error is None:
                    interrupted_error = f"interrupted during cleanup ({type(exc).__name__})"
            try:
                _ensure_hardened_restored()
            except KeyboardInterrupt:
                interrupted_error = "interrupted during restore (KeyboardInterrupt)"

        parts = [interrupted_error or "runner aborted"]
        if baseline_error:
            parts.append(baseline_error)
        if baseline_started and cleanup_state != "verified_clean":
            parts.append(cleanup_failure())
        elif restore_error is not None:
            parts.append(restore_error)
        exit_code = 130 if interrupted_error and "KeyboardInterrupt" in interrupted_error else 2
        return fail(exit_code, "; ".join(parts))
    except KeyboardInterrupt:
        return fail(130, "interrupted by user (KeyboardInterrupt)")
    except OSError as exc:
        return fail(2, f"runner I/O error ({type(exc).__name__})")
    finally:
        try:
            # Interrupted builds may have produced an ID before the CLI returned.
            if build_iid is not None and shared_app_tag not in created_tags and build_iid.is_file():
                image = build_iid.read_text(encoding="ascii").strip()
                if image.startswith("sha256:"):
                    created_tags[shared_app_tag] = image
            if created_tags:
                _retire_app_tags(active_deps, sanitized_base, scope, created_tags, active_tag, sweep_previous)
        except (Exception, KeyboardInterrupt) as exc:
            # Never obscure the workflow result or expose Docker output.
            print(f"WARNING: image tag cleanup deferred ({type(exc).__name__})", file=sys.stderr)
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)
        if lock_path is not None:
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence_runner.py",
        description="Aegis Phase 6 baseline/evidence orchestration runner.",
    )
    parser.add_argument("mode", choices=("baseline", "evidence"), help="Workflow to run.")
    parser.add_argument("--ready-timeout", type=float, default=90.0, help="Readiness timeout in seconds.")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    repo_root = Path(__file__).resolve().parent.parent
    cfg = RunnerConfig(repo_root=repo_root, ready_timeout_seconds=max(1.0, float(args.ready_timeout)))
    code, message = run_workflow(args.mode, cfg)
    stream = sys.stdout if code == 0 else sys.stderr
    print(message, file=stream)
    return code


if __name__ == "__main__":
    sys.exit(main())
