"""Unit and negative-matrix tests for audit/evidence_runner.py (P6-04..P6-06, P6-07.3)."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "audit"
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import aegis_audit as p5  # noqa: E402
import baseline_health as bh  # noqa: E402
import compare  # noqa: E402
import evidence_runner as er  # noqa: E402

HARDENED_FAKE_TOKEN = "h" * 40
BASELINE_FAKE_TOKEN = "b" * 40
FAKE_CERT_DER = b"fake-public-leaf-der-bytes-for-unit-test"
FAKE_CERT_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    + base64.b64encode(FAKE_CERT_DER).decode("ascii")
    + "\n-----END CERTIFICATE-----\n"
)
FAKE_LEAF_SHA = __import__("hashlib").sha256(FAKE_CERT_DER).hexdigest()


MANDATORY_EVIDENCE = {
    "NET-02": "app port 3001 is reachable on localhost (synthetic baseline)",
    "TLS-01": "server accepted deprecated TLSv1.0 (TLSv1 ECDHE-ECDSA-AES256-SHA)",
    "TLS-02": "server accepted deprecated TLSv1.1 (TLSv1.1 ECDHE-ECDSA-AES256-SHA)",
    "HDR-01": "1/1 responses failed: /api/health (200): missing Strict-Transport-Security",
    "HDR-08": "1/1 responses failed: /api/health (200): Server exposes version: nginx/1.27.5",
    "HTTP-01": "expected 308 redirect on plain HTTP, got 404",
    "HTTP-04": "expected 405 for disallowed methods; got TRACE /api/health=200",
}


def _report_json(
    mode: str,
    *,
    lost: int = 38,
    changes: dict[str, str] | None = None,
    evidence_overrides: dict[str, str] | None = None,
    ts: str = "2026-12-23T00:00:00Z",
) -> str:
    failed = set(compare.REQUIRED_BASELINE_FAIL_IDS) | {"NET-01", "TLS-03", "HDR-03", "HDR-04"}
    if lost == 38:
        failed.add("HDR-06")
    overrides = changes or {}
    ev_overrides = evidence_overrides or {}
    rows = []
    for cid, chk in compare.CATALOG.items():
        st = "fail" if mode == "baseline" and cid in failed else "pass"
        ev = ev_overrides.get(
            cid,
            MANDATORY_EVIDENCE[cid] if (mode == "baseline" and cid in MANDATORY_EVIDENCE) else "synthetic",
        )
        rows.append(p5.CheckResult(cid, chk.title, chk.category, chk.severity, overrides.get(cid, st), ev))
    return json.dumps(p5.build_report(p5.AuditConfig(mode=mode), rows, ts), indent=2) + "\n"


def _make_repo(
    tmp: Path, *, with_pki: bool = True, pki_is_dir: bool = False, old_leaf_layout: bool = False
) -> Path:
    for rel in ("compose.yaml", "compose.baseline.yaml", "edge-baseline/Dockerfile", "edge-baseline/nginx.conf"):
        target = tmp / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# stub\n", encoding="utf-8")
    (tmp / ".env").write_text(f"API_TOKEN={HARDENED_FAKE_TOKEN}\n", encoding="utf-8")
    if with_pki:
        pki = tmp / "pki" / "out"
        leaf = pki if old_leaf_layout else pki / "edge"
        leaf.mkdir(parents=True, exist_ok=True)
        (pki / "ca.crt").write_text(FAKE_CERT_PEM, encoding="utf-8")
        if pki_is_dir:
            (leaf / "edge.crt").mkdir()
        else:
            (leaf / "edge.crt").write_text(FAKE_CERT_PEM, encoding="utf-8")
            (leaf / "edge.key").write_text("fake-key", encoding="utf-8")
            (pki / "authorized_keys").write_text("ssh-ed25519 AAAA fake\n", encoding="utf-8")
    reports = tmp / "reports"
    reports.mkdir(exist_ok=True)
    for name in ("before.json", "before.md", "after.json", "after.md", "score.md"):
        (reports / name).write_text("previous-good", encoding="utf-8")
    return tmp


def _inspect_payload(project: str, services: list[tuple[str, str, dict[str, list[dict[str, str]]]]]) -> str:
    items = []
    for svc, health, ports in services:
        items.append({
            "Id": f"{project}-{svc}-id",
            "Name": f"/{project}-{svc}",
            "Image": "sha256:app-same",
            "Config": {"Labels": {"com.docker.compose.project": project, "com.docker.compose.service": svc}},
            "State": {"Running": True, "Status": "running", "Health": {"Status": health}},
            "NetworkSettings": {"Ports": ports},
        })
    return json.dumps(items)


class _FakeHarness:
    def __init__(
        self,
        *,
        hardened_running: bool = False,
        docker_missing: bool = False,
        leftover_baseline: bool = False,
        foreign_port_8080: bool = False,
        baseline_up_fail: bool = False,
        baseline_ready: bool = True,
        baseline_audit_rc: int = 1,
        baseline_audit_json: str | None = None,
        baseline_audit_write: bool = True,
        baseline_down_fail: bool = False,
        baseline_leftover_after_down: bool = False,
        hardened_audit_rc: int = 0,
        hardened_audit_json: str | None = None,
        hardened_leaf_mismatch: bool = False,
    ) -> None:
        self.calls: list[list[str]] = []
        self.env_seen: dict[str, dict[str, str]] = {}
        self.hardened_running = hardened_running
        self.docker_missing = docker_missing
        self.leftover_baseline = leftover_baseline
        self.foreign_port_8080 = foreign_port_8080
        self.baseline_up_fail = baseline_up_fail
        self.baseline_ready = baseline_ready
        self.baseline_audit_rc = baseline_audit_rc
        self.baseline_audit_json = baseline_audit_json
        self.baseline_audit_write = baseline_audit_write
        self.baseline_down_fail = baseline_down_fail
        self.baseline_leftover_after_down = baseline_leftover_after_down
        self.hardened_audit_rc = hardened_audit_rc
        self.hardened_audit_json = hardened_audit_json
        self.hardened_leaf_mismatch = hardened_leaf_mismatch
        self.baseline_up = False
        self.down_called = False
        self.open_ports: set[int] = {8080, 8443, 2222} if (hardened_running or foreign_port_8080) else set()
        self.hardened_phase = False
        self.tags = {}
        self.build_id = "sha256:app-same"
        self.extra_refs = []
        self.retire_error = False
        self.list_error = False

    def run_cmd(self, args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
        self.calls.append(args)
        if self.docker_missing and args[0] == "docker":
            return bh.ExecResult(127, "", "", error="missing_command")
        if args[:2] == ["docker", "info"] or args[:3] == ["docker", "compose", "version"]:
            return bh.ExecResult(0, "ok\n", "")
        if args[:2] == ["docker", "build"]:
            self.env_seen["shared_app_build"] = dict(env)
            self.tags[args[args.index("-t") + 1]] = self.build_id
            if "--iidfile" in args:
                Path(args[args.index("--iidfile") + 1]).write_text(self.build_id)
            return bh.ExecResult(0, "", "")
        if args[:2] == ["docker", "tag"]:
            self.saved_image = args[2]
            self.saved_tag = args[3]
            self.tags[self.saved_tag] = self.saved_image
            return bh.ExecResult(0, "", "")
        if args[:3] == ["docker", "image", "ls"]:
            tag = args[-1]
            return bh.ExecResult(0, self.tags.get(tag, ""), "")
        if args[:3] == ["docker", "container", "ls"]:
            if self.list_error:
                return bh.ExecResult(1, "", "", error="timeout")
            refs = list(self.extra_refs)
            if self.hardened_running:
                refs.append(self.env_seen.get("hardened_up", {}).get("APP_IMAGE", "aegis-app"))
            if self.baseline_up:
                refs.append(self.env_seen["baseline_up"]["APP_IMAGE"])
            return bh.ExecResult(0, "\n".join(refs), "")
        if args[:3] == ["docker", "image", "inspect"]:
            return bh.ExecResult(0, self.tags[args[-1]], "") if args[-1] in self.tags else bh.ExecResult(1, "", "")
        if args[:3] == ["docker", "image", "rm"]:
            if self.retire_error:
                return bh.ExecResult(1, "", "Error response from daemon: conflict: image in use")
            del self.tags[args[-1]]
            return bh.ExecResult(0, "", "")
        if args[:2] == ["docker", "compose"] and "build" in args:
            if er.BASELINE_PROJECT in args:
                self.env_seen["baseline_build"] = dict(env)
                if self.baseline_up_fail:
                    return bh.ExecResult(1, "", "build failed")
            else:
                self.env_seen["hardened_build"] = dict(env)
            return bh.ExecResult(0, "", "")
        if args[:2] == ["git", "-C"]:
            return bh.ExecResult(0, "deadbeef1234567\n", "")
        if args[:3] == ["docker", "ps", "-a"]:
            filt = args[4] if len(args) > 4 else ""
            fmt = args[-1]
            if f"project={er.BASELINE_PROJECT}" in filt:
                active = (
                    (self.leftover_baseline and not self.down_called)
                    or (self.baseline_up and not self.down_called)
                    or (self.down_called and self.baseline_leftover_after_down)
                )
                if not active:
                    return bh.ExecResult(0, "", "")
                return bh.ExecResult(0, "b1\nb2\n" if "ID" in fmt else "aegis-baseline-edge\naegis-baseline-app\n", "")
            if f"project={er.HARDENED_PROJECT}" in filt:
                if not self.hardened_running:
                    return bh.ExecResult(0, "", "")
                return bh.ExecResult(0, "h1\nh2\nh3\n" if "ID" in fmt else "aegis-edge\naegis-app\naegis-bastion\n", "")
        if args[:3] == ["docker", "network", "ls"]:
            filt = args[4] if len(args) > 4 else ""
            if f"project={er.BASELINE_PROJECT}" in filt:
                active = (self.leftover_baseline and not self.down_called) or (self.down_called and self.baseline_leftover_after_down)
                return bh.ExecResult(0, "aegis-baseline_baseline-net\n" if active else "", "")
            return bh.ExecResult(0, "", "")
        if args[:2] == ["docker", "inspect"]:
            if "b1" in args:
                return bh.ExecResult(0, _inspect_payload(er.BASELINE_PROJECT, [
                    ("edge-baseline", "healthy", {
                        "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                        "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                    }),
                    ("app", "healthy", {"3080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "3001"}]}),
                ]), "")
            if "h1" in args:
                return bh.ExecResult(0, _inspect_payload(er.HARDENED_PROJECT, [
                    ("edge", "healthy", {
                        "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                        "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                    }),
                    ("app", "healthy", {}),
                    ("bastion", "healthy", {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "2222"}]}),
                ]), "")
        if args[:2] == ["docker", "compose"] and "up" in args:
            if er.BASELINE_PROJECT in args:
                self.env_seen["baseline_up"] = dict(env)
                if self.baseline_up_fail:
                    return bh.ExecResult(1, "", "build failed")
                self.baseline_up = True
                self.open_ports = {8080, 8443, 3001}
                return bh.ExecResult(0, "", "")
            self.env_seen["hardened_up"] = dict(env)
            self.hardened_running = True
            self.hardened_phase = True
            self.open_ports = {8080, 8443, 2222}
            return bh.ExecResult(0, "", "")
        if args[:2] == ["docker", "compose"] and "down" in args:
            if er.BASELINE_PROJECT in args:
                self.down_called = True
                self.baseline_up = False
                if not self.baseline_leftover_after_down:
                    self.open_ports.discard(3001)
                self.open_ports.discard(8080)
                self.open_ports.discard(8443)
                return bh.ExecResult(1 if self.baseline_down_fail else 0, "", "down err" if self.baseline_down_fail else "")
            self.hardened_running = False
            self.open_ports = set()
            return bh.ExecResult(0, "", "")
        if len(args) > 2 and args[1].endswith("aegis_audit.py"):
            mode = args[args.index("--mode") + 1]
            out_json = Path(args[args.index("--out") + 1])
            out_md = Path(args[args.index("--md") + 1])
            self.env_seen[f"audit_{mode}"] = dict(env)
            if mode == "baseline":
                if self.baseline_audit_write:
                    payload = self.baseline_audit_json if self.baseline_audit_json is not None else _report_json("baseline")
                    out_json.write_text(payload, encoding="utf-8")
                    out_md.write_text("# before\n", encoding="utf-8")
                return bh.ExecResult(self.baseline_audit_rc, "", "")
            payload = self.hardened_audit_json if self.hardened_audit_json is not None else _report_json("hardened", ts="2026-12-23T00:05:00Z")
            out_json.write_text(payload, encoding="utf-8")
            out_md.write_text("# after\n", encoding="utf-8")
            return bh.ExecResult(self.hardened_audit_rc, "", "")
        return bh.ExecResult(1, "", f"unexpected: {args}")

    def deps(self) -> er.RunnerDeps:
        def leaf(host: str, port: int, timeout: float) -> tuple[str | None, str | None]:
            if self.hardened_phase and self.hardened_leaf_mismatch:
                return "0" * 64, None
            return FAKE_LEAF_SHA, None

        def waiter(cfg: bh.BaselineHealthConfig, *, snapshot_path: Path | None = None) -> bh.ReadinessResult:
            snap = {"ready": self.baseline_ready, "reason": "ready" if self.baseline_ready else "app unhealthy"}
            if snapshot_path is not None:
                bh.write_snapshot(snapshot_path, snap)
            return bh.ReadinessResult(ready=self.baseline_ready, reason=str(snap["reason"]), snapshot=snap)

        clock = {"now": 0.0}

        def sleeper(seconds: float) -> None:
            clock["now"] += max(seconds, 0.001)

        return er.RunnerDeps(
            run_cmd=self.run_cmd,
            tcp_probe=lambda h, p, t: (p in self.open_ports, "connected" if p in self.open_ports else "refused"),
            leaf_fingerprint=leaf,
            wait_baseline=waiter,
            monotonic=lambda: clock["now"],
            sleeper=sleeper,
            token_factory=lambda: BASELINE_FAKE_TOKEN,
        )


class EvidenceRunnerTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.state_home = Path(home.name)
        isolated = patch.object(Path, "home", return_value=self.state_home)
        isolated.start()
        self.addCleanup(isolated.stop)

    def run_round(self, repo, h, image="sha256:app-same", mode="evidence"):
        h.down_called = False
        h.build_id = image
        deps = h.deps()

        def run(args, env, timeout):
            result = h.run_cmd(args, env, timeout)
            if args[:2] == ["docker", "inspect"]:
                key = "baseline_up" if "b1" in args else "hardened_up"
                ref = h.env_seen.get(key, {}).get("APP_IMAGE")
                if ref:
                    items = json.loads(result.stdout)
                    items[1]["Image"] = h.tags[ref]
                    return bh.ExecResult(0, json.dumps(items), "")
            return result

        deps.run_cmd = run
        return er.run_workflow(mode, er.RunnerConfig(repo_root=repo), deps, base_env={})

    def test_failed_hardened_audit_reports_only_summary_and_check_ids(self):
        for invalid in (False, True):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                reports = repo / "reports"
                (reports / "run.json").write_bytes(b"previous receipt")
                prior = {p.name: p.read_bytes() for p in reports.iterdir()}
                payload = _report_json("hardened", changes={"NET-03": "fail", "LOG-01": "skip"},
                                       evidence_overrides={"NET-03": "sensitive raw evidence"})
                if invalid:
                    payload = payload.replace("NET-03", "untrusted-ID")
                h = _FakeHarness(hardened_audit_rc=1, hardened_audit_json=payload)
                rc, msg = self.run_round(repo, h)
                self.assertEqual(rc, 1, msg)
                self.assertIn("hardened audit returned exit 1", msg)
                self.assertNotIn("sensitive raw evidence", msg)
                self.assertNotIn("untrusted-ID", msg)
                if invalid:
                    self.assertIn("summary unavailable", msg)
                else:
                    self.assertIn("verdict=FAIL score=97/100 pass=32 fail=1 skip=1", msg)
                    self.assertIn("fail: NET-03", msg)
                    self.assertIn("skip: LOG-01", msg)
                self.assertEqual({p.name: p.read_bytes() for p in reports.iterdir()}, prior)

    def test_r22_restart_after_interrupted_sweep(self):
        a, b, c = [f"aegis-app-run:20261224t000000z-{n:08x}" for n in range(3)]
        image = "sha256:original"
        for state in ("missing", "reassigned", "removed"):
            for fault in ("timeout", "interrupt"):
                with self.subTest(state=state, fault=fault):
                    scope = f"{state}-{fault}"
                    h = _FakeHarness()
                    h.tags = {a: image, b: image, c: image}
                    er._retire_app_tags(h.deps(), {}, scope, {a: image}, a, True)
                    if state == "missing":
                        del h.tags[a]
                    elif state == "reassigned":
                        h.tags[a] = "sha256:other"

                    def fail_at_b(args, env, timeout):
                        if args[:3] == ["docker", "image", "ls"] and args[-1] == b:
                            if fault == "interrupt":
                                raise KeyboardInterrupt()
                            return bh.ExecResult(124, "", "", error="timeout")
                        return h.run_cmd(args, env, timeout)

                    deps = h.deps()
                    deps.run_cmd = fail_at_b
                    with self.assertRaises(KeyboardInterrupt if fault == "interrupt" else RuntimeError):
                        er._retire_app_tags(deps, {}, scope, {b: image}, None, True)
                    self.assertEqual(a in h.tags, state == "reassigned")
                    # A different owner recreates A with the very same ID.
                    h.tags[a] = image
                    before, remaining, removed = self._restart_sweep(scope, c, h.tags)
                    self.assertEqual(before, {b: image})
                    self.assertEqual(removed, [b])
                    self.assertEqual(remaining, {a: image, c: image})

    def _restart_sweep(self, scope, active, tags):
        child = subprocess.run(
            [sys.executable, "-B", "-c", """
import json, sys
from pathlib import Path
from unittest.mock import patch
from test_evidence_runner import _FakeHarness, er
home, scope, active, tags = sys.argv[1:]
h = _FakeHarness()
h.tags = json.loads(tags)
with patch.object(Path, "home", return_value=Path(home)):
    before = json.loads((Path.home() / ".aegis" / "image-tags" / (scope + ".json")).read_bytes())
    er._retire_app_tags(h.deps(), {}, scope, {active: h.tags[active]}, active, True)
    print(json.dumps([before, h.tags, [cmd[-1] for cmd in h.calls if cmd[1:3] == ["image", "rm"]]]))
""", str(self.state_home), scope, active, json.dumps(tags)],
            cwd=AUDIT_DIR, capture_output=True, text=True, timeout=15, check=True,
        )
        return json.loads(child.stdout)

    def test_r22_restart_after_lost_ownership_write_error(self):
        a, c = [f"aegis-app-run:20261224t000000z-{n:08x}" for n in (1, 3)]
        image = "sha256:original"
        replace = er.os.replace
        for state in ("missing", "reassigned"):
            for fault in ("before", "after", "persistent"):
                with self.subTest(state=state, fault=fault):
                    scope = f"{state}-{fault}"
                    ledger = self.state_home / ".aegis" / "image-tags" / f"{scope}.json"
                    h = _FakeHarness()
                    h.tags = {a: image, c: image}
                    er._retire_app_tags(h.deps(), {}, scope, {a: image}, a, True)
                    if state == "missing":
                        del h.tags[a]
                    else:
                        h.tags[a] = "sha256:other"
                    attempts = 0

                    def fail_write(src, dst):
                        nonlocal attempts
                        if dst == ledger and a not in json.loads(Path(src).read_bytes()):
                            attempts += 1
                            if fault == "persistent":
                                raise OSError("disk unavailable")
                            if attempts == 1:
                                if fault == "after":
                                    replace(src, dst)
                                raise PermissionError("temporary lock")
                        replace(src, dst)

                    with patch.object(er.os, "replace", fail_write), self.assertRaises(OSError):
                        er._retire_app_tags(h.deps(), {}, scope, {c: image}, c, True)
                    self.assertFalse(any(cmd[1:3] == ["image", "rm"] for cmd in h.calls))
                    h.tags[a] = image
                    before, remaining, removed = self._restart_sweep(scope, c, h.tags)
                    self.assertEqual(removed, [])
                    self.assertEqual(remaining, {a: image, c: image})
                    self.assertEqual(json.loads(ledger.read_bytes()), {c: image})
                    self.assertEqual(attempts, 2)
                    if fault != "persistent":
                        self.assertEqual(before, {c: image})

    def test_r22_persistent_write_error_preserves_workflow_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(baseline_ready=False)
            replace = er.os.replace

            def fail_relinquish(src, dst):
                if Path(dst).parent.name == "image-tags" and json.loads(Path(src).read_bytes()) == {}:
                    raise PermissionError("locked")
                replace(src, dst)

            with patch.object(er.os, "replace", fail_relinquish), patch.object(sys, "stderr", io.StringIO()) as err:
                rc, msg = self.run_round(repo, h)
            self.assertEqual(rc, 2)
            self.assertIn("baseline not ready", msg)
            self.assertIn("image tag cleanup deferred (PermissionError)", err.getvalue())
            self.assertFalse(any(cmd[1:3] == ["image", "rm"] for cmd in h.calls))
            self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())

    def test_r22_ledger_write_failure_blocks_removal(self):
        tag = "aegis-app-run:20261224t000000z-12345678"
        image = "sha256:original"
        replace = er.os.replace
        for case in ("before", "after", "io_error"):
            with self.subTest(case=case):
                h = _FakeHarness()
                h.tags[tag] = image
                ledger = self.state_home / ".aegis" / "image-tags" / (case + ".json")
                injected = False

                def interrupt_save(src, dst):
                    nonlocal injected
                    if not injected and dst == ledger and json.loads(Path(src).read_bytes()) == {}:
                        injected = True
                        if case == "io_error":
                            raise OSError()
                        if case == "after":
                            replace(src, dst)
                        raise KeyboardInterrupt()
                    replace(src, dst)

                with patch.object(er.os, "replace", interrupt_save):
                    with self.assertRaises(OSError if case == "io_error" else KeyboardInterrupt):
                        er._retire_app_tags(h.deps(), {}, case, h.tags.copy(), None, True)
                self.assertTrue(injected)
                self.assertFalse(any(cmd[1:3] == ["image", "rm"] for cmd in h.calls))
                self.assertEqual(json.loads(ledger.read_bytes()), {})

    def test_r22_uncertain_remove_never_reclaims_tag(self):
        tag = "aegis-app-run:20261224t000000z-12345678"
        image = "sha256:original"
        for case in ("timeout", "interrupt", "reassigned", "verify_timeout", "partial", "transport"):
            with self.subTest(case=case):
                h = _FakeHarness()
                h.tags[tag] = image
                ledger = self.state_home / ".aegis" / "image-tags" / (case + ".json")
                attempted = False

                def run(args, env, timeout):
                    nonlocal attempted
                    if args[1:3] == ["image", "rm"]:
                        self.assertNotIn(tag, json.loads(ledger.read_bytes()))
                        attempted = True
                        if case == "interrupt":
                            raise KeyboardInterrupt()
                        if case == "timeout":
                            return bh.ExecResult(124, "", "", error="timeout")
                        if case == "reassigned":
                            h.tags[tag] = "sha256:other"
                        if case == "transport":
                            return bh.ExecResult(1, "", "connection reset by peer")
                        return bh.ExecResult(1, "Untagged" if case == "partial" else "",
                                             "Error response from daemon: conflict: image in use")
                    if attempted and case == "verify_timeout":
                        return bh.ExecResult(124, "", "", error="timeout")
                    return h.run_cmd(args, env, timeout)

                deps = h.deps()
                deps.run_cmd = run
                try:
                    er._retire_app_tags(deps, {}, case, {tag: image}, None, True)
                except KeyboardInterrupt:
                    self.assertEqual(case, "interrupt")
                self.assertTrue(attempted)
                self.assertEqual(json.loads(ledger.read_bytes()), {})

    def test_r21_three_rounds(self):
        for ids in (("a", "a", "a"), ("a", "b", "b")):
            with self.subTest(ids=ids), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness()
                foreign = "aegis-app-run:20261224t000000z-12345678"
                h.tags[foreign] = "sha256:a"
                for image in ids:
                    rc, msg = self.run_round(repo, h, "sha256:" + image)
                    self.assertEqual(rc, 0, msg)
                    active = h.env_seen["hardened_up"]["APP_IMAGE"]
                    self.assertEqual(h.tags, {foreign: "sha256:a", active: "sha256:" + image})
                self.assertEqual(sum(c[:2] == ["docker", "build"] for c in h.calls), 3)

    def test_r21_defer_and_retry(self):
        for case in ("stopped", "timeout", "rm", "retag", "lost_record", "invalid_record", "verify_error"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness()
                self.assertEqual(self.run_round(repo, h)[0], 0)
                first = h.env_seen["hardened_up"]["APP_IMAGE"]
                if case == "stopped":
                    h.extra_refs.append(first)
                if case == "retag":
                    h.tags[first] = "sha256:foreign"
                if case == "lost_record":
                    for record in self.state_home.rglob("*.json"):
                        record.unlink()
                if case == "invalid_record":
                    for record in self.state_home.rglob("*.json"):
                        record.write_text('{"foreign:latest":"sha256:app-same"}')
                original = h.run_cmd

                def verify_error(args, env, timeout):
                    if args[:3] == ["docker", "image", "ls"] and args[-1] == first:
                        return bh.ExecResult(1, "", "", error="timeout")
                    return original(args, env, timeout)

                if case == "verify_error":
                    h.run_cmd = verify_error
                h.list_error = case == "timeout"
                h.retire_error = case == "rm"
                self.assertEqual(self.run_round(repo, h)[0], 0)
                self.assertIn(first, h.tags)
                h.run_cmd = original
                h.extra_refs.clear()
                h.list_error = h.retire_error = False
                self.assertEqual(self.run_round(repo, h)[0], 0)
                self.assertEqual(first in h.tags, case in ("retag", "lost_record", "invalid_record"))
                if case in ("retag", "lost_record", "invalid_record"):
                    self.assertFalse(any(c[:3] == ["docker", "image", "rm"] and c[-1] == first for c in h.calls))

    def test_r21_tag_collision_aborts_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            original = h.run_cmd

            def occupied(args, env, timeout):
                if args[:3] == ["docker", "image", "ls"]:
                    return bh.ExecResult(0, "sha256:foreign", "")
                return original(args, env, timeout)

            h.run_cmd = occupied
            rc, msg = self.run_round(repo, h)
            self.assertEqual(rc, 2, msg)
            self.assertFalse(any("build" in c or "down" in c or "rm" in c for c in h.calls))

    def test_r21_failure_retention(self):
        for case in ("baseline", "restore", "cleanup", "interrupt"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness()
                self.assertEqual(self.run_round(repo, h)[0], 0)
                first = h.env_seen["hardened_up"]["APP_IMAGE"]
                original = h.run_cmd
                h.baseline_ready = False
                h.baseline_down_fail = case == "cleanup"
                h.retire_error = case == "baseline"

                def faulty(args, env, timeout):
                    if case == "interrupt" and er.BASELINE_PROJECT in args and "down" in args:
                        raise KeyboardInterrupt()
                    if case == "restore" and er.HARDENED_PROJECT in args and "up" in args:
                        return bh.ExecResult(1, "", "")
                    return original(args, env, timeout)

                h.run_cmd = faulty
                rc, msg = self.run_round(repo, h, "sha256:new")
                self.assertEqual(rc, 130 if case == "interrupt" else 2, msg)
                self.assertIn("KeyboardInterrupt" if case == "interrupt" else "baseline not ready", msg)
                self.assertEqual(h.tags[h.saved_tag], "sha256:app-same")
                if case != "baseline":
                    self.assertIn(first, h.tags)
                else:
                    self.assertTrue(any(c[:3] == ["docker", "image", "rm"] for c in h.calls))
                if case == "restore":
                    self.assertIn("restore failed", msg)
                    protected = h.saved_tag
                    h.run_cmd = original
                    h.baseline_ready = True
                    self.assertEqual(self.run_round(repo, h)[0], 0)
                    self.assertEqual(h.tags[protected], "sha256:app-same")
                if case in ("cleanup", "interrupt"):
                    self.assertIn("CLEANUP FAILED", msg)


    def test_preflight_blocks_missing_docker_pki_dir_foreign_port_leftover_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            cfg = er.RunnerConfig(repo_root=repo)

            rc, msg = er.run_workflow("baseline", cfg, _FakeHarness(docker_missing=True).deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("Docker unavailable", msg)

            rc, msg = er.run_workflow("evidence", cfg, _FakeHarness(foreign_port_8080=True).deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("outside project aegis", msg)

            h_left = _FakeHarness(leftover_baseline=True)
            rc, msg = er.run_workflow("baseline", cfg, h_left.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("leftover aegis-baseline", msg)
            self.assertFalse(any("up" in c for c in h_left.calls))

            # Concurrency lock blocks second runner without touching reports.
            lock = repo / "reports" / er.LOCK_FILENAME
            lock.write_text("pid=999\n", encoding="utf-8")
            rc, msg = er.run_workflow("baseline", cfg, _FakeHarness().deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("already active", msg)
            lock.unlink()
            self.assertEqual((repo / "reports" / "after.json").read_text(encoding="utf-8"), "previous-good")

        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp), pki_is_dir=True)
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), _FakeHarness().deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("pki/out/edge/edge.crt", msg)
            self.assertIn("not a regular file", msg)

        # A leaf still in the old place (pki/out/edge.crt) is not accepted; certs moves it.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp), old_leaf_layout=True)
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), _FakeHarness().deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("pki/out/edge/edge.crt", msg)
            self.assertIn("certs", msg)

    def test_baseline_token_isolation_and_no_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 0, msg)
            self.assertNotIn(HARDENED_FAKE_TOKEN, msg)
            self.assertNotIn(BASELINE_FAKE_TOKEN, msg)
            self.assertEqual(h.env_seen["baseline_up"].get("BASELINE_API_TOKEN"), BASELINE_FAKE_TOKEN)
            self.assertNotIn("API_TOKEN", h.env_seen["baseline_up"])
            self.assertEqual(h.env_seen["audit_baseline"].get("API_TOKEN"), BASELINE_FAKE_TOKEN)
            self.assertEqual(h.env_seen["audit_hardened"].get("API_TOKEN"), HARDENED_FAKE_TOKEN)
            self.assertNotIn("BASELINE_API_TOKEN", h.env_seen["audit_hardened"])
            for name in ("before.json", "before.md", "after.json", "after.md", "score.md"):
                content = (repo / "reports" / name).read_text(encoding="utf-8")
                self.assertNotEqual(content, "previous-good", name)
                self.assertNotIn(HARDENED_FAKE_TOKEN, content)
                self.assertNotIn(BASELINE_FAKE_TOKEN, content)

    def test_baseline_failure_and_cleanup_error_preserve_both_reasons_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(baseline_audit_rc=2, baseline_down_fail=True, baseline_leftover_after_down=True)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("exited 2", msg)
            self.assertIn("CLEANUP FAILED", msg)
            self.assertIn("still present", msg)
            self.assertFalse(h.hardened_phase)
            self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

    def test_standalone_baseline_restores_hardened_only_if_originally_running(self) -> None:
        for initially_running in (False, True):
            with self.subTest(initially_running=initially_running), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(hardened_running=initially_running)
                rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
                self.assertEqual(rc, 0, msg)
                self.assertTrue(h.down_called)
                self.assertEqual(h.hardened_running, initially_running)
                self.assertNotEqual((repo / "reports" / "before.json").read_text(encoding="utf-8"), "previous-good")
                self.assertEqual((repo / "reports" / "after.json").read_text(encoding="utf-8"), "previous-good")

    def test_invalid_before_after_leaf_mismatch_and_low_delta_keep_previous_reports(self) -> None:
        cases = [
            ("baseline_unexpected_pass", dict(baseline_audit_rc=0), 1),
            ("baseline_missing_json", dict(baseline_audit_write=False), 2),
            ("baseline_missing_mandatory", dict(baseline_audit_json=_report_json("baseline", changes={"HDR-01": "pass"})), 1),
            ("partial_startup_fail", dict(baseline_up_fail=True), 2),
            ("health_timeout", dict(baseline_ready=False), 2),
            ("hardened_leaf_mismatch", dict(hardened_leaf_mismatch=True), 2),
            ("hardened_high_skip", dict(hardened_audit_json=_report_json("hardened", changes={"TLS-01": "skip"}, ts="2026-12-23T00:05:00Z")), 1),
            ("delta_39", dict(baseline_audit_json=_report_json("baseline", lost=37)), 1),
        ]
        for label, kwargs, expected_rc in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(**kwargs)
                rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
                self.assertEqual(rc, expected_rc, f"{label}: {msg}")
                self.assertTrue(h.down_called, f"{label}: cleanup must always run once started")
                self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")
                self.assertEqual((repo / "reports" / "after.json").read_text(encoding="utf-8"), "previous-good")

    def test_r7_rejects_compose_overrides_and_pins_project_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            rc, msg = er.run_workflow(
                "evidence", er.RunnerConfig(repo_root=repo), h.deps(),
                base_env={"COMPOSE_PROJECT_NAME": "other"},
            )
            self.assertEqual(rc, 2)
            self.assertIn("COMPOSE_PROJECT_NAME", msg)
            self.assertFalse(any("up" in c or "down" in c for c in h.calls))

            rc, msg = er.run_workflow(
                "baseline", er.RunnerConfig(repo_root=repo), h.deps(),
                base_env={"COMPOSE_FILE": "other.yaml"},
            )
            self.assertEqual(rc, 2)
            self.assertIn("COMPOSE_FILE", msg)
            self.assertFalse(any("up" in c or "down" in c for c in h.calls))

            (repo / ".env").write_text(
                f"API_TOKEN={HARDENED_FAKE_TOKEN}\nCOMPOSE_PROJECT_NAME=other\n", encoding="utf-8"
            )
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn(".env", msg)
            self.assertFalse(any("up" in c or "down" in c for c in h.calls))

            # Matching COMPOSE_PROJECT_NAME=aegis is allowed, pinned with -p, and stripped from child env.
            (repo / ".env").write_text(f"API_TOKEN={HARDENED_FAKE_TOKEN}\n", encoding="utf-8")
            h_ok = _FakeHarness(hardened_running=True)
            rc, msg = er.run_workflow(
                "evidence", er.RunnerConfig(repo_root=repo), h_ok.deps(),
                base_env={"COMPOSE_PROJECT_NAME": "aegis"},
            )
            self.assertEqual(rc, 0, msg)
            compose_mut = [c for c in h_ok.calls if c[:2] == ["docker", "compose"] and ("up" in c or "down" in c)]
            self.assertGreaterEqual(len(compose_mut), 4)
            for cmd in compose_mut:
                self.assertEqual(cmd[2], "-p", cmd)
                self.assertIn(cmd[3], (er.HARDENED_PROJECT, er.BASELINE_PROJECT), cmd)
            self.assertNotIn("COMPOSE_PROJECT_NAME", h_ok.env_seen["baseline_up"])
            self.assertNotIn("COMPOSE_PROJECT_NAME", h_ok.env_seen["hardened_up"])

    def test_r8_restores_hardened_on_baseline_failure_or_interrupt(self) -> None:
        cases = [
            ("up_fail", dict(hardened_running=True, baseline_up_fail=True), 2),
            ("health_timeout", dict(hardened_running=True, baseline_ready=False), 2),
            ("audit_exit_2", dict(hardened_running=True, baseline_audit_rc=2), 2),
            ("missing_before_json", dict(hardened_running=True, baseline_audit_write=False), 2),
        ]
        for label, kwargs, expected_rc in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(**kwargs)
                rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
                self.assertEqual(rc, expected_rc, f"{label}: {msg}")
                self.assertTrue(h.down_called)
                self.assertTrue(h.hardened_running, f"{label}: hardened must be restored when originally running")
                self.assertNotIn("audit_hardened", h.env_seen)
                self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

        # KeyboardInterrupt during baseline audit cleans up AND restores hardened cleanly.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            base_run = h.run_cmd

            def interrupt_on_baseline_audit(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if len(args) > 2 and args[1].endswith("aegis_audit.py") and "--mode" in args and args[args.index("--mode") + 1] == "baseline":
                    raise KeyboardInterrupt()
                return base_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = interrupt_on_baseline_audit
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 130)
            self.assertIn("KeyboardInterrupt", msg)
            self.assertTrue(h.down_called)
            self.assertTrue(h.hardened_running)
            self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())
            self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

        # Cleanup failure must NOT restore hardened over dirty baseline leftovers.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True, baseline_ready=False, baseline_leftover_after_down=True)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("CLEANUP FAILED", msg)
            self.assertIn("docs/BASELINE.md", msg)
            self.assertFalse(h.hardened_running, "must not restore hardened when baseline cleanup failed")

        # Originally stopped hardened stays stopped after baseline failure.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=False, baseline_ready=False)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertTrue(h.down_called)
            self.assertFalse(h.hardened_running)

        # Standalone baseline restore failure turns exit to 2 and preserves reports.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            base_run = h.run_cmd

            def fail_restore(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if args[:2] == ["docker", "compose"] and "up" in args and er.HARDENED_PROJECT in args:
                    return bh.ExecResult(1, "", "restore boom")
                return base_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = fail_restore
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("hardened restore failed", msg)
            self.assertEqual((repo / "reports" / "before.json").read_text(encoding="utf-8"), "previous-good")

        # R8: restore up=0 but services stopped, unhealthy, or missing port must fail and keep reports.
        restore_bad_cases = (
            ("stopped_after_up", "stopped"),
            ("unhealthy_after_up", "unhealthy"),
            ("missing_port_after_up", "missing_port"),
        )
        for label, flaw in restore_bad_cases:
            with self.subTest(restore_flaw=label), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(hardened_running=True, baseline_ready=False)
                orig_run = h.run_cmd
                restore_started = {"yes": False}

                def bad_restore_run(
                    args: list[str], env: dict[str, str], timeout: float, defect: str = flaw
                ) -> bh.ExecResult:
                    if args[:2] == ["docker", "compose"] and "up" in args and er.HARDENED_PROJECT in args:
                        restore_started["yes"] = True
                        h.hardened_running = True
                        return bh.ExecResult(0, "", "")
                    if restore_started["yes"] and args[:3] == ["docker", "ps", "-a"] and f"project={er.HARDENED_PROJECT}" in args[4]:
                        if defect == "stopped":
                            return bh.ExecResult(0, "", "")
                    res = orig_run(args, env, timeout)
                    if restore_started["yes"] and args[:2] == ["docker", "inspect"] and "h1" in args and res.returncode == 0:
                        items = json.loads(res.stdout)
                        if defect == "unhealthy":
                            items[0]["State"]["Health"]["Status"] = "unhealthy"
                        elif defect == "missing_port":
                            items[2]["NetworkSettings"]["Ports"] = {}
                        return bh.ExecResult(0, json.dumps(items), "")
                    return res

                deps = h.deps()
                deps.run_cmd = bad_restore_run
                cfg = er.RunnerConfig(repo_root=repo, ready_timeout_seconds=0.3, poll_interval_seconds=0.1)
                rc, msg = er.run_workflow("baseline", cfg, deps, base_env={})
                self.assertEqual(rc, 2, f"{label}: {msg}")
                self.assertIn("baseline not ready", msg, f"{label}: must keep original baseline error")
                self.assertIn("hardened restore failed", msg, f"{label}: must report restore readiness error")
                self.assertEqual((repo / "reports" / "before.json").read_text(encoding="utf-8"), "previous-good")
                self.assertEqual((repo / "reports" / "before.md").read_text(encoding="utf-8"), "previous-good")

        # Standalone baseline with restore up=0 but unhealthy must NOT publish before reports.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            orig_run = h.run_cmd
            restore_started = {"yes": False}

            def unhealthy_on_restore(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if args[:2] == ["docker", "compose"] and "up" in args and er.HARDENED_PROJECT in args:
                    restore_started["yes"] = True
                    h.hardened_running = True
                    return bh.ExecResult(0, "", "")
                res = orig_run(args, env, timeout)
                if restore_started["yes"] and args[:2] == ["docker", "inspect"] and "h1" in args and res.returncode == 0:
                    items = json.loads(res.stdout)
                    items[0]["State"]["Health"]["Status"] = "unhealthy"
                    return bh.ExecResult(0, json.dumps(items), "")
                return res

            deps = h.deps()
            deps.run_cmd = unhealthy_on_restore
            cfg = er.RunnerConfig(repo_root=repo, ready_timeout_seconds=0.3, poll_interval_seconds=0.1)
            rc, msg = er.run_workflow("baseline", cfg, deps, base_env={})
            self.assertEqual(rc, 2, msg)
            self.assertIn("hardened restore failed", msg)
            self.assertEqual((repo / "reports" / "before.json").read_text(encoding="utf-8"), "previous-good")
            self.assertEqual((repo / "reports" / "before.md").read_text(encoding="utf-8"), "previous-good")

    def test_r9_rejects_mismatched_or_empty_app_image_ids(self) -> None:
        cases = [
            ("different_hardened_image", "sha256:app-same", "sha256:different", "app image mismatch", False, True),
            ("empty_baseline_image", "", "sha256:app-same", "baseline app image ID is missing", False, False),
            ("empty_hardened_image", "sha256:app-same", "", "hardened app image ID is missing", False, True),
        ]
        for label, base_img, hard_img, expected_msg, expect_hard_audit, expect_base_audit in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(hardened_running=True)
                orig_run = h.run_cmd

                def patched_run(args: list[str], env: dict[str, str], timeout: float, bi: str = base_img, hi: str = hard_img) -> bh.ExecResult:
                    if args[:3] == ["docker", "image", "inspect"] and bi:
                        return bh.ExecResult(0, f"{bi}\n", "")
                    res = orig_run(args, env, timeout)
                    if args[:2] == ["docker", "inspect"] and res.returncode == 0:
                        items = json.loads(res.stdout)
                        for obj in items:
                            if obj["Config"]["Labels"]["com.docker.compose.project"] == er.BASELINE_PROJECT:
                                obj["Image"] = bi
                            elif h.hardened_phase and obj["Config"]["Labels"]["com.docker.compose.project"] == er.HARDENED_PROJECT:
                                obj["Image"] = hi
                        return bh.ExecResult(0, json.dumps(items), "")
                    return res

                deps = h.deps()
                deps.run_cmd = patched_run
                rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
                self.assertEqual(rc, 2, f"{label}: {msg}")
                self.assertIn(expected_msg, msg)
                self.assertEqual("audit_baseline" in h.env_seen, expect_base_audit)
                self.assertEqual("audit_hardened" in h.env_seen, expect_hard_audit)
                self.assertTrue(h.down_called)
                self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

        # Verify shared app build happens once and both stacks receive identical APP_IMAGE with --no-build.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=False)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 0, msg)
            app_builds = [c for c in h.calls if c[:2] == ["docker", "build"]]
            self.assertEqual(len(app_builds), 1, "app image must be built once per run")
            base_app_tag = h.env_seen["baseline_up"]["APP_IMAGE"]
            hard_app_tag = h.env_seen["hardened_up"]["APP_IMAGE"]
            self.assertEqual(base_app_tag, hard_app_tag)
            for c in h.calls:
                if c[:2] == ["docker", "compose"] and "build" in c:
                    self.assertNotIn("app", c[c.index("build") + 1 :], f"compose must not rebuild app: {c}")
                if c[:2] == ["docker", "compose"] and "up" in c:
                    self.assertIn("--no-build", c, f"compose up must use --no-build: {c}")

    def test_r10_blocks_timeout_evidence_before_hardened_audit(self) -> None:
        timeout_before = _report_json(
            "baseline",
            evidence_overrides={cid: "connection timeout" for cid in compare.REQUIRED_BASELINE_FAIL_IDS},
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True, baseline_audit_json=timeout_before)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 1)
            self.assertIn("non-conclusive baseline evidence", msg)
            self.assertNotIn("audit_hardened", h.env_seen)
            self.assertTrue(h.hardened_running, "hardened must be restored after rejected baseline")
            self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

    def test_r11_hardened_readiness_enforces_shared_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness()
            clock = {"now": 0.0}
            timeouts_seen: list[float] = []
            orig_run = h.run_cmd

            def slow_hardened_run(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if h.hardened_phase and args[:2] in (["docker", "ps"], ["docker", "inspect"]):
                    timeouts_seen.append(timeout)
                    clock["now"] += 1.0
                return orig_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = slow_hardened_run
            deps.monotonic = lambda: clock["now"]
            deps.sleeper = lambda s: clock.__setitem__("now", clock["now"] + s)
            rc, msg = er.run_workflow(
                "evidence",
                er.RunnerConfig(repo_root=repo, ready_timeout_seconds=0.5, poll_interval_seconds=0.1),
                deps,
                base_env={},
            )
            self.assertEqual(rc, 2)
            self.assertIn("hardened readiness timeout", msg)
            self.assertIn("deadline", msg)
            self.assertNotIn("audit_hardened", h.env_seen)
            self.assertEqual(len(timeouts_seen), 1)
            self.assertAlmostEqual(timeouts_seen[0], 0.5, places=6)
            self.assertEqual((repo / "reports" / "score.md").read_text(encoding="utf-8"), "previous-good")

    def test_r12_wait_ports_closed_requires_refused_and_retries_inconclusive(self) -> None:
        for label, results, expected_ok, expected_text in (
            ("connected", [(True, "connected")], False, "3001:connected"),
            ("refused", [(False, "refused")], True, "closed"),
            ("timeout", [(False, "timeout")], False, "3001:timeout"),
            ("os_error", [(False, "os_error:13")], False, "3001:os_error:13"),
            ("timeout_then_refused", [(False, "timeout"), (False, "refused")], True, "closed"),
        ):
            with self.subTest(label=label):
                clock = {"now": 0.0}
                idx = {"n": 0}

                def probe(host: str, port: int, timeout: float, seq: list[tuple[bool, str]] = results) -> tuple[bool, str]:
                    pos = min(idx["n"], len(seq) - 1)
                    idx["n"] += 1
                    return seq[pos]

                deps = er.RunnerDeps(
                    tcp_probe=probe,
                    monotonic=lambda: clock["now"],
                    sleeper=lambda s: clock.__setitem__("now", clock["now"] + max(s, 0.1)),
                )
                ok, reason = er._wait_ports_closed(deps, (3001,), 2.0, 0.5)
                self.assertEqual(ok, expected_ok, f"{label}: {reason}")
                self.assertIn(expected_text, reason)

        # Preflight rejects inconclusive 3001 timeout without mutating Compose.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness()
            deps = h.deps()
            deps.tcp_probe = lambda host, port, timeout: (False, "timeout") if port == 3001 else (False, "refused")
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("inconclusive", msg)
            self.assertFalse(any("up" in c or "down" in c for c in h.calls))

        # R12: probe timeout matches P5 (3.0s) in both preflight and _wait_ports_closed, capped by deadline.
        self.assertGreaterEqual(er.TCP_PROBE_TIMEOUT_SECONDS, 3.0)
        seen_timeouts: list[float] = []

        def recording_probe(host: str, port: int, timeout: float) -> tuple[bool, str]:
            seen_timeouts.append(timeout)
            return (False, "refused") if timeout >= 2.5 else (False, "timeout")

        deps_ok = er.RunnerDeps(tcp_probe=recording_probe)
        ok, reason = er._wait_ports_closed(deps_ok, (3001,), 5.0, 0.2)
        self.assertTrue(ok, reason)
        self.assertGreaterEqual(seen_timeouts[0], 2.9)

        seen_cap: list[float] = []
        er._wait_ports_closed(
            er.RunnerDeps(
                tcp_probe=lambda h, p, t: (seen_cap.append(t), (False, "refused"))[1],
                monotonic=lambda: 0.0,
                sleeper=lambda s: None,
            ),
            (3001,),
            1.2,
            0.2,
        )
        self.assertAlmostEqual(seen_cap[0], 1.2, places=6)

        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness()
            preflight_timeouts: list[float] = []
            deps = h.deps()
            deps.tcp_probe = lambda host, port, timeout: (preflight_timeouts.append(timeout), (False, "refused"))[1]
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 0, msg)
            self.assertTrue(all(t >= 3.0 for t in preflight_timeouts), preflight_timeouts)

    def test_r13_invalid_utf8_and_midway_write_failure_preserve_all_prior_bytes(self) -> None:
        names = ("before.json", "before.md", "after.json", "after.md", "score.md")
        for corrupt_name in names:
            with self.subTest(corrupt=corrupt_name), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp) / "stage"
                dest = Path(tmp) / "dest"
                stage.mkdir()
                dest.mkdir()
                sources = []
                prior = {}
                for name in names:
                    src = stage / name
                    dst = dest / name
                    src.write_bytes(b"\xff" if name == corrupt_name else b"new-content\n")
                    old_bytes = b"\xffold-" + name.encode("ascii")
                    dst.write_bytes(old_bytes)
                    prior[name] = old_bytes
                    sources.append((src, dst))
                ok, err = er._atomic_publish(sources)
                self.assertFalse(ok)
                self.assertIn("invalid UTF-8", err or "")
                for name in names:
                    self.assertEqual((dest / name).read_bytes(), prior[name], f"{name} must stay untouched")

        # Midway write failure rolls back already-written files byte-for-byte.
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            dest = Path(tmp) / "dest"
            stage.mkdir()
            dest.mkdir()
            sources = []
            prior = {}
            for name in names:
                src = stage / name
                dst = dest / name
                src.write_bytes(b"new-" + name.encode("ascii"))
                old_bytes = b"\xffold-" + name.encode("ascii")
                dst.write_bytes(old_bytes)
                prior[name] = old_bytes
                sources.append((src, dst))

            orig_writer = er._atomic_write_bytes
            calls = {"n": 0}

            def flaky_writer(path: Path, data: bytes) -> None:
                calls["n"] += 1
                if calls["n"] == 4:
                    raise OSError("disk full")
                orig_writer(path, data)

            er._atomic_write_bytes = flaky_writer
            try:
                ok, err = er._atomic_publish(sources)
            finally:
                er._atomic_write_bytes = orig_writer

            self.assertFalse(ok)
            self.assertIn("publish failed", err or "")
            for name in names:
                self.assertEqual((dest / name).read_bytes(), prior[name], f"{name} must roll back byte-for-byte")

        # Full workflow with corrupt after.md returns exit 2, keeps all 5 files, releases lock.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness()
            orig_run = h.run_cmd

            def corrupt_after_md(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                res = orig_run(args, env, timeout)
                if len(args) > 2 and args[1].endswith("aegis_audit.py") and "--mode" in args and args[args.index("--mode") + 1] == "hardened":
                    Path(args[args.index("--md") + 1]).write_bytes(b"\xff")
                return res

            deps = h.deps()
            deps.run_cmd = corrupt_after_md
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("invalid UTF-8", msg)
            self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())
            for name in names:
                self.assertEqual((repo / "reports" / name).read_bytes(), b"previous-good", name)

    def test_r14_persists_receipt_archive_and_invalidates_stale_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h_ev = _FakeHarness(hardened_running=True)
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h_ev.deps(), base_env={})
            self.assertEqual(rc, 0, msg)

            reports = repo / "reports"
            receipt = json.loads((reports / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["kind"], "evidence_pair")
            self.assertIn("started_at_utc", receipt)
            self.assertIn("completed_at_utc", receipt)
            self.assertLessEqual(receipt["started_at_utc"], receipt["completed_at_utc"])
            self.assertEqual(receipt["tool"], {"name": p5.TOOL_NAME, "version": p5.TOOL_VERSION})
            self.assertEqual(receipt["baseline_app_image"], receipt["hardened_app_image"])
            self.assertEqual(receipt["baseline_leaf_sha256"], receipt["hardened_leaf_sha256"])

            # Re-comparing the published reports directory reproduces identical score.md.
            original_score = (reports / "score.md").read_text(encoding="utf-8")
            recheck_out = Path(tmp) / "recheck.md"
            self.assertEqual(compare.main([str(reports), "--out", str(recheck_out)]), 0)
            self.assertEqual(recheck_out.read_text(encoding="utf-8"), original_score)

            # Archive directory under reports/runs/<run_id>/ also reproduces identical score.md.
            ev_archive = reports / "runs" / receipt["run_id"]
            self.assertTrue((ev_archive / "run.json").is_file())
            arch_out = Path(tmp) / "arch.md"
            self.assertEqual(compare.main([str(ev_archive), "--out", str(arch_out)]), 0)
            self.assertEqual(arch_out.read_text(encoding="utf-8"), original_score)

            # Standalone baseline marks reports/run.json as baseline_only so stale mixed pairs are rejected.
            h_base = _FakeHarness(hardened_running=True)
            rc2, msg2 = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), h_base.deps(), base_env={})
            self.assertEqual(rc2, 0, msg2)
            base_receipt = json.loads((reports / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(base_receipt["kind"], "baseline_only")
            self.assertEqual(compare.main([str(reports), "--out", str(Path(tmp) / "stale.md")]), 2)

            # Earlier evidence archive stays valid and intact.
            self.assertEqual(compare.main([str(ev_archive), "--out", str(Path(tmp) / "ev2.md")]), 0)

            # Tampering with published file invalidates archive comparison.
            (ev_archive / "after.json").write_text(
                (ev_archive / "after.json").read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            self.assertEqual(compare.main([str(ev_archive), "--out", str(Path(tmp) / "tampered.md")]), 2)

    def test_r16_interrupt_during_cleanup_never_restores_over_unverified_baseline(self) -> None:
        # 1. KeyboardInterrupt at baseline compose down (before down executes).
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            orig_run = h.run_cmd

            def interrupt_down(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if args[:2] == ["docker", "compose"] and "down" in args and er.BASELINE_PROJECT in args:
                    raise KeyboardInterrupt()
                return orig_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = interrupt_down
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 130, msg)
            self.assertTrue(h.baseline_up)
            self.assertFalse(h.hardened_running, "must never start hardened while baseline is still up")
            self.assertIn("CLEANUP FAILED", msg)
            self.assertIn("docs/BASELINE.md", msg)

        # 2. KeyboardInterrupt during post-down resource inspection (persistent failure keeps blocked).
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            orig_run = h.run_cmd

            def interrupt_ps_after_down(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if h.down_called and args[:3] == ["docker", "ps", "-a"] and er.BASELINE_PROJECT in " ".join(args):
                    raise KeyboardInterrupt()
                return orig_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = interrupt_ps_after_down
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 130, msg)
            self.assertFalse(h.hardened_running, "must not restore hardened when resource verification was interrupted")
            self.assertIn("CLEANUP FAILED", msg)

        # 3. Single interrupt during post-down inspection where recheck confirms clean restores safely.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True)
            orig_run = h.run_cmd
            fired = {"ps": False}

            def interrupt_ps_once(args: list[str], env: dict[str, str], timeout: float) -> bh.ExecResult:
                if h.down_called and not fired["ps"] and args[:3] == ["docker", "ps", "-a"] and er.BASELINE_PROJECT in " ".join(args):
                    fired["ps"] = True
                    raise KeyboardInterrupt()
                return orig_run(args, env, timeout)

            deps = h.deps()
            deps.run_cmd = interrupt_ps_once
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 130, msg)
            self.assertTrue(h.hardened_running, "recheck verified clean so hardened may restore")
            self.assertNotIn("CLEANUP FAILED", msg)

        # 4. KeyboardInterrupt during port 3001 release wait blocks restore.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True, baseline_leftover_after_down=True)
            deps = h.deps()
            orig_probe = deps.tcp_probe

            def interrupt_port_probe(host: str, port: int, timeout: float) -> tuple[bool, str]:
                if h.down_called and port == er.BASELINE_APP_PORT:
                    raise KeyboardInterrupt()
                return orig_probe(host, port, timeout)

            deps.tcp_probe = interrupt_port_probe
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 130, msg)
            self.assertFalse(h.hardened_running, "must not restore hardened when port release check was interrupted")
            self.assertIn("CLEANUP FAILED", msg)

    def test_interrupt_during_setup_releases_owned_resources(self):
        for step in ("lock", "build", "tag"):
            with self.subTest(step=step), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(hardened_running=True)
                deps = h.deps()
                write = er.os.write

                def write_lock(fd, data):
                    result = write(fd, data)
                    if step == "lock" and data.startswith(b"pid="):
                        raise KeyboardInterrupt()
                    return result

                def run(args, env, timeout):
                    res = h.run_cmd(args, env, timeout)
                    if args[:2] == ["docker", step]:
                        raise KeyboardInterrupt()
                    return res

                deps.run_cmd = run
                with patch.object(er.os, "write", write_lock):
                    rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env={})
                self.assertEqual(rc, 130, msg)
                self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())
                self.assertFalse(any("down" in cmd for cmd in h.calls))
                removed = [cmd[-1] for cmd in h.calls if cmd[:3] == ["docker", "image", "rm"]]
                self.assertEqual(len(removed), ("lock", "build", "tag").index(step))

    def test_r17_rollback_failure_keeps_interrupt_and_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness()
            replace = er.os.replace
            target = repo / "reports" / "after.json"
            interrupted = False

            def faulty_replace(src, dst):
                nonlocal interrupted
                if dst == target and interrupted:
                    raise OSError()
                replace(src, dst)
                if dst == target:
                    interrupted = True
                    raise KeyboardInterrupt()

            with patch.object(er.os, "replace", faulty_replace):
                rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 130, msg)
            self.assertIn("rollback failed (after.json:OSError)", msg)
            self.assertEqual((repo / "reports" / "before.json").read_bytes(), b"previous-good")
            self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())

    def test_cleanup_failure_retains_original_image_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True, baseline_down_fail=True)
            rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
            self.assertEqual(rc, 2)
            self.assertIn(h.saved_tag, msg)
            self.assertIn(h.saved_tag, h.tags)
            self.assertFalse(h.hardened_phase)

    def test_r19_uncertain_down(self):
        for case in ("unchanged", "partial", "gone", "foreign", "unknown", "replaced"):
            for interrupt in (False, True):
                with self.subTest(case=case, interrupt=interrupt), tempfile.TemporaryDirectory() as tmp:
                    repo = _make_repo(Path(tmp))
                    h = _FakeHarness(hardened_running=True)
                    deps = h.deps()
                    stopping = False

                    def run(args, env, timeout):
                        nonlocal stopping
                        if er.HARDENED_PROJECT in args and "down" in args:
                            stopping = True
                            if case not in ("unchanged", "partial", "replaced"):
                                h.run_cmd(args, env, timeout)
                            if case == "foreign":
                                h.open_ports.add(2222)
                            if interrupt:
                                raise KeyboardInterrupt()
                            return bh.ExecResult(1, "", "")
                        if stopping and not h.hardened_phase:
                            if case == "unknown" and "ps" in args:
                                return bh.ExecResult(1, "", "")
                            if case == "replaced" and "h1" in args:
                                items = json.loads(h.run_cmd(args, env, timeout).stdout)
                                items[1]["Id"] = "another-container"
                                return bh.ExecResult(0, json.dumps(items), "")
                            if case == "partial" and "h1" in args:
                                items = json.loads(h.run_cmd(args, env, timeout).stdout)
                                items[1]["State"].update(Status="exited", Running=False)
                                return bh.ExecResult(0, json.dumps(items), "")
                        return h.run_cmd(args, env, timeout)

                    deps.run_cmd = run
                    rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env={})
                    self.assertEqual(rc, 130 if interrupt else 2, msg)
                    self.assertIn("KeyboardInterrupt" if interrupt else "exit 1", msg)
                    self.assertEqual(h.hardened_phase, case in ("partial", "gone"), msg)
                    if case in ("foreign", "unknown", "replaced"):
                        self.assertIn("recovery", msg)
                    self.assertNotIn("baseline_up", h.env_seen)
                    self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())

    def test_r20_evidence_then_standalone_with_different_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            cfg = er.RunnerConfig(repo_root=repo)
            h = _FakeHarness()
            rc, msg = er.run_workflow("evidence", cfg, h.deps(), base_env={})
            self.assertEqual(rc, 0, msg)
            previous = h.env_seen["hardened_up"]["APP_IMAGE"]
            h.down_called = False
            deps = h.deps()

            def next_run(args, env, timeout):
                result = h.run_cmd(args, env, timeout)
                if args[:3] == ["docker", "image", "inspect"] and args[-1].startswith("aegis-app-run:"):
                    return bh.ExecResult(0, "sha256:new-build", "")
                if "b1" in args:
                    return bh.ExecResult(0, result.stdout.replace("sha256:app-same", "sha256:new-build"), "")
                return result

            deps.run_cmd = next_run
            rc, msg = er.run_workflow("baseline", cfg, deps, base_env={"APP_IMAGE": "stale"})
            self.assertEqual(rc, 0, msg)
            self.assertNotEqual(previous, h.env_seen["baseline_up"]["APP_IMAGE"])
            self.assertEqual(h.saved_image, "sha256:app-same")
            self.assertEqual(h.env_seen["hardened_up"]["APP_IMAGE"], h.saved_tag)

    def test_restore_failure_preserves_failed_hardened_start_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_repo(Path(tmp))
            h = _FakeHarness(hardened_running=True, hardened_leaf_mismatch=True)
            deps = h.deps()

            def run(args, env, timeout):
                if "up" in args and env.get("APP_IMAGE", "").startswith("aegis-app-restore:"):
                    return bh.ExecResult(1, "", "")
                result = h.run_cmd(args, env, timeout)
                if "h1" in args and not h.hardened_phase:
                    return bh.ExecResult(0, result.stdout.replace("sha256:app-same", "sha256:prior"), "")
                return result

            deps.run_cmd = run
            rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), deps, base_env={})
            self.assertEqual(rc, 2)
            self.assertIn("leaf certificate mismatch", msg)
            self.assertIn("hardened restore failed", msg)

    def test_r20_prior_image(self):
        for case in ("missing_default", "stale_default", "baseline_error", "wrong_restored", "tag_changed"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                h = _FakeHarness(hardened_running=True, baseline_ready=case != "baseline_error")
                deps = h.deps()
                prior = "sha256:prior-run"

                def run(args, env, timeout):
                    res = h.run_cmd(args, env, timeout)
                    if case == "tag_changed" and args[:3] == ["docker", "image", "inspect"] and res.stdout == prior:
                        return bh.ExecResult(0, "sha256:other", "")
                    if "h1" in args:
                        items = json.loads(res.stdout)
                        if not h.hardened_phase or (case != "wrong_restored" and
                                h.env_seen["hardened_up"].get("APP_IMAGE") == getattr(h, "saved_tag", "-")):
                            items[1]["Image"] = prior
                        return bh.ExecResult(0, json.dumps(items), "")
                    return res

                deps.run_cmd = run
                env = {} if case == "missing_default" else {"APP_IMAGE": "stale"}
                rc, msg = er.run_workflow("baseline", er.RunnerConfig(repo_root=repo), deps, base_env=env)
                self.assertEqual(rc, 0 if case.endswith("default") else 2, msg)
                if case == "tag_changed":
                    self.assertFalse(any("down" in cmd for cmd in h.calls))
                else:
                    self.assertEqual(getattr(h, "saved_image", None), prior)
                    self.assertEqual(h.env_seen["hardened_up"]["APP_IMAGE"], h.saved_tag)
                if rc:
                    self.assertEqual((repo / "reports" / "before.json").read_bytes(), b"previous-good")

    def test_r17_keyboard_interrupt_during_publish_rolls_back_root_and_archive(self) -> None:
        names = ("before.json", "before.md", "after.json", "after.md", "score.md", "run.json")
        total_writes = len(names) * 2
        for interrupt_at in range(1, 2 * total_writes + 1):
            with self.subTest(interrupt_at=interrupt_at), tempfile.TemporaryDirectory() as tmp:
                repo = _make_repo(Path(tmp))
                (repo / "reports" / "run.json").write_bytes(b"previous-receipt")
                prior = {name: (repo / "reports" / name).read_bytes() for name in names}
                h = _FakeHarness(hardened_running=True)
                orig_writer = er.os.replace
                writes = {"n": 0}

                def interrupting_writer(src, dst):
                    if repo / "reports" not in Path(dst).parents:
                        return orig_writer(src, dst)
                    writes["n"] += 1
                    if writes["n"] == interrupt_at:
                        raise KeyboardInterrupt()
                    orig_writer(src, dst)
                    if writes["n"] + total_writes == interrupt_at:
                        raise KeyboardInterrupt()

                er.os.replace = interrupting_writer
                try:
                    rc, msg = er.run_workflow("evidence", er.RunnerConfig(repo_root=repo), h.deps(), base_env={})
                finally:
                    er.os.replace = orig_writer

                self.assertEqual(rc, 130, f"write {interrupt_at}: {msg}")
                self.assertIn("KeyboardInterrupt", msg)
                self.assertFalse((repo / "reports" / er.LOCK_FILENAME).exists())
                for name in names:
                    self.assertEqual((repo / "reports" / name).read_bytes(), prior[name], f"{name} @ {interrupt_at}")
                runs_dir = repo / "reports" / "runs"
                if runs_dir.exists():
                    self.assertEqual(list(runs_dir.iterdir()), [], f"no partial archive allowed @ {interrupt_at}")


if __name__ == "__main__":
    unittest.main()
