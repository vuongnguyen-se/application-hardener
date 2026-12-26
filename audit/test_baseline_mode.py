"""Unit and regression tests for P5 baseline-mode alignment (P6-03.1..P6-03.3)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "audit"
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import aegis_audit  # noqa: E402
import checks_isolation  # noqa: E402
import checks_logs  # noqa: E402
import checks_net  # noqa: E402


def _container(
    cid: str,
    name: str,
    project: str,
    service: str,
    *,
    running: bool = True,
    health: str = "healthy",
    ports: dict[str, list[dict[str, str]] | None] | None = None,
    networks: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "Id": cid,
        "Name": f"/{name}",
        "Config": {
            "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.service": service,
            }
        },
        "State": {
            "Running": running,
            "Status": "running" if running else "exited",
            "Health": {"Status": health},
        },
        "NetworkSettings": {
            "Ports": ports or {},
            "Networks": networks or {},
        },
    }


def _multi_project_docker(containers: list[dict[str, object]], net_internal: dict[str, bool] | None = None):
    net_map = net_internal or {}

    def runner(args: list[str], timeout: float) -> aegis_audit.ExecResult:
        if args[:2] == ["ps", "-a"]:
            project = ""
            for arg in args:
                if arg.startswith("label=com.docker.compose.project="):
                    project = arg.split("=", 2)[2]
            ids = [
                str(c["Id"])
                for c in containers
                if c["Config"]["Labels"].get("com.docker.compose.project") == project  # type: ignore[index]
            ]
            return aegis_audit.ExecResult(0, "\n".join(ids) + ("\n" if ids else ""), "")
        if args[0] == "inspect":
            wanted = set(args[1:])
            matched = [c for c in containers if c["Id"] in wanted]
            return aegis_audit.ExecResult(0, json.dumps(matched), "")
        if args[:2] == ["network", "inspect"]:
            name = args[2]
            if name in net_map:
                return aegis_audit.ExecResult(0, json.dumps([{"Name": name, "Internal": net_map[name]}]), "")
            return aegis_audit.ExecResult(1, "", "not found")
        if args[0] == "exec":
            target = args[1]
            if "wget" in args:
                return aegis_audit.ExecResult(0, '{"status":"ok"}', "  HTTP/1.1 200 OK\n")
            if "cat" in args:
                return aegis_audit.ExecResult(0, f'127.0.0.1 - - "GET / HTTP/1.1" 200 10 "{target}"\n', "")
            if "fail2ban-client" in args:
                return aegis_audit.ExecResult(0, "Status for the jail: sshd\nCurrently failed: 0\nCurrently banned: 0\n", "")
        return aegis_audit.ExecResult(1, "", "unexpected command")

    return runner


def _two_project_fixture(reverse: bool = False) -> list[dict[str, object]]:
    items = [
        _container(
            "h-edge",
            "aegis-edge",
            "aegis",
            "edge",
            ports={
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
            },
            networks={"aegis_app-net": {}},
        ),
        _container("h-app", "aegis-app", "aegis", "app", networks={"aegis_app-net": {}}),
        _container(
            "h-bas",
            "aegis-bastion",
            "aegis",
            "bastion",
            ports={"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "2222"}]},
            networks={"aegis_app-net": {}},
        ),
        _container(
            "b-edge",
            "aegis-baseline-edge",
            "aegis-baseline",
            "edge-baseline",
            ports={
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
            },
            networks={"aegis-baseline_baseline-net": {}},
        ),
        _container(
            "b-app",
            "aegis-baseline-app",
            "aegis-baseline",
            "app",
            ports={"3080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "3001"}]},
            networks={"aegis-baseline_baseline-net": {}},
        ),
    ]
    return list(reversed(items)) if reverse else items


class BaselineModeTests(unittest.TestCase):
    def test_p6_03_1_selects_correct_project_regardless_of_order(self) -> None:
        nets = {"aegis_app-net": True, "aegis-baseline_baseline-net": False}
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                docker = _multi_project_docker(_two_project_fixture(reverse=reverse), nets)
                base_cfg = aegis_audit.config_from_args(aegis_audit.build_parser().parse_args(["--mode", "baseline"]))
                base_ctx = aegis_audit.AuditContext(config=base_cfg, docker_runner=docker)
                self.assertEqual(base_ctx.resolved_container(base_cfg.app_container), "aegis-baseline-app")
                self.assertEqual(base_ctx.resolved_container(base_cfg.edge_container), "aegis-baseline-edge")
                iso02_status, iso02_ev = checks_isolation.check_iso_02(base_ctx)
                self.assertEqual(iso02_status, "fail")
                self.assertIn("aegis-baseline_baseline-net", iso02_ev)

                with tempfile.TemporaryDirectory() as tmp:
                    ca = Path(tmp) / "ca.crt"
                    ca.write_text("dummy", encoding="utf-8")
                    hard_cfg = aegis_audit.config_from_args(
                        aegis_audit.build_parser().parse_args(["--mode", "hardened", "--ca", str(ca)])
                    )
                    hard_ctx = aegis_audit.AuditContext(config=hard_cfg, docker_runner=docker)
                    self.assertEqual(hard_ctx.resolved_container(hard_cfg.app_container), "aegis-app")
                    self.assertEqual(hard_ctx.resolved_container(hard_cfg.bastion_container), "aegis-bastion")

    def test_p6_03_1_duplicate_and_missing_containers_report_skip(self) -> None:
        dup_fixture = _two_project_fixture() + [
            _container("b-app-2", "aegis-baseline-app-2", "aegis-baseline", "app")
        ]
        base_cfg = aegis_audit.config_from_args(aegis_audit.build_parser().parse_args(["--mode", "baseline"]))
        ctx = aegis_audit.AuditContext(
            config=base_cfg,
            docker_runner=_multi_project_docker(dup_fixture),
            tcp_probe=lambda h, p, t: (p in (8080, 8443), "connected" if p in (8080, 8443) else "refused"),
        )
        self.assertEqual(checks_net.check_net_01(ctx)[0], "skip")
        self.assertEqual(checks_net.check_net_02(ctx)[0], "skip")
        self.assertEqual(checks_isolation.check_iso_02(ctx)[0], "skip")

        # Missing app service in baseline must skip NET-02 (cannot prove isolation).
        missing_app = [c for c in _two_project_fixture() if c["Id"] != "b-app"]
        ctx_miss = aegis_audit.AuditContext(
            config=base_cfg,
            docker_runner=_multi_project_docker(missing_app),
            tcp_probe=lambda h, p, t: (p in (8080, 8443), "connected" if p in (8080, 8443) else "refused"),
        )
        status, ev = checks_net.check_net_02(ctx_miss)
        self.assertEqual(status, "skip")
        self.assertIn("missing", ev)

    def test_p6_03_2_mode_expectations_and_omitted_bastion(self) -> None:
        base_cfg = aegis_audit.config_from_args(aegis_audit.build_parser().parse_args(["--mode", "baseline"]))
        docker = _multi_project_docker(_two_project_fixture(), {"aegis-baseline_baseline-net": False})
        ctx = aegis_audit.AuditContext(
            config=base_cfg,
            docker_runner=docker,
            tcp_probe=lambda h, p, t: (p in (8080, 8443, 3001), "connected" if p in (8080, 8443, 3001) else "refused"),
        )
        self.assertEqual(checks_net.check_net_01(ctx)[0], "fail")
        n2_status, n2_ev = checks_net.check_net_02(ctx)
        self.assertEqual(n2_status, "fail")
        self.assertIn("3001", n2_ev)
        n4_status, n4_ev = checks_net.check_net_04(ctx)
        self.assertEqual(n4_status, "fail")
        self.assertIn("absent", n4_ev)
        self.assertEqual(checks_isolation.check_iso_01(ctx), ("skip", "bastion omitted in baseline mode"))
        self.assertEqual(checks_logs.check_log_03(ctx), ("skip", "bastion omitted in baseline mode"))

        # Rogue listener on 2222 in baseline mode must still fail NET-04.
        rogue_ctx = aegis_audit.AuditContext(
            config=base_cfg,
            docker_runner=docker,
            tcp_probe=lambda h, p, t: (p in (8080, 8443, 2222), "connected" if p in (8080, 8443, 2222) else "refused"),
        )
        self.assertEqual(checks_net.check_net_04(rogue_ctx)[0], "fail")

    def test_p6_03_3_cli_defaults_and_hardened_rejects_insecure_without_overwriting(self) -> None:
        base_cfg = aegis_audit.config_from_args(aegis_audit.build_parser().parse_args(["--mode", "baseline"]))
        self.assertEqual(base_cfg.app_port, 3001)
        self.assertEqual(base_cfg.project, "aegis-baseline")
        self.assertEqual(base_cfg.out_json, Path("reports/before.json"))
        self.assertEqual(base_cfg.out_md, Path("reports/before.md"))
        self.assertEqual(base_cfg.bastion_container, "")

        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ca.crt"
            out_json = Path(tmp) / "after.json"
            out_md = Path(tmp) / "after.md"
            ca.write_text("dummy", encoding="utf-8")
            out_json.write_text("keep-json", encoding="utf-8")
            out_md.write_text("keep-md", encoding="utf-8")

            rc = aegis_audit.main([
                "--mode", "hardened", "--insecure", "--ca", str(ca),
                "--out", str(out_json), "--md", str(out_md),
            ])
            self.assertEqual(rc, 2)
            self.assertEqual(out_json.read_text(encoding="utf-8"), "keep-json")
            self.assertEqual(out_md.read_text(encoding="utf-8"), "keep-md")

        reg = aegis_audit.build_default_registry()
        self.assertEqual(len(reg.ordered()), 34)
        self.assertEqual(sum(aegis_audit.SEVERITY_WEIGHTS[c.severity] for c in reg.ordered()), 96)


if __name__ == "__main__":
    unittest.main()
