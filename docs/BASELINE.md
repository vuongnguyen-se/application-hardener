# Aegis Baseline Lab (Deliberately Insecure, Lab-Only)

> **WARNING: DO NOT DEPLOY `compose.baseline.yaml` OR `edge-baseline/` TO A PUBLIC, SHARED, OR PRODUCTION HOST.**
>
> This configuration disables TLS, header, method, rate-limit, dotfile, and network-isolation
> controls on purpose so Phase 6 can compare an unhardened baseline against the hardened Aegis
> edge using the same application source and leaf certificate. All bindings stay on loopback
> (`127.0.0.1`), and all fixture data is synthetic with no real secrets.

## 1. Input Reconciliation (P6-01.1)

Branch: `dev-b/feat/p06-baseline-evidence` branched from `a771cd194fb992ec70236f2259eb11cb4e19dea5`
(keeping `dev-b/feat/p05-audit-harness` untouched at `a771cd1`).

### Phase 1–5 SHAs and status

| Phase | Commit / Merge SHA | Board / PR Reference | Status |
| --- | --- | --- | --- |
| P1 | `5936def` (`v0.0.1-skeleton`) | P1-01..P1-08 | Merged in `main` |
| P2 | `2ed948b` (merged via `8082cb0`) | PR #1, P2-09 `[x]` | Merged in `main` |
| P3 | `7e2322e` (merged via `6a626a3`) | PR #3, P3-01..P3-08 `[x]` | Merged in `main` |
| P4 | `0050741` | PR #7, P4-05 `[x]` | Merged in `main` |
| P5 (PR #6) | `0b043cc` (squash-merged to `origin/main` as `edc498d`) | PR #6, P5-07 `[ ]` | Squash-merged on `origin/main` (`edc498d`); board checkboxes pending |
| P5 (follow-up) | `a771cd1` | Issue #10 item #8 | Local on `dev-b/feat/p05-audit-harness` (not pushed; not yet in `origin/main` `edc498d`) |

### Required components present on this branch

| Component | Path(s) | Presence | Notes |
| --- | --- | --- | --- |
| `app` | `app/Dockerfile`, `app/server.js`, `app/package.json` | Present | Zero-dependency Node API, internal port `3080` |
| `edge` | `edge/Dockerfile`, `edge/nginx.conf`, `edge/conf.d/`, `edge/snippets/` | Present | Hardened unprivileged Nginx (`8080`/`8443`) |
| `bastion` | `bastion/Dockerfile`, `bastion/entrypoint.sh`, `bastion/sshd_config`, `bastion/jail.local` | Present | Key-only OpenSSH + fail2ban (`2222`) |
| `audit` | `audit/aegis_audit.py`, `audit/checks_*.py`, `audit/test_audit.py` | Present | 34 checks, Python stdlib only |
| `certs` | `pki/gen-certs.sh`, `aegis.ps1 certs`, `Makefile certs` | Present | Script tracked; generated `pki/out/` is gitignored |
| `keys` | `pki/ensure-keys.sh`, `aegis.ps1 keys`, `Makefile keys` | Present | Script tracked; generated `pki/out/` is gitignored |

`docker compose config --services` (with placeholder `API_TOKEN`) reports `app`, `bastion`, and `edge`.

### Merge / sync files carried across P4 and P5

- `Makefile` and `aegis.ps1` (merged in `0b043cc`: keeps `prepare`, PKI/keys, `ssh`, `brute`, `unban`, `audit`, and placeholder `audit:baseline` exiting `2`).
- `audit/checks_http.py`, `audit/test_audit.py`, `docs/AUDIT.md` (only diff between `origin/main` `edc498d` and `a771cd1`: Issue #10 item #8 HTTP 429 recovery classification).
- When opening the Phase 6 PR, sync `dev-b/feat/p06-baseline-evidence` with `origin/main` after the `a771cd1` follow-up lands.

### Live integration blockers (`BLOCKED`)

Design, matrix, fixtures, Compose isolation, and offline tests are unblocked in Sprint A. Live
end-to-end evidence collection (Sprint C) is currently **`BLOCKED`** on:

1. **No generated local `.env` or `pki/out/`** (`ca.crt`, `edge.crt`, `edge.key`, `authorized_keys`) in this worktree.
2. **Incomplete running stack**: the currently running WSL Docker stack contains `aegis-edge` (publishing `127.0.0.1:8080` only, no `8443`) and `aegis-app`, without `aegis-bastion`. Sprint A must not disturb it.
3. **P5 follow-up drift**: `a771cd1` is local only and not yet included in `origin/main` (`edc498d`).
4. **Pending Dev A sign-off on P5 items #4 and #12**: critical-skip verdict handling (#4) and `POST /api/items` slot usage in the 500-item store (#12).
5. **Sprint B–E not yet implemented**: baseline audit-mode alignment (`P6-03`), runner/wrappers (`P6-04`), live `before`/`after` capture (`P6-05`/`P6-06`), `audit/compare.py` (`P6-07`), and final README evidence table (`P6-08`).
