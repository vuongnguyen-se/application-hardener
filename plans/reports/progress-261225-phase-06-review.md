# Phase 6 review follow-up, 25 December 2026

[Review and Linux results](https://github.com/vuongnguyen-se/application-hardener/issues/14)
follow the [24 December update](progress-261224-2108-phase-06-in-review.md).

- The Phase 6 branch includes the README and generated evidence from Dev A at
  `b5bfe46`. The clean Linux run on `279457d` scored 33 to 100 (+67), with all 34
  hardened checks passing. This run included the HTTP 429 follow-up.
- The branch incorporates main at `edc498d`. Its tree matched `0b043cc`.
  The merge preserved the Phase 6 versions of all nine conflicted files.
- On Windows, local database listeners caused NET-03 to fail. The runner now
  prints the validated summary and non-passing IDs before removing staging files.
  NET-01 includes the exposed app port. LOG-02 distinguishes a missing request
  ID from an observed token leak.
- Phases 3 and 5 merged through PRs #3 and #6. Phase 6 awaits review on the
  updated branch. The CI workflow in PR #15 passed five jobs on its own branch.
  Phase 6 still needs its own checks. The [CI pull request](https://github.com/vuongnguyen-se/application-hardener/pull/15)
  marks the lint task complete and Phase 8 in progress.
- GitHub now reports private vulnerability reporting enabled. PR #9 links
  to the private reporting form and assigns shared files to both owners.
  PR #11 maps all 34 current audit IDs. Both await review.
- Coordinate the certificate path change in PR #12 with both the baseline
  leaf mounts and the runner preflight before combining the branches.

## Archived input snapshot

The following notes describe the earlier implementation checkout. They are
historical, including the blockers and branch status. Use the
[current runbook](../../docs/BASELINE.md) for setup and recovery.

### Original input reconciliation

Branch: `dev-b/feat/p06-baseline-evidence` branched from `a771cd194fb992ec70236f2259eb11cb4e19dea5`
(keeping `dev-b/feat/p05-audit-harness` untouched at `a771cd1`).

### Phase 1–5 SHAs and status

| Phase | Commit / Merge SHA | Board / PR Reference | Status |
| --- | --- | --- | --- |
| P1 | `5936def` (`v0.0.1-skeleton`) | P1-01..P1-08 | Merged in `main` |
| P2 | `2ed948b` (merged via `8082cb0`) | PR #1, P2-09 `[x]` | Merged in `main` |
| P3 | `7e2322e` (merged via `6a626a3`) | PR #3, P3-01..P3-08 `[x]` | Merged in `main` |
| P4 | `0050741` | PR #7, P4-05 `[x]` | Merged in `main` |
| P5 (PR #6) | `0b043cc` (squash-merged to `origin/main` as `edc498d`) | PR #6, P5-07 `[ ]` | Squash-merged on `origin/main` (`edc498d`); Dev A verified 36/36 unit and 34/34 audit (score 100, PASS) on `0b043cc`; board checkboxes pending |
| P5 (follow-up) | `a771cd1` | Issue #10 item #8 | Local on `dev-b/feat/p05-audit-harness` (not pushed; not yet in `origin/main` `edc498d`; requires separate retest beyond `0b043cc`) |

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

- `Makefile` and `aegis.ps1` (originally merged in `0b043cc` with a placeholder `audit:baseline` exiting `2`; on this Phase 6 branch both wrappers now invoke `audit/evidence_runner.py` for `baseline`, `audit:baseline` alias, and `evidence`).
- `audit/checks_http.py`, `audit/test_audit.py`, `docs/AUDIT.md` (only diff between `origin/main` `edc498d` and `a771cd1`: Issue #10 item #8 HTTP 429 recovery classification).
- When opening the Phase 6 PR, sync `dev-b/feat/p06-baseline-evidence` with `origin/main` after the `a771cd1` follow-up lands.

### Resolved Phase 5 decisions (R5)

Dev A confirmed in [Issue #10 comment #7990215640](https://github.com/vuongnguyen-se/application-hardener/issues/10#issuecomment-7990215640)
(2026-12-23) that **Phase 6 is unblocked**:

- **Item #4 (critical skip forces `FAIL`)**: agreed (already documented in `docs/AUDIT.md`).
- **Item #12 (one item per run in the 500-item store)**: accepted as a documented lab limitation.
- **Full-stack verification scope**: Dev A's 36/36 unit + 34/34 audit (score 100, `PASS`) applies to **`0b043cc`** (`edc498d`). The local HTTP 429 follow-up **`a771cd1`** (Issue #10 item #8) still requires its own review/retest after landing on `main`.
- **Housekeeping leftover**: tick `P5-01..P5-09` in `TASKS.md` and set `phase-05-audit-harness.md` to `status: done` in the follow-up PR.

### Live integration blockers (`BLOCKED`)

Implementation of Sprints A–E (`P6-01`..`P6-08` code, runner, wrappers, comparator, and runbook)
is present on this branch. Official default-port evidence collection (`.\aegis.ps1 evidence` /
`make evidence`) and final `README.md` publication are currently **`BLOCKED`** on:

1. **No generated local `.env` or `pki/out/`** (`ca.crt`, `edge.crt`, `edge.key`, `authorized_keys`) in this worktree.
2. **Incomplete running stack**: the currently running WSL Docker stack contains `aegis-edge` (publishing `127.0.0.1:8080` only, no `8443`) and `aegis-app`, without `aegis-bastion`. Tests must not disturb it.
3. **P5 follow-up drift**: `a771cd1` is local only, not yet included in `origin/main` (`edc498d`), and has no 34/34 full-stack retest yet (34/34 belongs to `0b043cc`).
4. **Pending official default-port run and Dev A alignment**: `README.md` evidence block waits for default-port `reports/after.md`, `reports/score.md`, and `reports/run.json` plus Dev A confirmation on `NET-01` (`3001`) and `LOG-02` (plain-text log).
