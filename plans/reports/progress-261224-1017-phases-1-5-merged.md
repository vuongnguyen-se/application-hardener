# Progress: Phases 1-5 merged, Phase 7 docs in review (2026-12-24 10:17)

State as of 24 Dec 10:17 (UTC+7). Nothing changed on GitHub overnight. This replaces the
"Next" lists in `handoff-261222-2337-phase-04-in-review.md` and
`handoff-261223-0931-phase-07-docs-pr.md` (on the PR #9 branch).

## Where things are

| Phase | Owner | State |
|-------|-------|-------|
| 1 Foundation | A | Merged. |
| 2 Edge & TLS | A | Merged: PR #1 (22 Dec). |
| 3 App behind proxy | B | Merged: PR #3 (22 Dec). |
| 4 Bastion & SSH | A | Merged: PR #7 (23 Dec 17:55, by Dev B). Issues #5 and #8 closed. |
| 5 Audit harness | B | Merged: PR #6 (23 Dec 18:07, by Dev A). Issue #10 closed. `.\aegis.ps1 audit`: 34/34, score 100, PASS. |
| 6 Baseline evidence | B | Not started. **Now unblocked** (needed P4 + P5); it is the critical path. |
| 7 Docs, threat model, observability | A | PR #9 (P7-06, P7-08): Dev B requested changes. PR #11 (P7-04): waiting for review. 8 tasks left, mostly blocked on P6. |
| 8 CI, Ansible, release | Both | Not started. |

Task board (`TASKS.md` on `main`): 33/70 ticked. P5-01..09 are merged but not ticked yet
(Dev B, see below), so 42/70 are done. P7-04/06/08 are in open PRs, so 45/70 once those land.

Open PRs:

| PR | Author | State |
|----|--------|-------|
| #9 P7-06/P7-08 `DECISIONS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODEOWNERS` | A | Changes requested by Dev B (4 items, below). Mergeable. |
| #11 P7-04 `docs/THREAT-MODEL.md` (STRIDE, all 34 checks mapped, 4 proposed checks) | A | Review requested from Dev B. Mergeable. |
| #12 fix(edge): mount only the edge certificate and key (threat model finding F1) | A | Review requested from Dev B. Mergeable. **Security fix:** before it, the edge could read `id_ed25519` (the `ops` SSH key) and `ca.key`. |

## What happened yesterday (23 Dec)

**Dev A**
- 09:31: opened PR #9 (P7-06 `DECISIONS.md` with 22 decisions; P7-08 `SECURITY.md` and the final `CONTRIBUTING.md`; `CODEOWNERS` routing fix).
- 11:01: reviewed Phase 5 and filed issue #10. It has 12 items, including false FAILs/skips on Windows (`localhost` delay, refused ports read as timeouts, the egress probe) and "a skipped critical check must not PASS".
- 11:02: `9d76a5a` on PR #7, adding `SHELL ... pipefail` to `bastion/Dockerfile` for hadolint DL4006.
- 18:07: re-checked PR #6 on Windows (36/36 unit tests, audit 34/34 score 100, no false FAIL on re-run), approved and merged it.
- 18:18: opened PR #11 (P7-04 threat model).
- 18:22: opened PR #12 (fix for threat-model finding F1).

**Dev B**
- 17:34: `1647d62` on PR #6 fixed the #10 items and added 9 regression tests.
- 17:55: re-reviewed PR #7 on Ubuntu WSL as UID 1000 with real Docker, then approved and merged it:
  - fresh `make up` and certs-first both worked, and a repeated start kept the key;
  - `restart` repaired a missing `authorized_keys` and refused a directory;
  - HTTPS and SSH to the app worked.
- 17:57: `0b043cc` merged `main` (Phase 4) into PR #6, keeping the Phase 4 and audit commands.
- 18:13: reviewed PR #9 and requested changes.

## What is left

### Dev A
1. **PR #9, answer Dev B's review**, item by item:
   - **High:** `SECURITY.md` asks for private reports, but the repo is public and GitHub
     private vulnerability reporting is off. Enable it (repo admin: Settings, then Security)
     and link it.
   - **Medium:** `CONTRIBUTING.md` and `CODEOWNERS` explain the manual merge rule as if the repo
     were private. Say instead that `main` is currently unprotected (protection is available
     on a public repo).
   - **Medium:** `CODEOWNERS` gives shared paths (`Makefile`, `aegis.ps1`, the `compose.yaml`
     app block, `/.github/`) only one owner. List both maintainers in explicit rules after the
     broad patterns, and document manual review for shared sections.
   - **Low:** decision 14 should mark the threat-model link as pending (or point to PR #11).
2. After #9, #11 and #12 merge: merge `main` into any open Dev A branch.
3. After P6-06 (`reports/after.json`): P7-01 `logwatch.py` (Lane B code, Dev A reviews the
   docs part), P7-02 `traffic`, P7-05 `RUNBOOK.md` (8 executed procedures), P7-07
   `DOCKER-UFW.md`.
4. After P6-08: P7-03 `ARCHITECTURE.md`, P7-10 and P7-11 observability profile, then P7-09
   README final pass.
5. Phase 8 (A): P8-01 CI lint jobs, P8-02 CI smoke, P8-05 and P8-06 Ansible role and docs,
   P8-09 scheduled audit. The P8-01 CI workflow (8 lint and test jobs) was built on the other
   device on 23 Dec and passes locally. It is not on GitHub yet: pushing a workflow file needs
   the GitHub `workflow` permission on that device's token. Grant it, push, and open the CI PR.

### Dev B
1. **Review PR #11 and PR #12**, then re-review PR #9 once Dev A pushes the fixes.
2. Follow-up from the PR #6 approval: tick P5-01..P5-09 in `TASKS.md`, and set
   `phase-05-audit-harness.md` and `phase-03-app-behind-proxy.md` to `status: done`.
3. **Phase 6** (critical path, 8 tasks):
   - P6-01 insecure `edge-baseline/`, P6-02 `compose.baseline.yaml`, P6-03 baseline
     expectations, P6-04 `aegis.ps1 baseline`;
   - P6-05 `before.json`, P6-06 `after.json`, P6-07 `compare.py` producing `score.md`, P6-08
     README evidence and `BASELINE.md`.
4. Phase 8 (B): P8-03 gitleaks, P8-04 trivy gate, P8-07 `DEMO.md`, P8-08 changelog and the
   `v0.1.0` tag.
5. The threat model (PR #11) proposes 4 new audit checks for Lane B: ISO-04 container
   hardening, ISO-05 bastion egress, ISO-06 no extra private key in the edge, NET-05 `sshd -T`.

### Order of work

```
P6-01..04 -> P6-05/06 -> P6-07 -> P6-08
                 |                  |
     P7-01, P7-02, P7-05, P7-07   P7-03, P7-10, P7-11 -> P7-09 -> P8-01, P8-05, P8-07 -> ... -> P8-08 v0.1.0
```

## Loose ends

- Stale remote branches to delete once Dev B agrees:
  - `backup/dev-a/p04-bastion-ssh-261222`;
  - merged branches `dev-a/feat/p02-edge-hardening`, `dev-a/feat/p04-bastion-ssh`,
    `dev-b/feat/p03-app`, `dev-b/feat/p05-audit-harness`;
  - superseded `NguyenTrung1375/phase-3`.
- PR #6 was approved from both `vuong-shuttlerock` and `vuongnguyen-se`. Use only
  `vuongnguyen-se` for Dev A reviews and pushes.

## Open questions

- Who enables GitHub private vulnerability reporting (repo admin setting) for `SECURITY.md`?
- When will the CI workflow branch be pushed from the other device (needs the `workflow` scope)?
