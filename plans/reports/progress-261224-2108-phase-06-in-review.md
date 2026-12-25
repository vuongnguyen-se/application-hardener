# Progress: Phase 6 built and reviewed (2026-12-24 21:08)

State as of 24 Dec 21:08 (UTC+7). This follows `progress-261224-1017-phases-1-5-merged.md`;
only the changes since that note are listed here.

## What changed today

**Dev B**
- Built Phase 6 on `dev-b/feat/p06-baseline-evidence` (41 commits; 23 Dec 18:09 to 22:21 and
  24 Dec 16:27 to 17:55). It contains:
  - the insecure `edge-baseline/` (P6-01) and `compose.baseline.yaml` (P6-02);
  - baseline mode in the audit (P6-03);
  - `audit/evidence_runner.py` behind `baseline` and `evidence` (P6-04 to P6-06);
  - `audit/compare.py`, which writes `reports/score.md` (P6-07);
  - `docs/BASELINE.md` (P6-08);
  - 80 new unit tests (116 in total).
- No PR is open yet. The branch needs `main` merged in first.
- No reviews on PRs #11, #12 or #13 yet. PR #9 is still waiting for Dev A's fixes.

**Dev A**
- 10:19: opened PR #13 (this progress record).
- Evening: reviewed and ran Phase 6 on Windows and on a clean Linux host. See
  `review-261224-2108-phase-06-baseline-evidence.md`, posted for Dev B as issue #14.
  - The Linux evidence run went from 33 to 100 (PASS 34/34), a gain of +67 against the 40 target.
  - Teardown, Ctrl-C recovery and a deterministic `score.md` were all confirmed.
  - On Windows the baseline works, but the hardened audit fails here because of local Postgres
    and MySQL services on 5432 and 3306 (NET-03). That is a host issue.
- 22:29: pushed the README evidence section and the generated reports on
  `dev-a/docs/p06-readme-evidence` for Dev B (issue #14 comment).
- 23:38: fixed 3 of Dev B's 4 points on PR #9 (`a89796f` unprotected-main wording, `f4cf1ce` both
  owners on shared files, `f2c74ca` decision 14 pending link), replied and re-requested review.
  The High item (private reporting channel) waits for a repo admin to enable private
  vulnerability reporting.

Checked 25 Dec 10:26: no activity from Dev B overnight; private reporting is still off.

## Where things are

| Phase | Owner | State |
|-------|-------|-------|
| 1-5 | A, B | Merged. |
| 6 Baseline evidence | B | Built and verified. Review: 4 items before merge (merge `main`; say why a failed hardened audit failed; README evidence block; remove the stale snapshot from `docs/BASELINE.md`). |
| 7 Docs, threat model, observability | A | PR #9 has changes requested. PR #11 is waiting for review. P7-01/02/05/07 can start once Phase 6 lands. |
| 8 CI, Ansible, release | Both | Not started. The CI workflow is still on the other device. |

Task board: unchanged at 33/70 ticked on `main`. P6-01..07 are done in code but not merged.

## What is left (changes from the morning note)

### Dev B
1. Phase 6: fix the 4 review items in issue #14, merge `main`, and open the PR.
2. Review PRs #11, #12 and #13.
3. Tick P5 in `TASKS.md` and set the phase-03/05 plan files to done. This can go in the Phase 6 PR.

### Dev A
1. Review the Phase 6 PR when it opens.
2. PR #9: 3 of 4 items fixed. The last one needs private vulnerability reporting enabled
   (Settings, then Security), then a `SECURITY.md` edit.
3. Push the CI workflow from the other device.

## Decisions

- The README evidence block uses Dev A's clean Linux run (33 → 100, rerun with the same
  result). The section and the three generated reports are on `dev-a/docs/p06-readme-evidence`
  (`b5bfe46`, on top of `279457d`), for Dev B to fast-forward into the Phase 6 branch. See the
  issue #14 comment.
