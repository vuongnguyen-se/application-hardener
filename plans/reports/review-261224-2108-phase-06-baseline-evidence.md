# Review: Phase 6 baseline vs hardened evidence (2026-12-24 21:08)

Reviewer: Dev A. Branch `dev-b/feat/p06-baseline-evidence` at `279457d` (41 commits, pushed
24 Dec 17:55). No PR is open yet.

## Verdict

**It works. A few changes are needed before merging.** On a clean Linux host, `make evidence`
produced a complete, valid pair:

- the baseline scored **33** and the hardened stack **100 (PASS, 34/34)**, a gain of **+67** points
  against the 40-point target;
- all 7 required baseline failures were present with real evidence;
- teardown, interrupt handling and determinism all behaved as the plan asks.

Four items block the merge, and a few more are suggestions.

## What was run

| Where | Command | Result |
|-------|---------|--------|
| Windows 11, Python 3.12 | `python -m unittest discover -s audit -p "test_*.py"` | 116/116 pass. No test writes to `~/.aegis`. |
| Windows 11, Docker 29.6 | `.\aegis.ps1 baseline` | Exit 0 in 72 s. Baseline score 30, verdict FAIL. All 7 required IDs (NET-02, TLS-01, TLS-02, HDR-01, HDR-08, HTTP-01, HTTP-04) fail with protocol evidence. The baseline containers and network are gone, 3001 is closed, and the hardened stack was restored healthy. |
| Windows 11 | `.\aegis.ps1 evidence` | Exit 1: the hardened audit got FAIL (97/100). The cause is this host, not Phase 6 (see item 2). |
| Linux (docker:29-dind, user `dev` UID 1000, fresh copy of tracked files) | `make up`, then `make evidence` twice | Both exit 0 in about 41 s. Before 33 → after 100 PASS, +67. The two `score.md` files differ only in the `Generated (UTC)` line. No baseline leftovers, 3001 closed, hardened stack healthy. |
| Same | Ctrl-C (SIGINT) at 14 s (baseline running) and at 22 s | Both exit 130 with "interrupted by user". The baseline was removed and the hardened stack restored healthy. The published `reports/score.md` and `run.json` stayed as they were. |

Plan success criteria:

| Check | Result |
|-------|--------|
| Hardened > baseline by >= 40 | Met: +67 (Linux). |
| Baseline fails HDR-01, TLS-01/02, NET-02, HTTP-01, HTTP-04, HDR-08 | Met (Windows and Linux). |
| Hardened verdict PASS | Met on Linux (34/34). On Windows it is blocked by the host (item 2). |
| No baseline leftovers, 3001 released | Met after every run, including the interrupted ones. |
| Deterministic `score.md` | Met: only the timestamp line differs. |
| Fixture has fake values only | Met: `edge-baseline/site/env.fixture` is synthetic, and `.dockerignore` allowlists only 4 files. |

This also covers the retest of the Phase 5 HTTP 429 follow-up (`a771cd1`) that
`docs/BASELINE.md` asks for: the hardened audit is 34/34 with it included.

## Must fix before merge

1. **Merge `main` into the branch.** It conflicts in 9 files (`Makefile`, `aegis.ps1`,
   `audit/*.py`, `docs/AUDIT.md`), only because PR #6 was squash-merged. The `main` tree is
   byte-identical to the PR #6 head `0b043cc`, so the exact resolution is to take this
   branch's side of every conflicted file. Then open the PR.
2. **A failed hardened audit must say why.** On Windows, local Postgres (5432) and MySQL (3306)
   services made NET-03 fail. That is correct behaviour for the audit. But `evidence` only
   printed `hardened audit returned exit 1 (expected PASS / exit 0)`. It then deleted the staging
   directory, so no `after.json` survived to show which check failed. Print the audit's summary
   line and the non-passing IDs, or keep the failed `after.{json,md}` under
   `reports/runs/<run_id>/` marked as failed. Either way, keep the published pair untouched.
3. **P6-08 is not done.** The README evidence block is missing. Fill it from a generated run,
   and say which host produced it. The baseline score depends on the host: it was 30 on Windows
   and 33 on Linux, because NET-03 sees whatever datastores the host runs. The Linux run above
   can serve as the accepted run, or rerun it on WSL.
4. **Remove the stale snapshot from `docs/BASELINE.md`.** Section 1 records one moment in time:
   the "currently running WSL stack", "a771cd1 is local only", the `BLOCKED` list and the
   pending confirmations. That belongs in a `plans/reports/` note, not in a lasting runbook.
   Once it moves, BASELINE.md starts at the warning and the 34-ID matrix.

## Suggestions (not blocking)

5. **Size.** The plan estimated 5 hours. The runner is 1,327 lines, `run_workflow` alone is about
   660 lines, and the tests add 1,516 lines. The per-user image-tag record in
   `~/.aegis/image-tags/` is state outside the repo that a reader must understand to trust
   cleanup. It works and is well tested, so this is not a blocker. A follow-up could split
   `run_workflow` into baseline, hardened and publish steps. It could also drop the record in
   favour of one fixed `aegis-app-run` tag for each project.
6. **Internal labels in lasting files.** `R4`, `R21`, `P6-01.1` and similar appear in
   `docs/BASELINE.md`, comments and commit subjects. A reader of the runbook cannot resolve them.
   Describe the behaviour instead.
7. **`compose.baseline.yaml` comment.** "host 3000 belongs to an unrelated local stack" describes
   one machine. "3001 avoids the common dev port 3000" is enough.
8. **A leftover tag after `baseline` alone.** A standalone `baseline` run leaves an
   `aegis-app-restore:<run-id>` tag behind, which `docs/BASELINE.md` explains. Say in the command
   table that the next `evidence` run retires it.

## Answers to Dev B's open questions

- **NET-01 failing on the baseline because of 3001:** agreed. The baseline publishes the app on
  the host, and that is exactly the exposure NET-01 exists to catch.
- **LOG-02 failing on the plain-text log:** agreed. The baseline cannot correlate an
  authenticated request, and that missing correlation is the control. The evidence text should
  also say that no token was found in the log, so the fail is not read as a leak.
