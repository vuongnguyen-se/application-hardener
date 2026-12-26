# Progress, 25 December 2026 (evening)

Follows the [24 December evening update](progress-261224-2108-phase-06-in-review.md).

## Merged today

| PR | What | Lane |
|----|------|------|
| #9 | Decisions, security policy, contributing guide (P7-06, P7-08) | A |
| #11 | STRIDE threat model mapped to audit IDs (P7-04) | A |
| #13 | Progress notes after Phases 4 and 5 | A |
| #15 | CI: hadolint, `nginx -t`, shellcheck, Python compile, audit unit tests (P8-01) | A |
| #18 | Base images: official `nginx:1.30-alpine-slim` as UID 101, Alpine 3.24, `apk upgrade` at build | A |

PR #18 came from the advisory image scan in PR #17. On the same CI runner, the
edge went from 78 HIGH/CRITICAL findings (nginx 1.27.5 on Alpine 3.21.3, end of
life) to 0, and the bastion from 2 to 0. The audit stayed at 100/100 (34/34). SSH
key login and the fail2ban ban still worked. `nginx-unprivileged` had no build
with the nginx 1.30.7 HTTP/2 fixes, so the edge now uses the official image and
sets `USER 101` itself (decision 1 in `docs/DECISIONS.md`).

## Ready to merge (Dev B), re-reviewed at 22:52

- **PR #16, Phase 6 baseline evidence** at `ba83f20`. Both requested changes are done:
  `main` (with #15 and #18) is merged in, so CI now runs (5/5 green), and P6-01 to
  P6-08 are ticked, with the phase file set to `done` and plan row 6 set to
  "Done (PR #16)". The Docker test now skips when Docker Desktop is stopped, and
  the long README line is wrapped.
- **PR #17, gitleaks and trivy gates (P8-03, P8-04)** at `b778cb9`. The bastion
  `DS-0002` exception is now worded as accepted (threat model E4, decision 16).
  The `edge-baseline/Dockerfile` exception was added for the deliberately root
  baseline. All 8 CI jobs pass.

Both PRs merge cleanly. Either order works now that #17 carries the baseline
exception. Merging #17 first means #16's final run also covers the new scans.

## Open

- **PR #12** (edge mounts only its own certificate and key): needs Dev B's review.
  After #18 it conflicts in `docs/tls.md` and `pki/test-gen-certs.sh` (the Alpine
  tag lines). Dev A merges `main` into it. Its path change also has to reach the
  Phase 6 runner preflight once #16 is on `main`.
- **After #17 merges (Dev A):** set threat model row T5 from "planned" to the
  trivy jobs. Update plan rows 7 and 8 (7: PRs #9 and #11 merged; 8: in progress).
  These rows are left alone here because they sit next to row 6, which #16 changes.
- **Follow-ups agreed in the #17 review:** a unit test that fails if `compose.yaml`
  loses `read_only`, `cap_drop`, or gains `privileged` (Trivy 0.77 does not scan
  Compose). Pin `actions/*` by commit SHA.
- **Next tasks:** Phase 7 (observability, architecture doc, runbook) and Phase 8
  P8-02 smoke job, Ansible role, release.

## Morning check, 26 December 09:49

Nothing changed overnight: no new commits, reviews or merges since 25 December
22:52. PR #16 (`ba83f20`) and PR #17 (`b778cb9`) are still green and mergeable,
and they still show "changes requested" until Dev A approves. PR #12 and this
PR (#19) still wait for Dev B's review. Issue #14 closes when #16 merges.

Order for today: approve and merge #17, then #16. After that, Dev A updates
threat model row T5 and plan rows 7 and 8, and merges `main` into #12.

## Update, 26 December 12:45

Dev A approved and merged PR #17 (`8dc2f95`) and then PR #16 (`e7195d9`). All 8
CI jobs pass on `main` at `e7195d9`. Tasks now stand at 56 of 70 ticked.

Done in this PR after the merges:

- Threat model row T5 now names the CI checks: `misconfig` (trivy config, fails
  on HIGH/CRITICAL) and `images` (trivy image scan, advisory only). Its residual
  risk adds that a new image CVE does not fail the build and that trivy does not
  read `compose.yaml`.
- Plan row 7: in progress, PRs #9 and #11 merged. Plan row 8: in progress, PRs
  #15 and #17 merged.
- P8-03 and P8-04 ticked in `TASKS.md` and the Phase 8 checklist.

Still open: issue #14 (the Phase 6 review) did not close on its own because PR
#16 did not link it; it can be closed now. Next for Dev A: merge `main` into
PR #12 and carry its certificate path change into the Phase 6 runner preflight.

## Update, 26 December 13:00

Issue #14 closed (fixed in #16). PR #12 has `main` merged in and now carries the
certificate folder change into Phase 6: the evidence runner and the baseline
edge read the leaf from `pki/out/edge/`, and the threat model marks F1 fixed.
Checked on a Linux Docker host: certificate script tests 30/30, an old-layout
leaf moved without being reissued, the edge sees only `edge.crt` and `edge.key`,
audit 100/100, evidence 33 to 100. PR CI 8/8. Dev B was asked to review it.
