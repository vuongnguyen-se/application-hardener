# Contributing (stub - finalized in phase 7)

Two developers, strict file ownership per phase, one branch per phase.

## Branches

- `dev-a/feat/p<NN>-<slug>` (edge, bastion, docs, CI-infra)
- `dev-b/feat/p<NN>-<slug>` (app, audit, evidence, release)

## Ground rules

1. No direct pushes to `main`; every change goes through a PR from a feature branch.
2. One approval from the other developer + CI green + `aegis.ps1 audit` passing.
   The reviewer runs the task's **Verify** command, approves, and does the merge
   (squash and merge). The author never merges their own PR.
3. Put the task ID from `TASKS.md` in the commit subject (`P2-04: add security headers snippet`).
4. Do not edit files owned by the other lane; request the change in the PR.
5. Shared contracts (service names, networks, ports, env var names, report JSON schema) need
   both developers to agree in the PR thread.

Full ownership matrix, PR checklist and definition of done:
[`plans/261220-0605-aegis-hardened-edge/TASKS.md`](../plans/261220-0605-aegis-hardened-edge/TASKS.md).

## How the review rule is enforced

The repo is private on a free GitHub plan, so GitHub branch protection is not available
and cannot block a merge. The rule is enforced by process instead:

- `.github/CODEOWNERS` auto-requests the other developer as reviewer on every PR.
- `.github/pull_request_template.md` carries the checklist and the merge steps.
- Both developers agree not to push to `main` and not to merge their own PR.

If the repo moves to GitHub Pro (or becomes public), enable branch protection on `main`:
require a PR, 1 approving review, review from Code Owners, and disallow bypass.
