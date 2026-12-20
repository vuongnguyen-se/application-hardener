# Contributing (stub - finalized in phase 7)

Two developers, strict file ownership per phase, one branch per phase.

## Branches

- `dev-a/feat/p<NN>-<slug>` (edge, bastion, docs, CI-infra)
- `dev-b/feat/p<NN>-<slug>` (app, audit, evidence, release)

## Ground rules

1. No direct pushes to `main`; every change goes through a PR.
2. One approval from the other developer + CI green + `aegis.ps1 audit` passing.
3. Put the task ID from `TASKS.md` in the commit subject (`P2-04: add security headers snippet`).
4. Do not edit files owned by the other lane; request the change in the PR.
5. Shared contracts (service names, networks, ports, env var names, report JSON schema) need
   both developers to agree in the PR thread.

Full ownership matrix, PR checklist and definition of done:
[`plans/261220-0605-aegis-hardened-edge/TASKS.md`](../plans/261220-0605-aegis-hardened-edge/TASKS.md).
