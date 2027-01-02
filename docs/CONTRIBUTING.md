# Contributing

Two developers, two lanes, strict file ownership, and every change reviewed by the other
developer. The task board is
[`plans/261220-0605-aegis-hardened-edge/TASKS.md`](../plans/261220-0605-aegis-hardened-edge/TASKS.md).

| | GitHub | Lane |
|---|---|---|
| **Dev A** | `@vuongnguyen-se` | edge, bastion, PKI, docs, CI, Ansible |
| **Dev B** | `@NguyenTrung1375` | app, audit, baseline evidence, release |

## Ground rules

1. No direct pushes to `main`. Every change goes through a PR from a feature branch.
2. The **other** developer reviews, runs the task's **Verify** command, approves and merges
   (**Squash and merge**). The author never merges their own PR.
3. Put the task ID in the commit subject and the PR title: `P2-04: add security headers snippet`.
   Commit messages are in English.
4. Do not edit the other lane's files (matrix below). Ask in the PR or on the review issue.
5. Shared contracts need both developers to agree in the PR thread: service names, networks,
   ports, env var names, container names and the audit report JSON schema.
6. Record a significant choice or a change to the plan in [`DECISIONS.md`](DECISIONS.md).

## Branches

- `dev-a/feat/p<NN>-<slug>` and `dev-b/feat/p<NN>-<slug>`, one branch per phase.
- When `main` moves while your PR is open, **merge `main` into your branch**; do not rebase
  or force-push a branch under review (decision 22). The squash keeps `main` linear.
- Delete a branch after its PR merges.

## Ownership matrix

| Path | Owner | Phase |
|------|-------|-------|
| `compose.yaml` skeleton, `aegis.ps1` core, `Makefile` core, `.env.example` layout | A | 1 |
| `edge/**`, `pki/**`, `docs/tls.md`; `compose.yaml` `edge` block; `aegis.ps1` `certs` | A | 2 |
| `app/**`, `docs/api.md`; `compose.yaml` `app` block; `.env.example` `API_TOKEN`, `TRUST_PROXY` | B | 3 |
| `bastion/**`, `scripts/brute-demo.ps1`, `docs/ssh.md`; `compose.yaml` `bastion` block, `mgmt-net`, `bastion-*` volumes; `aegis.ps1` `keys`, `ssh`, `brute`, `unban` | A | 4 |
| `audit/**` (except `logwatch.py`), `docs/AUDIT.md`; `aegis.ps1` / `Makefile` `audit` | B | 5 |
| `edge-baseline/**`, `compose.baseline.yaml`, `audit/compare.py`, `reports/**`, `docs/BASELINE.md`; `aegis.ps1` `baseline`, `evidence`; README evidence block | B | 6 |
| `docs/` (ARCHITECTURE, THREAT-MODEL, RUNBOOK, DECISIONS, DOCKER-UFW, OBSERVABILITY, this file), `SECURITY.md`, `audit/logwatch.py`, `observability/**`, `compose.observability.yaml`; `aegis.ps1` `traffic`, `obs-*`, `status`; README structure | A | 7 |
| `.github/workflows/**`, `ansible/**`, `docs/VPS.md` | A | 8 |
| `docs/DEMO.md`, `CHANGELOG.md`, release tags | B | 8 |
| `plans/**` (tick your own tasks only), `.github/CODEOWNERS`, PR template | both | - |

`.github/CODEOWNERS` maps these paths to the **other** lane, so GitHub requests the right
reviewer automatically.

Shared files (`compose.yaml`, `aegis.ps1`, `Makefile`, `.env.example`, `.github/CODEOWNERS`,
the PR template) list **both** developers, because CODEOWNERS cannot match a block inside a
file. GitHub cannot request the author, so it requests the other developer, who reviews the
change by hand like any other. If you edit a block the other lane owns (see the table above),
say so in the PR description so the reviewer checks it as that block's owner.

## Review flow

1. **Author** opens the PR with the template filled in and real verify output, and requests
   the other developer.
2. **Reviewer** pulls the branch and runs the Verify commands. For anything beyond a nit, the
   reviewer opens a **review issue** (`P<N> review: fixes needed before merging Phase <N>`)
   with a checklist, and marks the PR **Request changes**.
3. **Author** fixes each item, ticks it, and replies on the issue item by item with the retest
   output. Then re-requests review.
4. **Reviewer** re-checks, approves, squash-merges, and closes the issue (link it with
   `Closes #N` in the PR body so it closes on merge).

## PR checklist

Paste into every PR (also in `.github/pull_request_template.md`):

```
- [ ] Task ID in title (e.g. P2-04: ...)
- [ ] Only files owned by this phase/lane changed (or owner approved)
- [ ] Local verify output pasted
- [ ] `.\aegis.ps1 audit` still PASS (or expected new fails explained)
- [ ] Docs touched if ports/env/files/schema changed
- [ ] No secret value in diff, logs, or screenshots
- [ ] Reviewed by the other developer
```

## Definition of done (every task)

1. Committed on the owner's branch; PR open with the task ID in the title.
2. The task's **Verify** command ran locally; real output pasted in the PR.
3. The other developer reviewed and approved; CI green (from Phase 8).
4. `TASKS.md` and the phase `## Todo` ticked; phase `status` updated.
5. Any new secret, port, file path or env var is in `.env.example` and `docs/`.
6. No shared-contract change without both developers agreeing.

## CI

`.github/workflows/ci.yml` runs on every pull request and every push to `main`:

| Job | Blocks merge | What it checks |
|---|---|---|
| `lint-docker`, `lint-nginx`, `lint-sh`, `lint-py` | yes | hadolint, `nginx -t` on both configs, shellcheck, Python compile |
| `test-audit` | yes | Audit unit tests |
| `ansible` | yes | Lint the role and check the playbook syntax |
| `ansible-apply` | yes | Runs the role on the fresh Ubuntu 24.04 runner twice (the second run must change nothing), then checks the host from outside with [`ansible/tests/check-host.sh`](../ansible/tests/check-host.sh) |
| `secrets`, `misconfig` | yes | gitleaks on the full history; trivy config, failing on HIGH/CRITICAL |
| `smoke` | yes | Starts the stack, runs the audit (must be PASS 34/34), then the baseline vs hardened evidence |
| `images` | no | trivy image scan, report only |

**Weekly run.** Every Monday at 03:00 UTC the same workflow runs on `main`. The runner has no
image cache, so every image is rebuilt from the base images as they are that day. A new base
image that breaks a control fails `smoke`. The weekly run (and a manual run from the Actions
tab) adds `fresh-clone`: a plain `git clone` into an empty folder, then the README's Linux
quickstart at the triggering commit must pass all 34 checks. If a blocking job fails on schedule, the
`weekly-report` job opens an issue titled **Weekly CI run failed**, or comments on it if one is
already open. Fix the cause, re-run the workflow by hand, and close the issue once it is green.

## Releases (CD)

Releases are fully automatic: nobody creates a tag or presses a release button.

1. Dev B opens a pull request that turns `## [Unreleased]` in `CHANGELOG.md` into a version
   heading, `## [x.y.z] - yyyy-mm-dd`, and Dev A reviews it as usual.
2. On the merge, `.github/workflows/cd.yml` sees a version whose tag `vx.y.z` does not exist and
   runs the release job:
   - it builds the edge, app and bastion images and stops on a HIGH/CRITICAL CVE that already
     has a fix;
   - it pushes them to `ghcr.io/vuongnguyen-se/aegis-{edge,app,bastion}` under the commit SHA,
     with an SBOM and SLSA provenance attached;
   - it pulls them back through `compose.release.yaml`, starts the stack and runs the audit,
     which must be PASS 34/34;
   - only then does it tag the images `vx.y.z` and `latest` and sign them with cosign (keyless,
     the workflow's GitHub identity);
   - it creates the tag and the GitHub release. The notes are the CHANGELOG section, plus the
     image digests and the `cosign verify` command. The audit report is attached.
3. If the job fails, nothing is tagged or released. Fix the cause in a pull request, or re-run
   the workflow from the Actions tab once the cause is gone.

A merge that adds no new version runs only the `plan` job, which does nothing. Pull requests that
change `cd.yml` or `compose.release.yaml` get a dry run: build, scan, start from the local images
and audit, with nothing pushed.

`make up-release` / `.\aegis.ps1 up-release` runs the published images instead of building them;
`AEGIS_VERSION` (in `.env` or the shell) picks the release and defaults to `latest`.
`audit/test_release_compose.py` checks that `compose.release.yaml` changes only the images.

## Working on Windows

- `aegis.ps1` is the main CLI and must run on Windows PowerShell 5.1 (no `?:`, `??`, `&&`).
  `make` mirrors it for Linux and WSL.
- Files used inside Linux containers must keep LF endings. `.gitattributes` (and
  `bastion/.gitattributes`) pin them; check with `git ls-files --eol <path>`.
- PowerShell may run Git for Windows' `ssh.exe`, which treats `NUL` as a file name. Use a real
  path such as `pki/out/known_hosts` instead of `UserKnownHostsFile=NUL`.
- Push with the GitHub account of your lane; a different signed-in account gets a 403.

## How the review rule is enforced

The repo is public, and GitHub Free allows branch protection on public repos, but `main` is
currently **unprotected**: GitHub does not block a direct push or a self-merge. Until that
changes, the rule is kept by process: CODEOWNERS requests the reviewer, the PR template carries
the checklist, and both developers agree not to push to `main` or merge their own PR.

To enforce it, a repo admin protects `main`: require a PR, one approving review from Code
Owners, green CI, and no bypass. Then update this section.

## Security

See [`SECURITY.md`](../SECURITY.md) for scope, reporting and the lab-only warning.
