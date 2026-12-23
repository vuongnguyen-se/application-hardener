# Handoff: Phases 1-3 merged, Phase 4 in re-review (2026-12-22 23:37)

Dev A paused for the night. This note is the full state as of 23:37 and replaces the
`handoff-261222-1750-phase-04-done.md` "Next" list.

## Where things are

| Item | State |
|------|-------|
| Phase 1 | Merged to `main`. |
| Phase 2 (Dev A) | **Merged**: PR #1 (`8082cb0`). Review issue #4 closed. |
| Phase 3 (Dev B) | **Merged**: PR #3 (`6a626a3`), approved by Dev A. Review issue #2 closed. |
| Phase 4 (Dev A) | **PR #7 open, mergeable**, head `7d3e405`. Dev B requested changes (issue #8); all fixed and re-review requested. Waiting on Dev B. |
| Phase 5 (Dev B) | PR #6, draft. Was blocked on Phases 2-4; it needs a rebase on `main` after PR #7. |
| Phases 6-8 | Not started. |

## Phase 4 since the last handoff

| Commit | What |
|--------|------|
| `3c1ad90` | Key files prepared safely before every start: the private key is never deleted, a missing `.pub` is recovered, and `authorized_keys` is validated (#5 items 1-2). |
| `0f05c7c` | The healthcheck also requires the fail2ban `sshd` jail (#5 item 3). |
| `5ee1582`, `7d3e405` | Merged `main` (Phase 2, then Phase 3) instead of rebasing: no force-push, P4 commits kept. The squash-merge flattens them. |
| `07debd6` | README status, bastion row, `docs/ssh.md` link. |
| `e11f11a` | #8: `make` creates `pki/out` as the invoking user before any certificate container (fresh Linux start failed with "Permission denied"); a `sudo chown` hint for a root-owned `pki/out`; `restart` runs the same prerequisites as `up`; case-sensitive key checks in `aegis.ps1`. |

Retest on `7d3e405` (Phases 1-4 together):
- Suites: `pki/test-ensure-keys.sh` 30/30, `pki/test-keys.ps1` 12/12, `pki/test-gen-certs.sh` 22/22, app `node --test` 53/53.
- Windows: fresh `up` all healthy; HTTPS 200 verified; SSH reaches the app; ban and unban work; `restart` runs without a build; Phase 2 matrix 22/22.
- Linux as a regular user (`docker:29-dind` lab): fresh, repeated and certs-first `make up`, `restart` cases and the root-owned `pki/out` case all as expected.

Full per-item results are in #5, #8 and the PR #7 comments.

## Next (in order)

1. **Dev B re-reviews PR #7** against #8, approves, then **Squash and merge**. That closes #5
   automatically; **close #8 by hand** (the PR does not reference it with a closing keyword).
2. If Dev B asks for changes: fix on `dev-a/feat/p04-bastion-ssh`, retest (commands below), push,
   reply on the issue, re-request review.
3. After PR #7 merges: set `phase-04-bastion-ssh.md` to `status: done` and the README status
   to "Phases 1-4 merged". Dev B rebases PR #6 (Phase 5 audit), and Dev A reviews it when it
   leaves draft.
4. No dependencies, can start any time: P7-06 `docs/DECISIONS.md` and P7-08 `SECURITY.md`.

   `DECISIONS.md` should record:
   - the Phase 4 deviations listed in the 17:50 handoff;
   - app on port 3080;
   - no Docker socket;
   - Ansible without a VPS;
   - `gateway_mode_ipv4: isolated` (Docker Engine 28+);
   - HTTPS fixed at 8443;
   - the redirect keeping `$host`;
   - the merge-instead-of-rebase choice.

   The threat model (Phase 7) should record the accepted `TRUST_PROXY` risk: a peer on `app-net`
   such as the bastion can forge the `clientIp` reported by `/api/whoami` (diagnostic only).

## Small loose ends

- `phase-03-app-behind-proxy.md` still says `status: in-review`. It is Dev B's file, so Dev B
  should set it to done.
- Remote branches that can be deleted once Dev B agrees:
  - `backup/dev-a/p04-bastion-ssh-261222` (old pre-rebase backup, no longer needed);
  - `dev-a/feat/p02-edge-hardening` (merged);
  - `NguyenTrung1375/phase-3` (superseded by `dev-b/feat/p03-app`);
  - `dev-b/feat/p03-app` (merged).
- Local Docker images used only for testing: `docker:27-dind`, `docker:29-dind`.

## How to retest

```powershell
docker run --rm -v "${PWD}:/src:ro" alpine:3.20 sh -c "apk add -q openssh-keygen make >/dev/null && sh /src/pki/test-ensure-keys.sh"
powershell -ExecutionPolicy Bypass -File pki\test-keys.ps1
docker run --rm -v "${PWD}\pki:/src:ro" alpine:3.20 sh -c "apk add -q openssl >/dev/null && sh /src/test-gen-certs.sh"
docker run --rm -v "${PWD}\app:/app:ro" -w /app node:22-alpine node --test
.\aegis.ps1 up; .\aegis.ps1 ssh 'id -un'; .\aegis.ps1 brute; .\aegis.ps1 unban; .\aegis.ps1 down
```

## Working agreement

- One task at a time: implement, verify, report what was built and why, then continue.
- The author never merges their own PR. Reviews and replies go on the issue, item by item.
