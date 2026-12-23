# Handoff: Phase 4 done, paused before PR (2026-12-22 17:50)

Dev A is moving to another device. This note is the full state as of 17:50.

## Where things are

| Item | State |
|------|-------|
| Phase 1 | Merged to `main`. |
| Phase 2 (Dev A) | PR #1 open, mergeable, **no review yet**. Waiting on Dev B. |
| Phase 3 (Dev B) | Branch `NguyenTrung1375/phase-3` @ `30a98cb`, no PR. Dev A reviewed it: **issue #2** lists 12 items (1-5 and 10-11 block merge). Dev B is fixing it tonight. |
| Phase 4 (Dev A) | **All 8 tasks done** on `dev-a/feat/p04-bastion-ssh` (pushed). No PR yet, on purpose (see Next). Backup of the pre-rebase state: `backup/dev-a/p04-bastion-ssh-261222` @ `f124bde`. |
| Phases 5-8 | Not started. |

## Phase 4 commits

`b8d0236` P4-01 keys, `078fae8` P4-02 sshd_config, `d82f21e` P4-03 image + entrypoint,
`773e566` P4-04 fail2ban, `6ff6156` P4-05 compose + egress lock, `b03c427` / `cf53868`
P4-06/07 ssh, brute, unban, `f124bde` P4-08 `docs/ssh.md`.

All phase 4 success criteria passed on Windows 11 + Docker Desktop 29.9.2: key login `ops`/1000;
password and root refused; `sshd -T` correct; brute -> `Currently banned: 1` (iptables REJECT);
unban -> 0; bastion reaches `app:3080`; bastion has no internet; host key stable across rebuild.

## Deviations from the phase 4 plan (agree with Dev B in the PR, then record in DECISIONS.md)

1. **Egress lock in the bastion** instead of an internal `mgmt-net`: Docker does not publish
   ports from `internal: true` networks (tested). Entrypoint adds iptables `OUTPUT` rules: own
   subnets only, Docker host gateway + internet rejected.
2. **`KILL` capability added**: without it sshd cannot end its session children
   (`cleanup_exit: kill(...): Operation not permitted`).
3. **`ops` password `*`, not `!`**: Alpine sshd without PAM refuses key logins for `!`-locked users.
4. **busybox `syslogd -S`**: the default line format (`host auth.info sshd[..]`) does not match
   fail2ban's `sshd` filter, so nothing was ever banned.
5. **`authorized_keys` mounted at `/opt/aegis/` and copied** to a root-owned 0644 file at start:
   Windows bind mounts are world-writable, which `StrictModes` rejects.
6. New env var `FAIL2BAN_BANACTION` in `.env.example`; new `bastion/.gitattributes` (LF).

## Next (in order)

1. **When PR #1 merges**: rebase `dev-a/feat/p04-bastion-ssh` on `main`. Expect conflicts in
   `aegis.ps1` (ValidateSet, help text, switch cases: `certs` vs `keys/ssh/brute/unban`),
   `compose.yaml` (top-level `volumes:` - keep `edge-logs` **and** `bastion-*`), and `Makefile`
   (`certs` vs `keys`). Keep both sides. Rerun the phase 4 checks, `git push --force-with-lease`,
   then open the Phase 4 PR with the results table and the deviations above.
2. **When Dev B updates the Phase 3 branch**: re-review against issue #2.
3. **Meanwhile, no dependencies**: P7-06 `docs/DECISIONS.md` (start with the deviations above
   plus app on 3080, no Docker socket, Ansible without VPS, `gateway_mode_ipv4: isolated`) and
   P7-08 `SECURITY.md` + `CONTRIBUTING.md`.

## Open questions

- Redirect uses `$host` (PR #1). Keep it, or allow only `aegis.local` / `localhost` / `127.0.0.1`?
- `TRUST_PROXY` (issue #2 item 8): the bastion is now on `app-net`, so a bastion user can forge
  `X-Forwarded-For` to the app. The bastion egress lock does **not** stop this (app-net is
  allowed). Restrict trust to the edge, or record as accepted risk in the threat model.

## Setting up the other device

- `git fetch` then `git checkout dev-a/feat/p04-bastion-ssh`.
- Not in git: `.env` (copy `.env.example`, set a 32-hex `API_TOKEN`) and `pki/out/`.
  `.\aegis.ps1 up` creates a new lab SSH key; on the PR #1 branch, `up` also creates certs.
- **GitHub account**: push as `vuongnguyen-se` (Dev A). On the first device the default account
  was `vuong-shuttlerock`, which gets 403 on push; issue #2 and the Phase 3 review comment were
  posted from that account by mistake - tell Dev B it was Dev A.
- On Windows, PowerShell may run Git's `ssh.exe`; do not use `UserKnownHostsFile=NUL` with it
  (it creates a file named `NUL`).

## Working agreement

One task at a time: implement, verify, report what was built and why, then continue.
