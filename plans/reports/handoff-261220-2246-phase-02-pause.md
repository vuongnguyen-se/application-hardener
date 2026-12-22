# Handoff: Phase 2 paused after P2-03 (2026-12-20 22:46)

## State

- Branch `dev-a/feat/p02-edge-hardening` (local only, **not pushed**), 3 commits on top of `origin/main`:
  - `fb144f8` P2-01 lab PKI generator + `certs` command (+ `.gitattributes` LF pinning)
  - `0959f82` P2-02 hardened `nginx.conf`, TLS on 8443, JSON log to `edge-logs` volume
  - `a388673` P2-03 HTTP 8080 -> 308 HTTPS 8443 (`/healthz` exempt)
- Working tree clean. Stack stopped (`aegis.ps1 down`). Local `.env` and `pki/out/` exist (gitignored).
- `TASKS.md` and phase-02 `## Todo` ticked for P2-01..P2-03; phase-02 status `in-progress`.

## Working agreement with the user

One task at a time: implement, verify, explain what was built and why, then wait for approval
before the next task.

## Next: P2-04 security headers snippet

Then P2-05 (method allowlist, blocked paths, 1 MiB body cap), P2-06 (`/api/` proxy on 8443),
P2-07 (container hardening flags), P2-08 (`docs/tls.md`), P2-09 (curl matrix in PR), push + PR.

## Carry-forward notes

- Rate limit not yet demonstrable: `return` responses run in the rewrite phase, before
  `limit_req`. Show 429s in P2-06 once `/api/` is proxied. Blocked-path 404s will also bypass the limit.
- `docs/tls.md` must mention `--ssl-no-revoke` for Windows `curl.exe` (Schannel; lab CA has no CRL).
- Tell Dev B (Phase 5): parse `New, TLSv1.x, Cipher is ...` from `openssl s_client`; the
  `SSL-Session` block is missing ~1 in 3 TLS 1.3 runs.
- API is unreachable through the edge until P2-06 (expected on the feature branch only).

## Unresolved question

- Redirect uses `$host` (per plan). Keep it, or accept only `aegis.local`, `localhost`, `127.0.0.1`?
