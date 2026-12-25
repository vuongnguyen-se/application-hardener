# Security policy

## Lab only

Aegis is a **lab**. It shows how to harden a web server edge and proves each control with
an audit check. It is not a product, and parts of it are unsafe outside a laptop on purpose:

- The TLS certificate comes from a local CA in `pki/out/`, with no revocation list.
- `pki/out/id_ed25519` is a lab SSH key with no passphrase.
- The baseline stack (Phase 6, `compose.baseline.yaml`) is **deliberately insecure**. Never
  run it on a host that other machines can reach.
- Every published port binds to `127.0.0.1`. Changing that exposes the lab to your network.

Do not copy keys, certificates or `.env` from this repo to a real server. To harden a real
host, start from the Ansible role (Phase 8, `docs/VPS.md`), and keep a console or
break-glass login before you turn off password SSH.

## Scope

In scope: anything in this repo that weakens a control the docs say is in place, for example:

- a security header, TLS setting or rate limit that is missing on some path;
- the app reachable from the host, or the app or bastion reaching the internet;
- a way to log in to the bastion without the key, or to avoid a fail2ban ban;
- a secret written to logs, reports, images or git history;
- an audit check that reports PASS when the control is broken.

Out of scope: the intentionally insecure baseline stack, the lab CA and lab key described
above, findings that need root on the host, and denial of service against a laptop.

## Reporting

The repo is public, so report problems privately through GitHub:

1. **Do not** open a public issue, paste a working exploit in a PR, or post secrets.
2. Use [Report a vulnerability](https://github.com/vuongnguyen-se/application-hardener/security/advisories/new)
   (the repo's **Security** tab, then **Report a vulnerability**). Only you and the maintainers
   can see the report: `@vuongnguyen-se` (edge, bastion, docs, CI) and `@NguyenTrung1375`
   (app, audit, evidence, release).
3. Include what you ran, what you expected, what happened, and the commit hash.

We aim to reply within 3 days. A fix ships through the normal PR flow, with a regression
test or audit check, and a note in `CHANGELOG.md`.

## Where the controls are documented

| Area | Document |
|------|----------|
| TLS and the lab CA | [`docs/tls.md`](docs/tls.md) |
| App API, auth and limits | [`docs/api.md`](docs/api.md) |
| SSH bastion and fail2ban | [`docs/ssh.md`](docs/ssh.md) (Phase 4, PR #7) |
| Why things are the way they are | [`docs/DECISIONS.md`](docs/DECISIONS.md) |
| Threats, controls and residual risk | `docs/THREAT-MODEL.md` (Phase 7) |
| How the audit proves each control | `docs/AUDIT.md` (Phase 5) |
