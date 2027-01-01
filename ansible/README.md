# Ansible role `hardened_web`

Applies the Aegis edge controls to a plain Ubuntu 24.04 server: firewall, key-only SSH,
fail2ban, kernel network settings, automatic security updates, and nginx with the same TLS,
headers, limits and blocked paths as the container edge. Step-by-step first run on a VPS:
[`docs/VPS.md`](../docs/VPS.md).

The role does not install Docker or the app. nginx sends `/api/` to `nginx_app_upstream`
(default `127.0.0.1:3080`). Run the app there however you like, bound to loopback only.

## Layout

| Path | What it is |
|---|---|
| `site.yml` | Applies the role to the `web` group |
| `inventory.example` | Copy to `inventory.ini` (ignored by git) and fill in |
| `ansible.cfg` | No default inventory, so every run must pass `-i` |
| `requirements.yml` | `community.general`, for the ufw module |
| `roles/hardened_web/` | Tasks, templates, handlers and defaults |

## Tags

Each control group has a tag, so you can run a subset with `--tags`:

| Tag | What it does |
|---|---|
| `updates` | `unattended-upgrades` for security updates every day; reboots only if `updates_auto_reboot_time` is set |
| `sysctl` | `/etc/sysctl.d/60-aegis.conf`: reverse-path filter, no redirects or source routes, SYN cookies, `kptr_restrict`, `ptrace_scope` |
| `ufw` | Denies incoming, allows outgoing; SSH rate limited (`limit`), 80 and 443 open. The SSH rule goes in before the firewall is switched on |
| `sshd` | Refuses to run unless every allowed user already has an `authorized_keys`. Writes `sshd_config` (a copy of `bastion/sshd_config`), checks it with `sshd -t` first and backs up the old file. Switches sshd from socket activation to `ssh.service` |
| `nginx` | `nginx.conf`, the site and the headers snippet, copied from `edge/` and adapted to ports 80/443; a systemd sandbox; a JSON access log at `/var/log/nginx/aegis-access.log` |
| `tls` | `letsencrypt`: certbot webroot challenge, ECDSA key, renewal timer, nginx reload after renewal. `existing`: uses a certificate you put in place |
| `fail2ban` | `sshd` jail (systemd journal) and an `aegis-nginx` jail that uses the filter from `docs/OBSERVABILITY.md`; bans through ufw |
| `audit` | Read-only checks at the end: `sshd -T` values, ufw state, fail2ban jails, `nginx -t`, and the HTTPS headers |

## Variables

Set these in the inventory. All defaults are in `roles/hardened_web/defaults/main.yml`.

| Variable | Default | Notes |
|---|---|---|
| `domain` | none, required | DNS name pointing at the host |
| `letsencrypt_email` | none, required for `letsencrypt` | Let's Encrypt expiry notices go here |
| `tls_mode` | `letsencrypt` | or `existing` together with `tls_certificate` and `tls_certificate_key` |
| `tls_letsencrypt_staging` | `false` | Set `true` for a first try, to stay clear of rate limits |
| `ssh_port` | `22` | ufw opens the new port before sshd moves to it |
| `ssh_allow_users` | `[ansible_user]` | Every user listed needs a working key login first |
| `ufw_extra_rules` | `[]` | e.g. `[{port: 9100, src: 10.0.0.0/8}]` |
| `nginx_app_upstream` | `127.0.0.1:3080` | Where `/api/` goes |
| `nginx_hsts` | `max-age=63072000; includeSubDomains` | Drop `includeSubDomains` if other subdomains still serve plain HTTP |
| `fail2ban_nginx_enabled` | `true` | Safe on a VM, where nginx sees each client's real address |

## Container controls and what replaces them on a VM

| Container control | On the VM |
|---|---|
| Non-root container user, UID 101 | nginx master runs as root only to bind 80/443; workers run as `www-data` |
| `read_only` root filesystem | systemd `ProtectSystem=strict`; nginx can write only to `/var/lib/nginx`, `/var/log/nginx` and `/run` |
| `cap_drop: ALL` | `CapabilityBoundingSet` limited to bind, setuid/setgid, chown, DAC override and kill |
| `no-new-privileges` | `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` |
| `mem_limit`, `pids_limit` | Not set. Size the VM; add `MemoryMax=` to the drop-in if nginx shares the host |
| Internal `app-net` with no host gateway | The app binds to `127.0.0.1` only, and ufw denies everything else incoming |
| Bastion with no internet egress | Not reproduced: a single VM needs outbound access for updates and ACME |

`systemd-analyze security nginx.service` scores the sandbox **4.2 (OK)**, against 9.6 (UNSAFE)
for the stock unit. An AppArmor profile for nginx would add more and is a follow-up: it needs
tuning on a real host, which this repository doesn't have yet.

## Differences from the lab edge

- **Ports 80 and 443** instead of 8080 and 8443.
- **`listen 443 ssl http2`** instead of `http2 on`, because Ubuntu 24.04 ships nginx 1.24.
- **Requests for any other host name get no answer:** 444 on port 80, and a TLS handshake
  refusal (`unrecognized_name`) on 443.
- **The nginx fail2ban jail is on**, banning through ufw. In the lab it's off, because every
  client reaches the edge from one Docker address.
- **sshd listens on all addresses** (`AddressFamily any`) and reads keys from `~/.ssh/authorized_keys`.

## How it was checked

- **Lint and syntax, on every pull request:** CI job `ansible` runs `ansible-lint`
  (production profile) and `ansible-playbook --syntax-check`. One rule is skipped in
  `.ansible-lint`, with the reason written next to it.
- **A full run on every pull request:** CI job `ansible-apply` runs the role on a fresh
  GitHub-hosted Ubuntu 24.04 runner (real systemd) with `tls_mode=existing` and a throwaway
  self-signed certificate for `aegis.test`. The job fails unless the second run reports
  `changed=0` and every check in [`tests/check-host.sh`](tests/check-host.sh) passes. Those
  checks cover the HTTP, TLS, SSH, ufw and fail2ban results listed below, seen from outside
  the role.
- **The first full run, by hand on 26 Dec 2026**, on the same kind of runner (Ubuntu 24.04.5),
  also covered a test ban and `fail2ban-regex`, which the CI job does not repeat.
  The run used `tls_mode=existing` and a self-signed certificate for `aegis.test`.
  - First run: 26 changes, 0 failures.
  - **Second run: `changed=0`.** A third run with `--check --diff` also reported `changed=0`.
  - Checked from outside the role:
    - port 80 answers 308 to HTTPS;
    - HTTP/2 204 with HSTS, CSP, `nosniff` and `X-Frame-Options`, and `server: nginx` with no version;
    - `/.git/config` and `/wp-login.php` return 404, `TRACE` 405, and a 2 MB body 413;
    - TLS 1.1 gets a protocol-version alert, and TLS 1.3 connects;
    - an unknown SNI name is refused;
    - after the burst of 10, `/api/` answers 429.
  - SSH: a key login works; password and root logins get `Permission denied (publickey)`.
  - ufw is active with deny incoming.
  - Both jails run. A test ban adds a ufw `REJECT` rule, and unbanning removes it.
  - `fail2ban-regex` matches exactly the 405 and scanner-path lines.
- Both are CI runners, not an internet-facing VPS. The Let's Encrypt path and a run over SSH
  against a real VPS are not tested; this lab project does not plan a VPS (see `docs/VPS.md`).
