# Observability

Two commands show what the edge is doing without any extra service. `traffic` turns the edge
access log into a short report. `status` shows the health of the whole stack on one screen.
This page explains both, what to do with each signal, and the fail2ban jail that is the
production next step for the edge.

The examples below come from a run on a Linux host with Docker 28.0.4 on 26 Dec 2026, right
after `make up`, one audit and a few hand-made probes.

## `status`: one screen

| Windows | Linux / WSL |
|---|---|
| `.\aegis.ps1 status` | `make status` |

```text
==> Aegis containers
NAMES           STATUS                    PORTS
aegis-edge      Up 13 seconds (healthy)   127.0.0.1:8080->8080/tcp, 80/tcp, 127.0.0.1:8443->8443/tcp
aegis-app       Up 19 seconds (healthy)
aegis-bastion   Up 19 seconds (healthy)   127.0.0.1:2222->22/tcp
==> Edge and audit
edge certificate   : 89 days left (expires 2027-03-26)
last audit         : PASS 100/100 at 2026-12-26T13:12:07Z
==> Bastion
fail2ban banaction : iptables-multiport
currently banned   : 0
```

- **Containers**: Docker's own health checks. Anything other than `(healthy)` needs `logs <service>`.
- **Edge certificate**: read from the live HTTPS listener on `127.0.0.1:8443`, so it describes
  the certificate the edge actually serves. Under 14 days it says to rotate with `certs --force`
  (the same threshold as audit check TLS-06). If the edge is down it says
  `not reachable on 127.0.0.1:8443` instead of failing.
- **Last audit**: verdict, score and time from `reports/after.json`, plus the IDs of failing
  checks. It is the last audit that was run, not a live result: run `audit` again after a change.
- **Bastion**: the fail2ban ban action in use (`iptables-multiport`, or the fallback) and how many
  addresses are banned now.

The certificate and audit lines need Python 3 on the host. Without it, `status` still prints the
containers and the bastion.

## `traffic`: the access-log report

| Windows | Linux / WSL |
|---|---|
| `.\aegis.ps1 traffic` | `make traffic` |
| `.\aegis.ps1 traffic --since 2h` | `make traffic TRAFFIC_ARGS='--since 2h'` |
| `.\aegis.ps1 traffic --file <saved log>` | `make traffic TRAFFIC_ARGS='--file <saved log>'` |

It reads `/var/log/nginx/access.log` from the running `aegis-edge` container (or a saved copy
with `--file`) and writes [`reports/traffic.md`](../reports/traffic.md). `--since` takes `30m`,
`2h`, `1d` or an ISO 8601 time. Lines that are not JSON are counted and skipped. The same log
always gives the same report, so two reports can be compared with `diff`.

The script prints one summary line:

```text
traffic: 48 requests, 0 skipped lines; 401=2 405=4 413=1 429=19; wrote /home/runner/work/application-hardener/application-hardener/reports/traffic.md
```

The report has six sections, each ending with a "what this means" line:

1. **Requests by hour (UTC).** Volume over time; a jump is the first sign of a scan or a flood.
2. **Status classes.** 2xx, 3xx, 4xx and 5xx counts and shares.
3. **Controls firing.** How often each control refused a request: 401 (token), 404 (dotfiles
   and scanner paths), 405 (method), 413 (body size), 429 (rate limit).
4. **Top clients, paths and user agents.** The top 10 of each.
5. **Scanner and bot fingerprints.** Requests for the paths the edge blocks (`/.env`, `/.git/`,
   `wp-login.php`, `wp-admin`, `phpmyadmin`, `xmlrpc.php`) and requests from known scanner user
   agents (sqlmap, nikto, nmap, nuclei and others). The edge does not block on user agent; these
   are counted so you can see who is probing.
6. **Methods.** Anything other than GET, HEAD and POST was answered with 405.

From the example run (the full file is [`reports/traffic.md`](../reports/traffic.md)):

| Status | Control | Count |
|---|---|---|
| 401 | API token missing or wrong (app) | 2 |
| 404 | Not found, including dotfile and scanner paths (edge) | 11 |
| 405 | Method not allowed: only GET, HEAD, POST (edge) | 4 |
| 413 | Body too large: 1 MiB at the edge, 4 KiB at the app | 1 |
| 429 | Rate limit: 30 requests a minute per IP, burst 10 (edge) | 19 |

The 19 rate-limit answers are the audit's own burst test. Every request comes from one address
(`172.18.0.1`) because in the lab all traffic reaches the edge through the Docker bridge gateway.

### What the report does and does not contain

- **Query strings are removed** before paths are counted. In the example run a request to
  `/api/items?token=do-not-log-me` was sent on purpose; the report lists `/api/items` and the
  word `do-not-log-me` does not appear in it.
- **The raw access log is not this clean.** It keeps the full URI, the client IP and the user
  agent of every request. It lives in the `edge-logs` volume and is never committed.
- The edge does not log request bodies, cookies or any header other than User-Agent.
- Client IPs and user agents do appear in the report's top-10 tables, because they are what an
  operator acts on. Commit a report only when it was made from lab traffic, as this one was.

## From signal to action

| What you see | Where | What it usually means | What to do |
|---|---|---|---|
| A container is not `(healthy)` | `status` | The service failed its own health check | `logs <service>`; for the edge, check the config with `nginx -t` inside the container |
| `edge certificate: N days left, rotate it` or `EXPIRED` | `status` | The leaf is close to or past its end date | `certs --force`, then `restart`, then `status` again |
| `last audit: FAIL` with check IDs | `status` | A control regressed since the last good run | Read those checks in `reports/after.md`; fix; run `audit` |
| `currently banned` above 0 | `status` | fail2ban banned an SSH client on the bastion | If it is you: `unban <ip>`, then wait about 20 seconds before logging in again (OpenSSH adds its own short penalty) |
| Many 429 from one IP | `traffic` section 3 and 4 | One client is over 30 requests a minute | In the lab: expected during `audit`. In production: the jail below bans it |
| Dotfile or scanner paths in section 5 | `traffic` | Automated probing for software this server does not run | Nothing to fix (all answered 404). In production the jail below bans repeat probers |
| 405 for TRACE, PUT, DELETE | `traffic` section 6 | A tool trying methods the API does not use | Nothing to fix; repeated 405 from one address counts toward the jail below |
| Any 5xx | `traffic` section 2 | The app failed or was unreachable from the edge | `logs app` and `logs edge`; `status` for app health |
| 401 climbing | `traffic` section 3 | Someone is guessing the API token | Rotate `API_TOKEN` if it may have leaked, then `restart` and `audit` |

## Production next step: fail2ban on the edge

The bastion already runs fail2ban for SSH. The edge does not, on purpose: in the lab every
request arrives from the same Docker gateway address, so a ban would lock out the operator and
the audit, not an attacker. The audit's own rate-limit test alone would trip it.

On a real server, where the edge is published on a public interface, nginx sees each client's
real address and a jail on the host can ban repeat offenders. This is the configuration, with
the files placed in the host's `/etc/fail2ban/`.

`filter.d/aegis-edge.conf`:

```ini
# fail2ban filter for the Aegis edge JSON access log.
[Definition]
datepattern = ^\{"time":"%%Y-%%m-%%dT%%H:%%M:%%S
failregex = "remote_addr":"<HOST>",.*"status":(?:405|429),
            "remote_addr":"<HOST>","method":"[A-Z]+","uri":"[^"]*(?:/\.|wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php)[^"]*",.*"status":404,
ignoreregex =
```

`jail.d/aegis-edge.conf`:

```ini
[aegis-edge]
enabled   = true
filter    = aegis-edge
logpath   = /var/lib/docker/volumes/aegis_edge-logs/_data/access.log
backend   = polling
maxretry  = 10
findtime  = 60
bantime   = 3600
port      = 8080,8443
chain     = DOCKER-USER
banaction = iptables-multiport
```

Why each line matters:

- **It counts only refusals that mean abuse**: rate-limit hits (429), forbidden methods (405)
  and 404s for dotfiles and scanner paths. An ordinary 404 from the API does not count.
- **`chain = DOCKER-USER`, not the default `INPUT`.** Published container ports are forwarded
  by Docker's NAT before the `INPUT` chain, so a ban in `INPUT` would never apply to the edge.
  This is the same reason UFW rules do not protect published ports. Setting only
  `banaction = iptables-multiport[chain="DOCKER-USER"]` is not enough, because the jail's default
  action passes its own `chain` (`INPUT`) and overrides it.
- **`port = 8080,8443`** are the container ports. By the time a packet reaches `DOCKER-USER` its
  destination has already been rewritten to the container port, whatever host port was published.
- **`logpath`** is the `edge-logs` volume as Docker stores it on the host (project `aegis`).
  Check it with `docker volume inspect -f '{{.Mountpoint}}' aegis_edge-logs`.
- If another proxy or load balancer sits in front of the edge, nginx sees that proxy's address.
  Configure nginx's real-IP module first, or the jail will ban the proxy.

### How it was checked

On the example run's log (48 lines from the audit and the probes):

- `fail2ban-regex` matched 33 lines: exactly the 19 rate-limit, 4 method and 10 scanner-path
  requests. The other 15 lines, including the audit's ordinary 404 on `/api/nonexistent-aegis-probe`,
  did not match.
- `fail2ban-client -t` accepted the filter and jail (fail2ban 1.1.0 on Alpine 3.24).
- `fail2ban-client -d` showed the ban rule going into `DOCKER-USER` for ports 8080 and 8443.
  An earlier version set the chain inside `banaction` and was caught here: its rule went into
  `INPUT`.

Not checked in the lab: a real ban of a remote client, because the lab has no client with its
own address. Test that on the target server before relying on it.
