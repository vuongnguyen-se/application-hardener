# Public access through Cloudflare Tunnel

The stack publishes its ports on `127.0.0.1` only, so nobody else can reach it. The optional
tunnel makes the edge reachable from the internet **without opening a port or changing the
firewall**: a `cloudflared` container dials out to Cloudflare, and Cloudflare sends visitors
back down that connection to the edge.

```text
visitor --HTTPS--> Cloudflare --tunnel (outbound from the host)--> cloudflared --HTTPS--> edge --> app
                                                                    edge-net only    app-net
```

Every edge control still applies to tunnel traffic, and each visitor is still counted by their
own address. The tunnel adds one container and changes nothing in the stack when it is off.

## Two modes

| | Quick tunnel | Named tunnel |
|---|---|---|
| Windows | `.\aegis.ps1 tunnel-quick` | `.\aegis.ps1 tunnel-up` |
| Linux / WSL | `make tunnel-quick` | `make tunnel-up` |
| Needs | Nothing (no account) | A domain on Cloudflare and `CF_TUNNEL_TOKEN` in `.env` |
| Address | Random `https://<words>.trycloudflare.com`, new on every start | Your own hostname, fixed |
| Use for | Showing the lab to someone, testing | Real users |

Both modes need the stack running first (`up`). They join it without restarting it, so the app
keeps its items. Only one mode runs at a time: starting one stops the other.

| Task | Windows | Linux / WSL |
|---|---|---|
| Stop the tunnel (the stack keeps running on `127.0.0.1`) | `.\aegis.ps1 tunnel-down` | `make tunnel-down` |
| Show the tunnel container and the quick-tunnel address | `.\aegis.ps1 tunnel-status` | `make tunnel-status` |

`down` also removes the tunnel.

## Quick tunnel

```text
> make tunnel-quick
Public address: https://atlantic-hunter-votes-variations.trycloudflare.com
```

Cloudflare gives no uptime promise for quick tunnels and limits them to a few hundred requests
in flight. Share the address only with people you want to test with, and stop the tunnel when
you are done.

## Named tunnel (your own domain)

1. Add the domain to Cloudflare and turn on two-factor login for the account: whoever controls
   it controls the tunnel.
2. In **Zero Trust > Networks > Tunnels**, create a tunnel of type *Cloudflared*. Copy its
   token into `.env` as `CF_TUNNEL_TOKEN=...`. Never commit it; `.env` is git-ignored.
3. Add a public hostname for the tunnel:
   - **Service:** `HTTPS`, `edge:8443`. Point it at the edge only, never at `app:3080`.
   - **Additional settings > TLS:** Origin Server Name `localhost`, CA Pool
     `/etc/cloudflared/ca.crt`. Leave *No TLS Verify* off.
4. In the domain's **SSL/TLS** settings: encryption mode *Full (strict)*, *Minimum TLS
   Version* 1.2, *Always Use HTTPS* on.
5. Run `tunnel-up`.

The named tunnel was not tested end to end, because the project has no domain yet. The quick
tunnel uses the same container, network, address and TLS check, and was tested as shown below.

## What keeps it safe

| Property | How |
|---|---|
| No inbound port | `cloudflared` only dials out. The edge ports stay on `127.0.0.1`; the firewall and the `DOCKER-USER` chain are untouched. |
| Reaches the edge and nothing else | `cloudflared` is on `edge-net` only. The app (`app-net`) and the bastion (`mgmt-net`) are on networks it is not part of, so even a hijacked `cloudflared` cannot reach them. |
| Bastion never public | SSH is not routed through the tunnel. Admin access stays on the host. |
| Edge TLS still checked | `cloudflared` verifies the edge certificate against the lab CA. It mounts `pki/out/ca.crt` only, never the CA key or the SSH key. |
| Each visitor counted by their own address | Cloudflare sends the visitor's address in `CF-Connecting-IP`. The edge reads it **only from the tunnel's fixed address**, `10.89.250.10` (`edge/nginx.conf`). Nginx rate limits and the access log then see each visitor, not the tunnel. (fail2ban only watches SSH logins on the bastion, so it does not see web visitors.) |
| The header cannot be faked | From any other peer the edge ignores `CF-Connecting-IP`. Docker hands out `edge-net` addresses from `10.89.250.128/25` only, so no other container can get `.10`. A visitor who sends the header through Cloudflare is refused by Cloudflare. |
| Same container hardening | Non-root (UID 65532), read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, 128 MiB memory, 64 processes. |

`audit/test_tunnel_compose.py` fails CI if any of these change in `compose.tunnel.yaml`,
`compose.yaml` or `edge/nginx.conf`. `audit/test_compose_resolved.py` checks the same
properties on the model Docker Compose resolves, so a service-level override fails too.
`scripts/test-aegis-tunnel.ps1` runs the `aegis.ps1` tunnel commands on Windows
PowerShell 5.1 against a fake Docker CLI.

## What changes when it is on

- **Cloudflare decrypts the traffic.** Visitors see Cloudflare's certificate; Cloudflare opens
  a second TLS connection to the edge. Cloudflare can read requests and responses, including
  the Bearer token on writes (threat model A6).
- **Anyone can read the API.** `GET /api/items` needs no token. Put Cloudflare Access in front
  of the hostname if the data must stay private. Writes still need the token.
- **The HTTP redirect is unused.** Cloudflare's *Always Use HTTPS* does that job; the tunnel
  talks to 8443 directly.

## How it was checked

A GitHub Ubuntu 24.04 runner on 27 Dec 2026, with `cloudflared` 2026.12.2 and a quick tunnel,
reached from the runner's public address through Cloudflare:

| Check | Result |
|---|---|
| `GET /api/health` over the tunnel | `200`, with HSTS, CSP, `nosniff`, `DENY` |
| `/api/whoami` | the runner's public address, not the tunnel's |
| `/.git/config`, `/wp-login.php` | `404`, `404` |
| `PUT /api/items`, 2 MB body, `POST` without token | `405`, `413`, `401` |
| 25 requests in a row | 11 × `200`, then `429` (one request refilled after 2 s) |
| Edge access log | every tunnel request logged with the visitor's address |
| Local request carrying `CF-Connecting-IP: 6.6.6.6` | logged with its real source, header ignored |
| Visitor sending `CF-Connecting-IP` through Cloudflare | refused by Cloudflare (error 1000) |
| Audit with the tunnel running | PASS 100/100 |
| App restarted by `tunnel-quick` | no |
| `tunnel-up` without a token | refused, with the reason |
| `down` with the tunnel running | tunnel, containers and networks removed |
