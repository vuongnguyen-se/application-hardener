# Edge traffic report

- **Source**: `aegis-edge:/var/log/nginx/access.log`
- **Log lines read**: 48 (0 not JSON, skipped)
- **Requests counted**: 48
- **Time range (UTC)**: `2026-12-26T13:12:01Z` to `2026-12-26T13:12:08Z`

> **Privacy**: this report holds counts only. Query strings are removed before paths are
> counted, so a token or id in a URL never appears here. The edge does not log request
> bodies, cookies or headers other than User-Agent. Client IPs and user agents appear in
> the top-10 tables because they are what an operator acts on; in the lab they are local
> Docker addresses. Do not commit a report made from real users' traffic.

## 1. Requests by hour (UTC)

| Hour | Requests |
|---|---|
| 2026-12-26 13:00 | 48 |

**What this means**: the busiest hour was 2026-12-26 13:00; a sudden jump against the usual level is the first sign of a scan or a flood.

## 2. Status classes

| Class | Requests | Share |
|---|---|---|
| 2xx | 10 | 20.8% |
| 3xx | 1 | 2.1% |
| 4xx | 37 | 77.1% |
| 5xx | 0 | 0.0% |

**What this means**: 4xx answers are the edge and app refusing requests; section 3 shows which control refused them.

## 3. Controls firing

| Status | Control | Count |
|---|---|---|
| 401 | API token missing or wrong (app) | 2 |
| 404 | Not found, including dotfile and scanner paths (edge) | 11 |
| 405 | Method not allowed: only GET, HEAD, POST (edge) | 4 |
| 413 | Body too large: 1 MiB at the edge, 4 KiB at the app | 1 |
| 429 | Rate limit: 30 requests a minute per IP, burst 10 (edge) | 19 |

**What this means**: each count is a request the hardening stopped; 401, 404, 405, 413, 429 fired in this window.

## 4. Top clients, paths and user agents

### Client IPs

| Client IP | Requests | Share |
|---|---|---|
| `172.18.0.1` | 48 | 100.0% |

### Paths (query string removed)

| Path | Requests |
|---|---|
| `/api/health` | 27 |
| `/api/items` | 9 |
| `/.env` | 2 |
| `/.git/config` | 2 |
| `/wp-login.php` | 2 |
| `/xmlrpc.php` | 2 |
| `/aegis-redirect-check` | 1 |
| `/api/nonexistent-aegis-probe` | 1 |
| `/phpmyadmin` | 1 |
| `/phpmyadmin/` | 1 |

### User agents

| User agent | Requests |
|---|---|
| `aegis-audit/0.1.0` | 40 |
| `curl/8.5.0` | 7 |
| `sqlmap/1.8#stable` | 1 |

**What this means**: the top client sent 100.0% of requests; one address far ahead of the rest is the one to rate-limit or ban.

## 5. Scanner and bot fingerprints

- Requests for dotfiles or scanner paths (`/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`, ...): **10**
- Requests with a known scanner user agent (sqlmap, nikto, nmap, nuclei, ...): **1**

| Probed path | Requests |
|---|---|
| `/.env` | 2 |
| `/.git/config` | 2 |
| `/wp-login.php` | 2 |
| `/xmlrpc.php` | 2 |
| `/phpmyadmin` | 1 |
| `/phpmyadmin/` | 1 |

| Scanner user agent | Requests |
|---|---|
| `sqlmap/1.8#stable` | 1 |

**What this means**: something is looking for software or files this server does not have; the edge answered 404, so the probe learned nothing.

## 6. Methods

| Method | Requests |
|---|---|
| `GET` | 40 |
| `POST` | 4 |
| `DELETE` | 2 |
| `PUT` | 1 |
| `TRACE` | 1 |

**What this means**: methods outside GET, HEAD and POST (DELETE, PUT, TRACE) were sent; the edge answers them with 405.

