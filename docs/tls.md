# TLS on the Aegis edge

The edge (`aegis-edge`) terminates TLS on `127.0.0.1:8443` with a certificate issued by a
local lab CA. Plain HTTP on `127.0.0.1:8080` only redirects (`308`) to HTTPS.
Lab use only: the CA is trusted by nothing except the clients you point at it.

The HTTPS port is fixed at **8443** (port contract): the redirect targets it, so it cannot be
overridden. `up` stops with an error if `EDGE_HTTPS_PORT` in `.env` is anything else.
`EDGE_HTTP_PORT` can still be changed.

## Certificates

`.\aegis.ps1 certs` (Linux/WSL: `make certs`) runs `pki/gen-certs.sh` inside `alpine:3.20`,
so the host needs no openssl. `up` runs it automatically when `ca.crt`, `edge/edge.crt` or
`edge/edge.key` is missing.

What `gen-certs.sh` does depends on what is already in `pki/out/`:

| State | Result |
|---|---|
| Empty | Creates the CA and the leaf (first run) |
| CA and leaf complete | Nothing; `--force` rotates the leaf and keeps the CA |
| CA complete, leaf file missing | Issues a new leaf from the existing CA |
| Leaf in the old place (`pki/out/edge.crt` and `edge.key`) | Moves both into `pki/out/edge/` once, unchanged |
| CA incomplete (`ca.crt` or `ca.key` missing) | **Refuses, changes nothing**, exits 2 with recovery steps. A new CA would break every client that trusts the old `ca.crt`. Restore the file from backup, or replace the CA on purpose with `ROTATE_CA=1` (below). |

Regression checks for these cases (runs on scratch copies, never touches `pki/out`):

```powershell
docker run --rm -v "${PWD}\pki:/src:ro" alpine:3.20 sh -c "apk add -q openssl >/dev/null && sh /src/test-gen-certs.sh"
```

| File in `pki/out/` (gitignored) | What | Lifetime |
|---|---|---|
| `ca.crt` | Lab root CA certificate. Give this to clients. | 10 years |
| `ca.key` | CA private key, mode 600, root-only. Never leaves `pki/out/`. | 10 years |
| `edge/edge.crt` | Leaf + CA chain for `aegis.local`, `localhost`, `127.0.0.1` | 90 days |
| `edge/edge.key` | Leaf key, EC P-256, mode 600, owned by UID 101 (nginx) | 90 days |

Compose mounts only `pki/out/edge` read-only at `/etc/nginx/pki` in the edge container. The CA
key and the lab SSH key sit next to it in `pki/out` and are never visible to nginx (threat model
F1: on Docker Desktop, bind-mounted files show as mode `0777`, so file permissions alone don't
protect them).

## TLS policy

Set in `edge/nginx.conf`; checked by the audit's `TLS-*` checks.

| Setting | Value | Why |
|---|---|---|
| Protocols | TLS 1.2, TLS 1.3 | TLS 1.0/1.1 are deprecated (RFC 8996) |
| TLS 1.2 ciphers | ECDHE + AES-GCM / ChaCha20-Poly1305 only | Forward secrecy; no CBC, no static-RSA key exchange |
| `ssl_prefer_server_ciphers` | off | Every offered cipher is strong; client picks the fastest |
| Session tickets | off | One ticket key across sessions weakens forward secrecy |
| Session cache | `shared:TLS:10m`, 1h timeout | Cheap resumption without tickets |

## Trusting the CA

### curl on Windows

Windows `curl.exe` uses Schannel, which fails closed when it cannot check revocation.
The lab CA publishes no CRL/OCSP, so add `--ssl-no-revoke`. The chain is still verified
against `ca.crt`.

```powershell
curl.exe --ssl-no-revoke --cacert pki\out\ca.crt -i https://localhost:8443/api/health
# Use the aegis.local name without editing the hosts file:
curl.exe --ssl-no-revoke --cacert pki\out\ca.crt --resolve aegis.local:8443:127.0.0.1 https://aegis.local:8443/healthz
```

Without `--cacert` the request must fail (`curl: (60)`); that is the expected result.

### curl / openssl on Linux or WSL

```sh
curl --cacert pki/out/ca.crt -i https://localhost:8443/api/health
```

### Browsers (optional)

Import `pki\out\ca.crt` into the **current user's** Trusted Root store, and remove it when you
are done with the lab:

```powershell
Import-Certificate -FilePath pki\out\ca.crt -CertStoreLocation Cert:\CurrentUser\Root
# later:
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -eq 'CN=Aegis Lab Root CA, O=Aegis Lab' | Remove-Item
```

The edge sends HSTS (`max-age` 2 years). After a browser has seen it over HTTPS it refuses plain
HTTP for that host name. That is safe for `localhost` in this lab (8080 only redirects), but
remember it if you later run something else on `http://localhost`.

## Verifying with `openssl s_client`

Windows has no openssl on PATH, so run the client in a container that shares the edge's
network namespace (`127.0.0.1:8443` is then the edge itself):

```powershell
docker run --rm --network container:aegis-edge -v "${PWD}\pki\out:/pki:ro" alpine:3.20 sh -c "apk add -q openssl >/dev/null; echo | openssl s_client -connect 127.0.0.1:8443 -servername aegis.local -CAfile /pki/ca.crt -tls1_3 2>&1 | grep -E '^New,|Verify return code'"
```

| Probe flag | Expected |
|---|---|
| `-tls1 -cipher DEFAULT@SECLEVEL=0` | handshake fails, `alert protocol version` |
| `-tls1_1 -cipher DEFAULT@SECLEVEL=0` | handshake fails, `alert protocol version` |
| `-tls1_2` | `New, TLSv1.2, Cipher is ECDHE-ECDSA-AES256-GCM-SHA384`, `Verify return code: 0 (ok)` |
| `-tls1_3` | `New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`, `Verify return code: 0 (ok)` |
| `-tls1_2 -cipher AES256-SHA` (CBC, static RSA) | handshake fails |

`DEFAULT@SECLEVEL=0` lets the *client* offer legacy protocols, so a refusal proves the
*server* refuses them.

Parse the `New, TLSv1.x, Cipher is ...` line, not the `SSL-Session` block: with TLS 1.3 the
session block is only printed if the post-handshake ticket arrives before stdin closes, so it is
missing in roughly one run in three.

## Expiry and rotation

Check the leaf (exit code 0 means more than 14 days left):

```powershell
docker run --rm -v "${PWD}\pki\out:/pki:ro" alpine:3.20 sh -c "apk add -q openssl >/dev/null; openssl x509 -in /pki/edge/edge.crt -noout -subject -enddate -checkend 1209600"
```

Rotate the leaf (keeps the CA, so clients that trust `ca.crt` need no change), then reload
nginx; no container restart is needed:

```powershell
.\aegis.ps1 certs --force          # Linux/WSL: make certs FORCE=1
docker exec aegis-edge nginx -s reload
```

Replace the CA as well only on purpose (for example after a CA key leak). Every client must then
re-import `ca.crt`:

```sh
docker run --rm -e ROTATE_CA=1 -v "$PWD/pki:/pki" alpine:3.20 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh --force"
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `curl: (60) schannel: the revocation status is unknown` | Schannel revocation check, lab CA has no CRL | add `--ssl-no-revoke` |
| `curl: (60)` without that message | CA not passed or not trusted | add `--cacert pki\out\ca.crt` |
| Name mismatch | Host not in the SAN list | use `localhost`, `127.0.0.1`, or `aegis.local` via `--resolve` |
| Edge exits with `cannot load certificate` | Leaf files missing and `up` was bypassed (plain `docker compose up`) | `.\aegis.ps1 up` (reissues the leaf) |
| `pki: ERROR: CA is incomplete` | `ca.crt` or `ca.key` deleted | Restore it from backup; or `ROTATE_CA=1` to replace the CA on purpose |
| `EDGE_HTTPS_PORT=... is not supported` | HTTPS port overridden in `.env` | Remove `EDGE_HTTPS_PORT` from `.env` (8443 is fixed) |
| `sh: /pki/gen-certs.sh: not found` or `$'\r'` errors | Script checked out with CRLF | `.gitattributes` pins `*.sh` to LF; re-checkout the file |
