# Runbook

What to do when something goes wrong, one procedure per failure. Every command on this page was
run, and the output under **Evidence** is what it printed.

- **Where the evidence comes from:** two runs on a GitHub Actions `ubuntu-24.04` runner on
  26 Dec 2026 (Docker 28.0.4), with the stack started by `make up`. The output is trimmed to the relevant
  lines, and long hashes are shortened.
- **Commands:** each step gives the Windows command (`.\aegis.ps1`) and the Linux or WSL
  command (`make`). Plain `docker` commands are the same on both.
- **Prefix:** `ssh-lab` below stands for
  `ssh -i pki/out/id_ed25519 -p 2222 -o IdentitiesOnly=yes -o UserKnownHostsFile=pki/out/known_hosts ops@127.0.0.1`.
  On Windows, `.\aegis.ps1 ssh` runs the same thing.
- **Check after every procedure:** `.\aegis.ps1 audit` (Linux: `make audit`) must end with
  `verdict=PASS score=100/100`.

| # | Procedure | Signal |
|---|---|---|
| 1 | [Certificate expiring or expired](#1-certificate-expiring-or-expired) | TLS errors; TLS-06 fails; `checkend` says it will expire |
| 2 | [Lost or rotated SSH key](#2-lost-or-rotated-ssh-key) | key deleted, leaked, or `Permission denied (publickey)` |
| 3 | [Your IP is banned](#3-your-ip-is-banned) | `Connection reset` or `Connection closed` on port 2222 |
| 4 | [Edge unhealthy](#4-edge-unhealthy) | `aegis-edge` restarting or `unhealthy` |
| 5 | [Suspected app compromise](#5-suspected-app-compromise) | odd app behaviour, unexpected processes or log lines |
| 6 | [Secret rotation](#6-secret-rotation) | token leaked, or routine rotation |
| 7 | [Disk and log growth](#7-disk-and-log-growth) | disk filling, large log volumes |
| 8 | [Full rebuild from zero](#8-full-rebuild-from-zero) | state is unknown, or to prove a clean machine works |

## 1. Certificate expiring or expired

The leaf lasts 90 days. Rotating it keeps the CA, so clients that trust `ca.crt` need no change.

1. Check the leaf. `Certificate will not expire` means more than 14 days are left; `will expire`
   means rotate now.

   ```sh
   docker run --rm -v "$PWD/pki/out:/pki:ro" alpine:3.24 sh -c "apk add -q openssl >/dev/null; openssl x509 -in /pki/edge/edge.crt -noout -subject -enddate -checkend 1209600"
   ```

   On Windows PowerShell, use `-v "${PWD}\pki\out:/pki:ro"`.
2. Rotate the leaf: `.\aegis.ps1 certs --force` (Linux: `make certs FORCE=1`).
3. Load it without a restart: `docker exec aegis-edge nginx -s reload`.
4. Verify that the edge serves the new serial number and still answers:

   ```sh
   echo | openssl s_client -connect 127.0.0.1:8443 -servername localhost 2>/dev/null | openssl x509 -noout -serial -enddate
   curl -sS --cacert pki/out/ca.crt -o /dev/null -w '%{http_code}\n' https://localhost:8443/healthz
   ```

   On Windows, add `--ssl-no-revoke` to `curl.exe`.

**Evidence**

```text
$ docker run ... openssl x509 -in /pki/edge/edge.crt -noout -subject -enddate -checkend 1209600
subject=O=Aegis Lab, CN=aegis.local
notAfter=Mar 26 10:27:22 2027 GMT
Certificate will not expire
$ echo | openssl s_client ... | openssl x509 -noout -serial -enddate
serial=171BBB440AA6153B7D16...
notAfter=Mar 26 10:27:22 2027 GMT
$ make certs FORCE=1
/tmp/tmp.ADPNDF/edge-leaf.crt: OK
pki: edge certificate valid until Mar 26 10:27:46 2027 GMT
$ docker exec aegis-edge nginx -s reload
$ echo | openssl s_client ... | openssl x509 -noout -serial -enddate
serial=538C4FCA8DC8F0E88CA3...
notAfter=Mar 26 10:27:46 2027 GMT
$ curl -sS --cacert pki/out/ca.crt -o /dev/null -w '%{http_code}\n' https://localhost:8443/healthz
204
```

If the CA itself is lost or leaked, see "Replace the CA" in [tls.md](tls.md). Every client then
has to trust the new `ca.crt`.

## 2. Lost or rotated SSH key

`keys` never replaces a valid key, so to rotate it, delete the old pair first. The bastion copies
`authorized_keys` when it starts, so restart it afterwards.

1. If the key leaked, keep a copy outside `pki/out` for step 4, then remove the pair:
   `Remove-Item pki\out\id_ed25519, pki\out\id_ed25519.pub` (Linux: `rm pki/out/id_ed25519 pki/out/id_ed25519.pub`).
2. Create a new pair and `authorized_keys`: `.\aegis.ps1 keys` (Linux: `make keys`).
3. Load it: `docker compose restart bastion`.
4. Verify that the new key logs in and the old one is refused.

**Evidence**

```text
$ ssh-lab 'echo login-ok'
login-ok
$ rm pki/out/id_ed25519 pki/out/id_ed25519.pub
$ make keys
keys: generating lab SSH key (ed25519, no passphrase)
keys: authorized_keys written from id_ed25519.pub
$ docker compose restart bastion
 Container aegis-bastion  Restarting
 Container aegis-bastion  Started
$ ssh-lab 'echo new-key-ok'
new-key-ok
$ ssh -i /tmp/old_key -p 2222 ... ops@127.0.0.1 true
ops@127.0.0.1: Permission denied (publickey).
```

## 3. Your IP is banned

fail2ban bans a source for 300 s after 3 failed logins within 300 s ([ssh.md](ssh.md)). Every
host client reaches the bastion through the
same Docker gateway address, so one ban locks out every operator on the machine
([THREAT-MODEL.md](THREAT-MODEL.md) F2).

1. Confirm the ban and see who caused it:

   ```sh
   docker exec aegis-bastion fail2ban-client status sshd
   docker exec aegis-bastion sh -c 'grep -h "Invalid user" /var/log/auth.log | tail -3'
   docker exec aegis-bastion sh -c 'tail -3 /var/log/fail2ban.log'
   ```

2. Lift it: `.\aegis.ps1 unban` (Linux: `docker exec aegis-bastion fail2ban-client unban --all`).
   To lift one address, use `.\aegis.ps1 unban <ip>` (Linux: `fail2ban-client set sshd unbanip <ip>`).
   Or wait: the ban ends by itself after 300 s.
3. **Wait about 20 seconds before logging in.** OpenSSH 9.8 and later keep their own penalty box
   (`PerSourcePenalties`, minimum 15 s). It refuses the same source for a short time after failed
   logins, even once fail2ban has lifted the ban. A login straight after `unban` gets
   `Connection closed`. This is expected, so wait instead of retrying: every retry can extend
   the penalty.
4. Root cause: the `Invalid user` lines name the user that was tried. In the lab it is usually a
   typo in the user name, the wrong key, or `brute`.

**Evidence**

```text
$ docker exec aegis-bastion fail2ban-client status sshd
`- Actions
   |- Currently banned:	1
   |- Total banned:	1
   `- Banned IP list:	172.18.0.1
$ ssh-lab true
Connection reset by 127.0.0.1 port 2222
$ docker exec aegis-bastion sh -c 'grep -h "Invalid user" /var/log/auth.log | tail -3'
Dec 26 10:31:18 sshd-session[63]: Invalid user nosuchuser from 172.18.0.1 port 57400
Dec 26 10:31:18 sshd-session[65]: Invalid user nosuchuser from 172.18.0.1 port 57412
Dec 26 10:31:18 sshd-session[67]: Invalid user nosuchuser from 172.18.0.1 port 57426
$ docker exec aegis-bastion sh -c 'tail -3 /var/log/fail2ban.log'
... fail2ban.actions        [38]: NOTICE  [sshd] Ban 172.18.0.1
$ docker exec aegis-bastion fail2ban-client unban --all
1
$ ssh-lab 'echo login-ok'
Connection closed by 127.0.0.1 port 2222
$ # retried every 5 s
login-ok
login worked again 20s after the first retry
$ docker exec aegis-bastion sshd -T | grep -i persourcepenalties
persourcepenalties crash:90 authfail:5 noauth:1 invaliduser:5 grace-exceeded:10 refuseconnection:10 max:600 min:15 ...
```

## 4. Edge unhealthy

The edge configuration is built into the image, so a bad config shows up as a restart loop
after the next build.

1. Look at the state and the last log lines. `nginx: [emerg]` names the file and the line:

   ```sh
   docker ps --filter name=aegis-edge --format '{{.Names}}: {{.Status}}'
   docker compose logs --tail=5 edge
   ```

2. Test the config without the running container (the stopped edge can't run `nginx -t`):

   ```sh
   docker run --rm --add-host app:127.0.0.1 -v "$PWD/pki/out/edge:/etc/nginx/pki:ro" aegis-edge nginx -t
   ```

3. Roll back the config change: `git diff edge/` to see it, then `git checkout -- edge/` (or fix
   the line).
4. Rebuild and start only the edge: `docker compose up -d --build edge`. Then check that it is
   `healthy` and `/healthz` answers `204`.

If the logs show `cannot load certificate`, the leaf files are missing. Run `.\aegis.ps1 up`
(Linux: `make up`), which reissues them ([tls.md](tls.md)).

**Evidence** (after a deliberate typo, `ssl_sesion_timeout`, in `edge/nginx.conf`)

```text
$ docker ps --filter name=aegis-edge --format '{{.Names}}: {{.Status}}'
aegis-edge: Restarting (1) Less than a second ago
$ docker compose logs --tail=5 edge
aegis-edge  | nginx: [emerg] unknown directive "ssl_sesion_timeout" in /etc/nginx/nginx.conf:55
$ docker run --rm --add-host app:127.0.0.1 -v "$PWD/pki/out/edge:/etc/nginx/pki:ro" aegis-edge nginx -t
nginx: [emerg] unknown directive "ssl_sesion_timeout" in /etc/nginx/nginx.conf:55
nginx: configuration file /etc/nginx/nginx.conf test failed
$ git diff --stat
 edge/nginx.conf | 2 +-
$ git checkout -- edge/
$ docker compose up -d --build edge
 Container aegis-edge  Started
$ docker ps --filter name=aegis-edge --format '{{.Names}}: {{.Status}}'
aegis-edge: Up 6 seconds (healthy)
$ curl -sS --cacert pki/out/ca.crt -o /dev/null -w '%{http_code}\n' https://localhost:8443/healthz
204
```

## 5. Suspected app compromise

Cut the app off first, keep the evidence, then replace it. The app's only network is `app-net`,
so disconnecting it isolates it from the edge, the bastion and everything else.

1. Isolate: `docker network disconnect aegis_app-net aegis-app`. The edge then answers `502` on
   `/api/` and `204` on `/healthz`.
2. Capture before you rebuild (recreating the container deletes its logs):

   Keep the capture private. The full inspect output contains `API_TOKEN`, and
   access logs may contain query strings. The repository ignores `/incident/`.
   Redact sensitive values before sharing any excerpts.

   ```sh
   mkdir incident
   docker logs --timestamps aegis-app > incident/app.log 2>&1
   docker inspect aegis-app > incident/app-inspect.json
   docker diff aegis-app      # changed files; empty is expected on a read-only root
   docker top aegis-app       # running processes; only `node server.js` is expected
   docker exec aegis-edge sh -c 'grep "/api/" /var/log/nginx/access.log' > incident/edge-api.log
   ```

3. Replace the container from a fresh build: `docker compose up -d --force-recreate --build app`.
   If the token may have leaked, do procedure 6 as well.
4. Verify that all three containers are `healthy` and `/api/health` answers `200`.

**Evidence**

```text
$ docker network disconnect aegis_app-net aegis-app
$ curl -sS --cacert pki/out/ca.crt -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/health
502
$ docker logs --timestamps aegis-app > /tmp/incident/app.log 2>&1; wc -l < /tmp/incident/app.log
1
$ docker inspect aegis-app > /tmp/incident/app-inspect.json; wc -c < /tmp/incident/app-inspect.json
9989
$ docker diff aegis-app
$ docker top aegis-app
UID      PID    PPID   C   STIME   TTY   TIME       CMD
packer   4381   4356   0   10:28   ?     00:00:00   node server.js
$ docker compose up -d --force-recreate --build app
 Container aegis-app  Recreated
 Container aegis-app  Started
$ docker ps --filter name=aegis- --format '{{.Names}}: {{.Status}}'
aegis-app: Up 6 seconds (healthy)
aegis-edge: Up 16 seconds (healthy)
aegis-bastion: Up 50 seconds (healthy)
$ curl -sS --cacert pki/out/ca.crt -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/health
200
```

`docker top` shows host user names: `packer` is how this runner names UID 1000, the `node` user
in the container.

## 6. Secret rotation

`API_TOKEN` is read when the app container is created. `docker compose restart` keeps the old
value; the container has to be recreated.

1. Make a new token, 64 hex characters from a secure random source:

   ```powershell
   $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { '{0:x2}' -f $_ })
   ```

   (Linux: `openssl rand -hex 32`.)
2. Put it in `.env` as `API_TOKEN=<new token>`.
3. Recreate the app: `.\aegis.ps1 restart` (Linux: `make restart`). Both run
   `docker compose up -d`, which recreates only the containers whose settings changed.
4. Verify that the old token gets `401` and the new one `201` on `POST /api/items`, then run the
   audit.

**Evidence** (the runner sets the token through the environment, which Compose reads the same
way as `.env`, and recreates only the app)

```text
$ docker compose up -d app
 Container aegis-app  Recreate
 Container aegis-app  Recreated
 Container aegis-app  Started
$ curl ... -H "Authorization: Bearer <old token>" --data '{"title":"rotation check"}' .../api/items
401
$ curl ... -H "Authorization: Bearer <new token>" --data '{"title":"rotation check"}' .../api/items
201
$ make audit
aegis-audit [hardened] verdict=PASS score=100/100 pass=34 fail=0 skip=0 json=reports/after.json md=reports/after.md
```

## 7. Disk and log growth

Three named volumes hold state: `edge-logs`, `bastion-logs` and `bastion-hostkeys`. There is no
log rotation in the lab.

1. Measure:

   ```sh
   docker system df -v        # the "Local Volumes" table; look for aegis_*
   docker exec aegis-edge du -sh /var/log/nginx
   docker exec aegis-bastion du -sh /var/log
   ```

2. Keep a copy if you need it (`docker exec aegis-edge cat /var/log/nginx/access.log > edge-access.log`),
   then empty the edge log and make nginx reopen it:

   ```sh
   docker exec aegis-edge sh -c ': > /var/log/nginx/access.log'
   docker exec aegis-edge nginx -s reopen
   ```

3. Verify that new requests are still logged (`/healthz` is not logged, so use an `/api/` path).
4. `docker system df` also shows build cache and old images; `docker image prune` and
   `docker builder prune` reclaim them. Never run `docker volume prune` on a shared host: it
   deletes every unused volume, not only the ones from this project.

Rotation plan for anything longer-lived than the lab: a size cap with logrotate (or a sidecar)
that sends `nginx -s reopen` after each rotation; or the opt-in Loki stack (P7-10) with 14-day
retention, after which the volumes only need emptying now and then.

**Evidence**

```text
$ docker system df -v | grep -E 'VOLUME NAME|aegis_'
VOLUME NAME              LINKS     SIZE
aegis_bastion-hostkeys   1         494B
aegis_bastion-logs       1         13.66kB
aegis_edge-logs          1         14.49kB
$ docker exec aegis-edge du -sh /var/log/nginx
24.0K	/var/log/nginx
$ docker exec aegis-edge sh -c ': > /var/log/nginx/access.log'
$ docker exec aegis-edge nginx -s reopen
$ docker exec aegis-edge du -sh /var/log/nginx
8.0K	/var/log/nginx
$ curl -sS --cacert pki/out/ca.crt -o /dev/null https://localhost:8443/api/health; docker exec aegis-edge wc -l /var/log/nginx/access.log
1 /var/log/nginx/access.log
```

The last command is from the second run. The first run requested `/healthz`, which is not
logged, and so showed `0`.

## 8. Full rebuild from zero

Use it when the state is unknown, or to prove that a clean machine works. It deletes the
volumes (logs, bastion host key) and, in step 2, the lab CA and SSH key.

1. Stop everything and delete the volumes: `.\aegis.ps1 reset` (Linux: `make reset`).
2. Optional, for a truly clean start: delete `pki/out` (Linux: `sudo rm -rf pki/out`, because
   some files belong to UID 101 and root). Clients that trusted the old `ca.crt` must import
   the new one, and the bastion gets a new host key, so remove its line from
   `pki/out/known_hosts` if you kept that file.
3. Start: `.\aegis.ps1 up` (Linux: `make up`). It creates the CA, the leaf and the SSH key, then
   builds and starts the stack.
4. Wait until all three containers are `healthy`, then run the audit.

**Evidence**

```text
$ make reset
 Container aegis-edge  Removed
 Container aegis-app  Removed
 Container aegis-bastion  Removed
 Volume aegis_bastion-hostkeys  Removed
 Volume aegis_bastion-logs  Removed
 Volume aegis_edge-logs  Removed
 Network aegis_mgmt-net  Removed
 Network aegis_app-net  Removed
 Network aegis_edge-net  Removed
$ sudo rm -rf pki/out && ls pki
ensure-keys.sh  gen-certs.sh  test-ensure-keys.sh  test-gen-certs.sh  test-keys.ps1
$ make up
aegis-app       ...   Up 5 seconds (healthy)
aegis-bastion   ...   Up 5 seconds (healthy)    127.0.0.1:2222->22/tcp
aegis-edge      ...   Up Less than a second (health: starting)   127.0.0.1:8080->8080/tcp, 80/tcp, 127.0.0.1:8443->8443/tcp
up to healthy: 14s
$ make audit
aegis-audit [hardened] verdict=PASS score=100/100 pass=34 fail=0 skip=0 json=reports/after.json md=reports/after.md
```

The `80/tcp` in the edge's port list is metadata from the base image (`EXPOSE 80`). Nothing
listens on it and nothing publishes it.
