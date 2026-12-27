# Aegis in three minutes

Follow one request from the HTTPS edge to the private API. Then compare the
same 34 checks on two configurations of that API.

Use a disposable Linux or WSL lab with the [quickstart prerequisites](../README.md#quickstart),
an SSH client and a fresh `.env` from the quickstart. Keep loopback ports 8080,
8443, 2222 and 3001 free. Pre-pull images for a live talk on a slow connection.
The evidence step restarts the stack, clears in-memory items and replaces the
local reports. Use a separate checkout and Docker host for the demo.

## 0:00–0:40 · Start the stack and follow a request

```sh
make up
docker compose up -d --wait --wait-timeout 120
curl -fsS --cacert pki/out/ca.crt -D - https://localhost:8443/api/health
```

Look for HTTP 200, `"status":"ok"`, HSTS and Content-Security-Policy.
The client trusts the lab CA for this request. The edge forwards the request
to port 3080 on the internal network.

## 0:40–1:15 · Check operator access and the SSH jail

```sh
ssh -i pki/out/id_ed25519 -o BatchMode=yes -o StrictHostKeyChecking=accept-new -p 2222 ops@127.0.0.1 id -un
docker exec aegis-bastion fail2ban-client set sshd banip 192.0.2.44
docker exec aegis-bastion fail2ban-client status sshd
docker exec aegis-bastion fail2ban-client set sshd unbanip 192.0.2.44
docker exec aegis-bastion fail2ban-client status sshd
```

The login returns `ops`. Use the documentation address `192.0.2.44` in an empty lab
jail. Watch it appear in the banned list and then disappear. This administrative
test exercises the jail's state changes. Automatic detection of failed logins
and packet blocking need separate verification. The `aegis-log` fallback only
records decisions. Check the action in the next step.

![The sshd jail shows one administrative ban for 192.0.2.44](demo/jail.png)

## 1:15–1:45 · Read the audit

```sh
make audit
make status
head -n 17 reports/after.md
grep -E 'TLS-02|HTTP-02|HTTP-08|LOG-03' reports/after.md
```

With PowerShell installed, `pwsh -File ./aegis.ps1 status` gives the view below.
Point out the three healthy containers, certificate lifetime, latest score and
active fail2ban action.

![PowerShell status showing three healthy services and the iptables action](demo/status.png)

In the rehearsal, TLS-02 recorded a protocol-version alert for TLS 1.1.
HTTP-02 recorded 404 for both dotfile checks. HTTP-08 saw the first 429 on
request six, with 20 of 25 requests throttled. The exact count varies with
timing. LOG-03 confirmed the SSH jail was active.

![Summary of the hardened report with 34 passes, zero failures and zero skips](demo/after.png)

## 1:45–3:00 · Compare both configurations

```sh
make evidence
head -n 19 reports/score.md
```

While the command runs, explain the order. The runner starts the isolated
baseline, records its results, removes it and brings the hardened services back.
It checks that both runs used the same app image and leaf certificate.

| Rehearsal | Baseline | Hardened |
| --- | ---: | ---: |
| Weighted score | 33/100 | 100/100 |
| Header checks passed | 1/9 | 9/9 |
| TLS checks passed | 4/6 | 6/6 |

The gain was **67 percentage points**, above the 40-point target. The score
covers the checks listed in [the audit](AUDIT.md). See [the baseline guide](BASELINE.md)
for host-dependent results and interrupted runs. Finish with `make down` when done.

The [first Ubuntu rehearsal](https://github.com/vuongnguyen-se/application-hardener/actions/runs/51970636915)
provided the PowerShell and report captures. The [second rehearsal](https://github.com/vuongnguyen-se/application-hardener/actions/runs/51971420318)
included the jail capture and verified the active ban count returned to zero.
It took 70 seconds for the automated steps. The screenshots show captured
command output rendered for readability.
