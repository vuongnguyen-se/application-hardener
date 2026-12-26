# Docker and UFW: published ports skip the host firewall

If you turn on UFW with "deny incoming" and then publish a container port on all interfaces
(`-p 8080:80`, or `"8080:80"` in Compose), that port is still reachable from other machines.
This page shows why, proves it, and lists the fixes. Aegis avoids the problem by publishing
every port on `127.0.0.1` only ([DECISIONS.md](DECISIONS.md) decision 10).

## Why it happens

UFW filters the `INPUT` chain: traffic addressed to the host itself. Docker rewrites traffic for
a published port in the `nat` table (`PREROUTING`, chain `DOCKER`) to the container's address
**before** filtering. After that rewrite the packet is no longer for the host; it is forwarded to
a container, so it goes through `FORWARD`, where Docker's own rules accept it. UFW's `INPUT`
rules never see it.

Docker leaves one chain for you: `DOCKER-USER`, evaluated in `FORWARD` before Docker's rules.
Rules you put there apply to container traffic.

## Proof

Run on 26 Dec 2026 on a GitHub Actions `ubuntu-24.04` runner (Docker 28.0.4, UFW enabled). Output is trimmed to the
relevant lines. The
"outside" client is a separate network namespace connected to the host by a veth pair, so its
traffic arrives on a normal interface like a machine on the LAN would. `probe` is `curl` run from
that namespace against the host address `192.168.77.1`.

UFW denies all incoming traffic except SSH:

```text
$ sudo ufw status verbose
Status: active
Default: deny (incoming), allow (outgoing), deny (routed)
To                         Action      From
22/tcp                     ALLOW IN    Anywhere
```

A plain host service on 9091 is blocked. A container published on `0.0.0.0:9090` is not:

```text
$ probe 192.168.77.1:9091   # python http.server on the host
port 9091: blocked
$ probe 192.168.77.1:9090   # docker run -p 0.0.0.0:9090:80 nginx
port 9090: reachable
$ sudo iptables -t nat -S DOCKER | grep 9090
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 9090 -j DNAT --to-destination 172.17.0.2:80
$ sudo iptables -S DOCKER-USER
-N DOCKER-USER
-A DOCKER-USER -j RETURN
```

## Fixes

**A. A rule in `DOCKER-USER`.** Drop new connections from the outside interface to the published
port, and allow only what you mean to expose. Match on the original port (`--ctorigdstport`),
because by the time the packet reaches `FORWARD` its destination is already the container's port.

```text
$ sudo iptables -I DOCKER-USER -i veth-host -m conntrack --ctstate NEW -m conntrack --ctorigdstport 9090 -j DROP
$ probe 192.168.77.1:9090
port 9090: blocked
$ sudo iptables -D DOCKER-USER -i veth-host -m conntrack --ctstate NEW -m conntrack --ctorigdstport 9090 -j DROP
$ probe 192.168.77.1:9090
port 9090: reachable
```

On a real server, replace `veth-host` with the public interface (for example `eth0`) and make the
rule persistent. The `ufw-docker` helper writes equivalent rules into UFW's `after.rules`.

**B. Publish on loopback only.** This is what Aegis does. The port is then reachable from the host
itself and from nowhere else, whatever the firewall says:

```text
$ docker run -d -p 127.0.0.1:9090:80 nginx
$ probe 192.168.77.1:9090
port 9090: blocked
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/
200
```

A reverse proxy on the host (or a load balancer) then decides what is public.

**C. Don't publish at all.** Services that only other containers need, like the Aegis app on
3080, belong on an internal network with no `ports:` entry.

## Aegis on the same runner

Only the edge and the bastion publish ports, all on `127.0.0.1`. None of them, nor the app, is
reachable from the outside namespace:

```text
$ docker ps --filter name=aegis- --format '{{.Names}}\t{{.Ports}}'
aegis-edge	127.0.0.1:8080->8080/tcp, 80/tcp, 127.0.0.1:8443->8443/tcp
aegis-bastion	127.0.0.1:2222->22/tcp
aegis-app
$ probe 192.168.77.1:8080
port 8080: blocked
$ probe 192.168.77.1:8443
port 8443: blocked
$ probe 192.168.77.1:2222
port 2222: blocked
$ probe 192.168.77.1:3080
port 3080: blocked
$ ss -ltn | grep -E ':(8080|8443|2222|3080) '
LISTEN 0      4096       127.0.0.1:8080      0.0.0.0:*
LISTEN 0      4096       127.0.0.1:8443      0.0.0.0:*
LISTEN 0      4096       127.0.0.1:2222      0.0.0.0:*
```

The audit covers the host side: NET-01 checks that only the expected ports answer and that the
Docker bindings are on loopback, NET-02 that the app port is not reachable from the host, and
NET-03 that no datastore port is open.

## When this matters for Aegis

Not for the lab as shipped. It matters the moment someone changes a `ports:` line to drop the
`127.0.0.1:` prefix, for example to reach the lab from another machine. Then UFW gives no
protection, and fix A (or a reverse proxy in front) is required. `audit/test_compose_hardening.py`
(PR #20) fails the build if a published port loses its loopback address.
