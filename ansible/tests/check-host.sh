#!/usr/bin/env bash
# Checks a host hardened by the hardened_web role from outside the role, the way a
# client would see it. Run on the host itself after the playbook, with sudo rights.
#   ansible/tests/check-host.sh <domain> <ssh-user> <ssh-private-key>
# Exits non-zero on the first check that fails. Requests come from 127.0.0.1, which
# the role's fail2ban ignoreip list never bans.
set -euo pipefail

domain="${1:?domain}"
ssh_user="${2:?ssh user}"
ssh_key="${3:?ssh private key}"
resolve=(--resolve "$domain:80:127.0.0.1" --resolve "$domain:443:127.0.0.1")
base="https://$domain"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)

fail() { printf 'FAIL  %s\n' "$1" >&2; exit 1; }

check() { # check <label> <command...>: the command must succeed
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then printf 'PASS  %s\n' "$label"; else fail "$label"; fi
}

refused() { # refused <label> <command...>: the command must fail
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then fail "$label"; else printf 'PASS  %s\n' "$label"; fi
}

status() { # status <curl args...>: prints the HTTP status code, 000 if there was none
  curl -sk -o /dev/null -w '%{http_code}' "${resolve[@]}" "$@" || true
}

expect() { # expect <code> <label> <curl args...>
  local want="$1" label="$2" got
  shift 2
  got="$(status "$@")"
  [[ "$got" == "$want" ]] || fail "$label: wanted $want, got $got"
  printf 'PASS  %s (%s)\n' "$label" "$got"
}

# HTTP and HTTPS
expect 308 "port 80 redirects to HTTPS" "http://$domain/"
headers="$(curl -sk -D - -o /dev/null "${resolve[@]}" "$base/healthz" || true)"
check "HTTPS /healthz answers HTTP/2 204" grep -qE '^HTTP/2 204' <<<"$headers"
for h in strict-transport-security content-security-policy 'x-content-type-options: nosniff' x-frame-options; do
  check "header $h" grep -qi "^$h" <<<"$headers"
done
check "Server header is present" grep -qi '^server: nginx' <<<"$headers"
refused "Server header hides the version" grep -qiE '^server: nginx/' <<<"$headers"

# Request filtering. The method check runs before the rate limit; the rest count
# towards the burst of 10, so they come before the rate-limit check.
expect 404 "dotfile path is hidden" "$base/.git/config"
expect 404 "scanner path is hidden" "$base/wp-login.php"
expect 405 "TRACE is refused" -X TRACE "$base/"
expect 413 "2 MB body is refused" -X POST -H 'Content-Type: application/json' \
  --data-binary @<(head -c 2097152 /dev/zero) "$base/api/items"

# Rate limit: 30 quick requests must run past the burst and see a 429.
codes="$(for _ in $(seq 30); do status "$base/api/"; echo; done)"
check "rate limit answers 429 after the burst" grep -qx 429 <<<"$codes"

# TLS
check "TLS 1.3 connects" openssl s_client -connect 127.0.0.1:443 -servername "$domain" -tls1_3 </dev/null
refused "TLS 1.1 is refused" openssl s_client -connect 127.0.0.1:443 -servername "$domain" \
  -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' </dev/null
refused "an unknown SNI name is refused" curl -sk -o /dev/null \
  --resolve "unknown.invalid:443:127.0.0.1" https://unknown.invalid/

# SSH: a key login works, and a login without a key is turned away at publickey.
check "SSH key login works" ssh "${ssh_opts[@]}" -i "$ssh_key" "$ssh_user@127.0.0.1" true
no_key="$(ssh "${ssh_opts[@]}" -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password,keyboard-interactive "$ssh_user@127.0.0.1" true 2>&1 || true)"
check "SSH password login is not offered" grep -q 'Permission denied (publickey)' <<<"$no_key"

# Firewall and bans
ufw_out="$(sudo ufw status verbose)"
check "ufw is active" grep -q 'Status: active' <<<"$ufw_out"
check "ufw denies incoming by default" grep -q 'deny (incoming)' <<<"$ufw_out"
jails="$(sudo fail2ban-client status)"
check "fail2ban runs the sshd jail" grep -q sshd <<<"$jails"
check "fail2ban runs the aegis-nginx jail" grep -q aegis-nginx <<<"$jails"

echo "All host checks passed."
