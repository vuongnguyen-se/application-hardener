#!/bin/sh
# Regression checks for pki/ensure-keys.sh and `make up` ordering. Each case runs
# on a scratch copy, so the real pki/out is never touched. Run (Windows or Linux):
#   docker run --rm -v "<repo>:/src:ro" alpine:3.20 sh -c "apk add -q openssh-keygen make >/dev/null && sh /src/pki/test-ensure-keys.sh"
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0; FAIL=0
check() { desc="$1"; shift; if "$@"; then PASS=$((PASS + 1)); echo "PASS  $desc"; else FAIL=$((FAIL + 1)); echo "FAIL  $desc"; fi; }
fresh() { D="$(mktemp -d)"; mkdir -p "$D/pki"; cp "$REPO/pki/ensure-keys.sh" "$D/pki/"; O="$D/pki/out"; }
keys() { sh "$D/pki/ensure-keys.sh" >"$D/log" 2>&1; }
h() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
valid_auth() { [ -f "$O/authorized_keys" ] && [ "$(cat "$O/authorized_keys")" = "$(head -n 1 "$O/id_ed25519.pub")" ] && grep -q '^ssh-ed25519 ' "$O/authorized_keys"; }

# 1. Fresh checkout: key pair and authorized_keys created; rerun changes nothing.
fresh
check "fresh: succeeds" keys
check "fresh: authorized_keys is a valid file" valid_auth
k="$(h "$O/id_ed25519")"; a="$(h "$O/authorized_keys")"; keys
check "fresh: rerun keeps key and authorized_keys" test "$k" = "$(h "$O/id_ed25519")" -a "$a" = "$(h "$O/authorized_keys")"

# 2. Public half missing: recovered from the private key, which stays unchanged.
k="$(h "$O/id_ed25519")"; a="$(h "$O/authorized_keys")"; rm "$O/id_ed25519.pub"
check "pub missing: succeeds" keys
check "pub missing: private key unchanged" test "$k" = "$(h "$O/id_ed25519")"
check "pub missing: pub recovered" test -f "$O/id_ed25519.pub"
check "pub missing: authorized_keys unchanged and valid" test "$a" = "$(h "$O/authorized_keys")"

# 3. Public half missing and a broken one-byte authorized_keys: repaired.
rm "$O/id_ed25519.pub"; printf '\n' > "$O/authorized_keys"
check "pub missing + 1-byte authorized_keys: succeeds" keys
check "pub missing + 1-byte authorized_keys: repaired" valid_auth

# 4. Private key missing: refuse, change nothing.
p="$(h "$O/id_ed25519.pub")"; a="$(h "$O/authorized_keys")"; rm "$O/id_ed25519"
keys; rc=$?
check "private key missing: fails" test "$rc" -ne 0
check "private key missing: pub and authorized_keys unchanged" test "$p" = "$(h "$O/id_ed25519.pub")" -a "$a" = "$(h "$O/authorized_keys")"
check "private key missing: no new key created" test ! -f "$O/id_ed25519"

# 5. Corrupt or foreign public key: refuse, authorized_keys untouched.
fresh; keys; a="$(h "$O/authorized_keys")"
echo "not a key" > "$O/id_ed25519.pub"; keys; rc=$?
check "corrupt pub: fails and authorized_keys unchanged" test "$rc" -ne 0 -a "$a" = "$(h "$O/authorized_keys")"
ssh-keygen -q -t ed25519 -N "" -f "$D/other" && cp "$D/other.pub" "$O/id_ed25519.pub"; keys; rc=$?
check "foreign pub: fails and authorized_keys unchanged" test "$rc" -ne 0 -a "$a" = "$(h "$O/authorized_keys")"

# 6. authorized_keys is a directory (what Docker creates): clear error, left alone.
fresh; mkdir -p "$O/authorized_keys"; keys; rc=$?
check "authorized_keys directory: fails" test "$rc" -ne 0
check "authorized_keys directory: says it is a directory" grep -q "is a directory" "$D/log"
check "authorized_keys directory: not removed" test -d "$O/authorized_keys"

# 7. `make up` prepares the file before Compose starts (stub docker records the
#    state at each `docker compose` call; other docker calls, e.g. certs, are no-ops).
fresh; cp "$REPO/Makefile" "$D/"; mkdir -p "$D/bin"
printf '#!/bin/sh\n[ "$1" = compose ] || exit 0\n[ -f "%s/pki/out/authorized_keys" ] && echo FILE >> "%s/docker.calls" || echo NOFILE >> "%s/docker.calls"\n' "$D" "$D" "$D" > "$D/bin/docker"
chmod +x "$D/bin/docker"
(cd "$D" && PATH="$D/bin:$PATH" make -s up >/dev/null 2>&1); rc=$?
check "make up: succeeds on a fresh checkout" test "$rc" -eq 0
check "make up: authorized_keys was a valid file before compose ran" test "$(sort -u "$D/docker.calls" 2>/dev/null)" = "FILE"
check "make up: authorized_keys valid afterwards" valid_auth

echo "---"
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
