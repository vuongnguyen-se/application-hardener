#!/bin/sh
# Regression checks for pki/ensure-keys.sh and `make up` ordering. Each case runs
# on a scratch copy, so the real pki/out is never touched. Run (Windows or Linux):
#   docker run --rm -v "<repo>:/src:ro" alpine:3.24 sh -c "apk add -q openssh-keygen make >/dev/null && sh /src/pki/test-ensure-keys.sh"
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

# 7. Case-only differences: key material is case-sensitive.
flip_case() { # toggle the case of the last letter in the key field (field 2)
    awk '{k=$2; for (i=length(k); i>0; i--) { c=substr(k,i,1); if (c ~ /[a-z]/) { c=toupper(c); break } if (c ~ /[A-Z]/) { c=tolower(c); break } } $2=substr(k,1,i-1) c substr(k,i+1); print}'
}
fresh; keys; a="$(h "$O/authorized_keys")"; cp "$O/id_ed25519.pub" "$D/good.pub"
flip_case < "$D/good.pub" > "$O/id_ed25519.pub"; keys; rc=$?
check "case-only pub mismatch: fails and authorized_keys unchanged" test "$rc" -ne 0 -a "$a" = "$(h "$O/authorized_keys")"
cp "$D/good.pub" "$O/id_ed25519.pub"; flip_case < "$D/good.pub" > "$O/authorized_keys"
check "case-only stale authorized_keys: succeeds" keys
check "case-only stale authorized_keys: rewritten" valid_auth

# 8. `make up` / `make restart` prepare the file before Compose starts. The stub
#    docker records, at each call: for `compose`, whether authorized_keys is a
#    file and whether --build was passed; for `run` (certificate container),
#    who owns pki/out at that moment.
make_lab() {
    fresh; cp "$REPO/Makefile" "$D/"; mkdir -p "$D/bin"
    cat > "$D/bin/docker" <<EOF
#!/bin/sh
case "\$1" in
  compose) s=NOFILE; [ -f "$D/pki/out/authorized_keys" ] && s=FILE
           case "\$*" in *--build*) s="\$s+build" ;; esac
           echo "\$s" >> "$D/docker.calls" ;;
  run)     echo "run:\$(stat -c %U "$D/pki/out" 2>/dev/null || echo ABSENT)" >> "$D/run.calls" ;;
esac
exit 0
EOF
    chmod +x "$D/bin/docker"
}
lab_make() { (cd "$D" && PATH="$D/bin:$PATH" make -s "$@" >"$D/log" 2>&1); }
make_lab; lab_make up; rc=$?
check "make up: succeeds on a fresh checkout" test "$rc" -eq 0
check "make up: authorized_keys was a file at every compose call, up used --build" sh -c "! grep -q NOFILE '$D/docker.calls' && grep -qx 'FILE+build' '$D/docker.calls'"
check "make up: authorized_keys valid afterwards" valid_auth
rm "$O/authorized_keys"; : > "$D/docker.calls"; lab_make restart; rc=$?
check "make restart: missing authorized_keys is recreated before compose" test "$rc" -eq 0 -a "$(sort -u "$D/docker.calls")" = "FILE"
rm "$O/authorized_keys"; mkdir "$O/authorized_keys"; : > "$D/docker.calls"; lab_make restart; rc=$?
check "make restart: directory in its place stops before compose" test "$rc" -ne 0 -a ! -s "$D/docker.calls"

# 9. As a regular (non-root) user: pki/out belongs to that user before the
#    certificate container runs, and a root-owned pki/out gets a precise error.
#    Needs root to create the user (true in the alpine command above).
if [ "$(id -u)" = 0 ] && command -v adduser >/dev/null 2>&1; then
    id aegistest >/dev/null 2>&1 || adduser -D -u 1000 aegistest >/dev/null 2>&1 || adduser -D aegistest >/dev/null 2>&1
    as_user() { su aegistest -s /bin/sh -c "cd '$D' && PATH='$D/bin':\$PATH make -s $*" >"$D/log" 2>&1; }
    make_lab; chmod 755 "$D"; chown -R aegistest "$D"; as_user certs; rc=$?
    check "non-root make certs: pki/out owned by the user before the container ran" test "$rc" -eq 0 -a "$(cat "$D/run.calls")" = "run:aegistest"
    make_lab; chmod 755 "$D"; chown -R aegistest "$D"; as_user up; rc=$?
    check "non-root make up (fresh): succeeds, key created" test "$rc" -eq 0 -a -f "$O/id_ed25519"
    check "non-root make up (fresh): certificate container saw a user-owned pki/out" test "$(sort -u "$D/run.calls")" = "run:aegistest"
    make_lab; chmod 755 "$D"; chown -R aegistest "$D"; mkdir -p "$O"; chown root:root "$O"; chmod 755 "$O"
    as_user up; rc=$?
    check "non-root, root-owned pki/out: fails before any container" test "$rc" -ne 0 -a ! -s "$D/docker.calls" -a ! -s "$D/run.calls"
    check "non-root, root-owned pki/out: names the chown fix" grep -q "sudo chown .* pki/out" "$D/log"
else
    echo "SKIP  non-root cases (run the suite as root in the alpine container)"
fi

echo "---"
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
