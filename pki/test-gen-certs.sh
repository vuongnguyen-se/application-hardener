#!/bin/sh
# Regression checks for pki/gen-certs.sh. Each case runs on a scratch copy, so
# the real pki/out is never touched. Run (Windows or Linux):
#   docker run --rm -v "<repo>/pki:/src:ro" alpine:3.24 sh -c "apk add -q openssl >/dev/null && sh /src/test-gen-certs.sh"
set -u

SRC="$(cd "$(dirname "$0")" && pwd)/gen-certs.sh"
PASS=0; FAIL=0

check() { # check <description> <command...>
    desc="$1"; shift
    if "$@"; then PASS=$((PASS + 1)); echo "PASS  $desc"; else FAIL=$((FAIL + 1)); echo "FAIL  $desc"; fi
}
fresh() { D="$(mktemp -d)"; cp "$SRC" "$D/gen-certs.sh"; O="$D/out"; }
gen() { sh "$D/gen-certs.sh" "$@" >"$D/log" 2>&1; }
snap() { (cd "$O" 2>/dev/null && find . -type f -exec sha256sum {} + 2>/dev/null | sort); }
leaf_ok() { openssl verify -CAfile "$O/ca.crt" "$O/edge/edge.crt" >/dev/null 2>&1; }

# 1. First run on an empty directory creates the full set.
fresh
check "empty dir: first run succeeds" gen
check "empty dir: all four files created" test -f "$O/ca.crt" -a -f "$O/ca.key" -a -f "$O/edge/edge.crt" -a -f "$O/edge/edge.key"
check "empty dir: leaf verifies against CA" leaf_ok
check "empty dir: edge/ holds only edge.crt and edge.key (F1)" test "$(find "$O/edge" -mindepth 1 -maxdepth 1 -exec basename {} \; | sort | tr '\n' ' ')" = "edge.crt edge.key "
check "empty dir: edge/ is enterable by nginx (755)" test "$(stat -c %a "$O/edge")" = "755"
check "empty dir: no leaf left in out/ itself" test ! -e "$O/edge.crt" -a ! -e "$O/edge.key"

# 2. A second run with everything present changes nothing.
before="$(snap)"; gen
check "complete set: rerun is a no-op" test "$before" = "$(snap)"

# 3. --force rotates the leaf and keeps the CA.
ca_before="$(sha256sum "$O/ca.crt" "$O/ca.key")"; leaf_before="$(sha256sum "$O/edge/edge.crt")"
check "--force: succeeds" gen --force
check "--force: CA unchanged" test "$ca_before" = "$(sha256sum "$O/ca.crt" "$O/ca.key")"
check "--force: leaf replaced" test "$leaf_before" != "$(sha256sum "$O/edge/edge.crt")"
check "--force: new leaf verifies against the same CA" leaf_ok

# 4. Missing leaf key with an intact CA: leaf reissued, CA kept, then stable.
ca_before="$(sha256sum "$O/ca.crt" "$O/ca.key")"; rm "$O/edge/edge.key"
check "edge.key missing: succeeds" gen
check "edge.key missing: key recreated" test -f "$O/edge/edge.key"
check "edge.key missing: CA unchanged" test "$ca_before" = "$(sha256sum "$O/ca.crt" "$O/ca.key")"
check "edge.key missing: new leaf verifies" leaf_ok
before="$(snap)"; gen
check "edge.key missing: following run is a no-op" test "$before" = "$(snap)"

# 5. Missing CA key: renewal refuses and changes nothing.
rm "$O/ca.key"; before="$(snap)"
gen --force; rc=$?
check "ca.key missing + --force: exits 2" test "$rc" -eq 2
check "ca.key missing + --force: files unchanged" test "$before" = "$(snap)"
check "ca.key missing + --force: no CA key created" test ! -f "$O/ca.key"
check "ca.key missing + --force: prints recovery steps" grep -q "nothing was changed" "$D/log"
gen; rc=$?
check "ca.key missing, no flag: exits 2" test "$rc" -eq 2

# 6. Missing CA certificate: same refusal.
fresh; gen; rm "$O/ca.crt"; before="$(snap)"
gen; rc=$?
check "ca.crt missing: exits 2 and changes nothing" test "$rc" -eq 2 -a "$before" = "$(snap)"

# 7. Leaf left over without any CA: refuse (it was signed by an unknown CA).
fresh; gen; rm "$O/ca.crt" "$O/ca.key"; before="$(snap)"
gen; rc=$?
check "leaf without CA: exits 2 and changes nothing" test "$rc" -eq 2 -a "$before" = "$(snap)"

# 8. ROTATE_CA=1 replaces the CA on purpose and issues a matching leaf.
ROTATE_CA=1 gen --force
check "ROTATE_CA=1: new CA and leaf created" test -f "$O/ca.key" -a -f "$O/ca.crt"
check "ROTATE_CA=1: leaf verifies against the new CA" leaf_ok

# 9. Upgrade from the old layout (leaf directly in out/): moved once, not rotated.
fresh; gen; mv "$O/edge/edge.crt" "$O/edge.crt"; mv "$O/edge/edge.key" "$O/edge.key"; rmdir "$O/edge"
leaf_before="$(sha256sum < "$O/edge.crt")$(sha256sum < "$O/edge.key")"
check "old layout: succeeds" gen
check "old layout: leaf moved into edge/ unchanged" test "$leaf_before" = "$(sha256sum < "$O/edge/edge.crt")$(sha256sum < "$O/edge/edge.key")"
check "old layout: nothing left in out/" test ! -e "$O/edge.crt" -a ! -e "$O/edge.key"
check "old layout: reports the move" grep -q "moved edge.crt and edge.key" "$D/log"
before="$(snap)"; gen
check "old layout: following run is a no-op" test "$before" = "$(snap)"

# 10. Old-layout files count as existing PKI, even when only one leaf file remains.
mv "$O/edge/edge.crt" "$O/edge.crt"; mv "$O/edge/edge.key" "$O/edge.key"; rmdir "$O/edge"
rm "$O/ca.key"; before="$(snap)"
gen; rc=$?
check "old layout without CA key: exits 2 and changes nothing" test "$rc" -eq 2 -a "$before" = "$(snap)"
rm "$O/ca.crt" "$O/edge.key"; before="$(snap)"
gen; rc=$?
check "partial old layout without CA: exits 2 and changes nothing" test "$rc" -eq 2 -a "$before" = "$(snap)"

echo "---"
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
