#!/bin/sh
# Aegis lab PKI: a local certificate authority plus one edge leaf certificate.
#
# Runs inside alpine:3.24 (see `aegis.ps1 certs` / `make certs`), so the host
# needs no openssl. Writes to ./out next to this script (gitignored):
#   ca.crt   CA certificate - give this to curl/audit/browsers to trust the edge
#   ca.key   CA private key - never leaves pki/out, mode 600
#   edge/edge.crt leaf certificate for aegis.local, localhost, 127.0.0.1 (chain: leaf + CA)
#   edge/edge.key leaf private key (EC P-256)
# The edge container mounts only out/edge/, never the CA key or the lab SSH key
# that live next to it (threat model F1).
#
# Behaviour by state of pki/out:
#   empty                       -> create CA + leaf (first run)
#   CA complete, leaf complete  -> nothing to do (--force rotates the leaf, CA kept)
#   CA complete, leaf missing   -> issue a new leaf from the existing CA
#   CA incomplete               -> refuse and change nothing, because a new CA would
#                                  silently break every client that trusts the old
#                                  ca.crt. ROTATE_CA=1 replaces the CA on purpose.
set -eu

OUT="$(cd "$(dirname "$0")" && pwd)/out"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1
ROTATE_CA="${ROTATE_CA:-0}"

has() { [ -f "$OUT/$1" ]; }

ca_complete=0; has ca.crt && has ca.key && ca_complete=1
empty=1; for f in ca.crt ca.key edge.crt edge.key edge/edge.crt edge/edge.key; do has "$f" && empty=0; done

if [ "$ca_complete" -eq 0 ] && [ "$empty" -eq 0 ] && [ "$ROTATE_CA" != "1" ]; then
    echo "pki: ERROR: CA is incomplete in $OUT:" >&2
    for f in ca.crt ca.key edge.crt edge.key edge/edge.crt edge/edge.key; do
        if has "$f"; then echo "  present  $f" >&2; else echo "  MISSING  $f" >&2; fi
    done
    cat >&2 <<'EOF'
pki: nothing was changed. A new CA would break every client that trusts the old ca.crt.
pki: recover: restore the missing CA file(s) from your backup into pki/out, then rerun.
pki: replace: to create a NEW CA on purpose (all clients must re-import ca.crt), run
pki:   docker run --rm -e ROTATE_CA=1 -v "<repo>/pki:/pki" alpine:3.24 \
pki:     sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh --force"
EOF
    exit 2
fi

# Older layout kept the leaf directly in out/. Move the complete pair after
# validating the CA state so refusing an incomplete CA leaves the files intact.
if has edge.crt && has edge.key && ! has edge/edge.crt && ! has edge/edge.key; then
    mkdir -p "$OUT/edge"
    chmod 755 "$OUT/edge"
    mv "$OUT/edge.crt" "$OUT/edge/edge.crt"
    mv "$OUT/edge.key" "$OUT/edge/edge.key"
    echo "pki: moved edge.crt and edge.key into $OUT/edge"
fi

leaf_complete=0; has edge/edge.crt && has edge/edge.key && leaf_complete=1
if [ "$ROTATE_CA" != "1" ] && [ "$ca_complete" -eq 1 ] && [ "$leaf_complete" -eq 1 ] && [ "$FORCE" -eq 0 ]; then
    echo "pki: certificates already exist in $OUT (use --force to rotate the leaf)"
    exit 0
fi

mkdir -p "$OUT/edge"
# nginx (UID 101) must be able to enter the folder it mounts.
chmod 755 "$OUT/edge"
umask 077
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# CA: RSA 3072, 10 years. Built in the work dir and moved into place only when
# complete, so a failure never leaves a half-written CA behind.
if [ "$ca_complete" -eq 0 ] || [ "$ROTATE_CA" = "1" ]; then
    openssl req -x509 -new -newkey rsa:3072 -nodes -sha256 -days 3650 \
        -keyout "$WORK/ca.key" -out "$WORK/ca.crt" \
        -subj "/O=Aegis Lab/CN=Aegis Lab Root CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash"
    mv "$WORK/ca.key" "$OUT/ca.key"
    mv "$WORK/ca.crt" "$OUT/ca.crt"
    echo "pki: created CA"
fi

# Leaf: EC P-256, 90 days, server auth only.
cat > "$WORK/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:aegis.local,DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/edge.key"
openssl req -new -key "$WORK/edge.key" -out "$WORK/edge.csr" -subj "/O=Aegis Lab/CN=aegis.local"
openssl x509 -req -in "$WORK/edge.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
    -CAcreateserial -CAserial "$WORK/ca.srl" -days 90 -sha256 \
    -extfile "$WORK/leaf.ext" -out "$WORK/edge-leaf.crt"
openssl verify -CAfile "$OUT/ca.crt" "$WORK/edge-leaf.crt"

# Serve the full chain so clients that trust only the CA can build the path.
cat "$WORK/edge-leaf.crt" "$OUT/ca.crt" > "$WORK/edge.crt"
mv "$WORK/edge.key" "$OUT/edge/edge.key"
mv "$WORK/edge.crt" "$OUT/edge/edge.crt"

# Nginx runs as UID 101 and reads the leaf key through a read-only bind mount,
# so the key is owned by 101 and readable by no one else. The CA key stays root-only.
chmod 600 "$OUT/ca.key" "$OUT/edge/edge.key"
chown 101:101 "$OUT/edge/edge.key"
chmod 644 "$OUT/ca.crt" "$OUT/edge/edge.crt"

echo "pki: edge certificate valid until $(openssl x509 -in "$OUT/edge/edge.crt" -noout -enddate | cut -d= -f2)"
