#!/bin/sh
# Aegis lab PKI: a local certificate authority plus one edge leaf certificate.
#
# Runs inside alpine:3.20 (see `aegis.ps1 certs` / `make certs`), so the host
# needs no openssl. Writes to ./out next to this script (gitignored):
#   ca.crt   CA certificate - give this to curl/audit/browsers to trust the edge
#   ca.key   CA private key - never leaves pki/out, mode 600
#   edge.crt leaf certificate for aegis.local, localhost, 127.0.0.1 (chain: leaf + CA)
#   edge.key leaf private key (EC P-256)
#
# Idempotent: existing files are kept unless --force is given.
set -eu

OUT="$(cd "$(dirname "$0")" && pwd)/out"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

if [ "$FORCE" -eq 0 ] && [ -f "$OUT/ca.crt" ] && [ -f "$OUT/edge.crt" ] && [ -f "$OUT/edge.key" ]; then
    echo "pki: certificates already exist in $OUT (use --force to regenerate)"
    exit 0
fi

mkdir -p "$OUT"
umask 077
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# CA: RSA 3072, 10 years. --force rotates only the leaf and keeps the CA, so
# clients that already trust ca.crt keep working. ROTATE_CA=1 replaces the CA too.
if [ ! -f "$OUT/ca.key" ] || [ ! -f "$OUT/ca.crt" ] || [ "${ROTATE_CA:-0}" = "1" ]; then
    openssl req -x509 -new -newkey rsa:3072 -nodes -sha256 -days 3650 \
        -keyout "$OUT/ca.key" -out "$OUT/ca.crt" \
        -subj "/O=Aegis Lab/CN=Aegis Lab Root CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash"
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

# Serve the full chain so clients that trust only the CA can build the path.
cat "$WORK/edge-leaf.crt" "$OUT/ca.crt" > "$OUT/edge.crt"
mv "$WORK/edge.key" "$OUT/edge.key"

# Nginx runs as UID 101 and reads the leaf key through a read-only bind mount,
# so the key is owned by 101 and readable by no one else. The CA key stays root-only.
chmod 600 "$OUT/ca.key" "$OUT/edge.key"
chown 101:101 "$OUT/edge.key"
chmod 644 "$OUT/ca.crt" "$OUT/edge.crt"

openssl verify -CAfile "$OUT/ca.crt" "$WORK/edge-leaf.crt"
echo "pki: edge certificate valid until $(openssl x509 -in "$OUT/edge.crt" -noout -enddate | cut -d= -f2)"
