#!/bin/sh
# Prepare the lab SSH key files in pki/out (Linux/WSL; aegis.ps1 mirrors this on Windows).
# Runs on the host so the private key belongs to the invoking user.
#   id_ed25519       lab private key - the identity; never deleted or replaced here
#   id_ed25519.pub   public half (recovered from the private key when missing)
#   authorized_keys  bind-mounted into the bastion; written only after validation
set -eu

OUT="$(cd "$(dirname "$0")" && pwd)/out"
KEY="$OUT/id_ed25519"
PUB="$KEY.pub"
AUTH="$OUT/authorized_keys"

die() { echo "keys: ERROR: $*" >&2; exit 1; }

command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen not found (install openssh-client)."
mkdir -p "$OUT"
# A pki/out created by the (root) certificate container cannot take the key.
[ -w "$OUT" ] || die "pki/out is not writable by $(id -un) (owner: $(stat -c %U "$OUT" 2>/dev/null || echo unknown)). An older certificate run created it as root. Fix the directory only, then rerun: sudo chown $(id -u):$(id -g) pki/out"

# Docker creates a root-owned directory at a missing bind-mount source.
[ -d "$AUTH" ] && die "pki/out/authorized_keys is a directory (Docker creates one when the file is missing at start). Remove it, then rerun: sudo rm -r pki/out/authorized_keys"

if [ ! -f "$KEY" ] && [ ! -f "$PUB" ]; then
    echo "keys: generating lab SSH key (ed25519, no passphrase)"
    ssh-keygen -q -t ed25519 -N "" -C aegis-lab -f "$KEY"
elif [ -f "$KEY" ] && [ ! -f "$PUB" ]; then
    echo "keys: public key missing, recovering it from the existing private key"
    derived="$(ssh-keygen -y -f "$KEY" 2>/dev/null)" || die "cannot derive the public key from pki/out/id_ed25519. Nothing was changed."
    # Recent OpenSSH prints the key's own comment; add one only if it is absent.
    case "$(echo "$derived" | awk '{print NF}')" in
        2) printf '%s aegis-lab\n' "$derived" > "$PUB" ;;
        *) printf '%s\n' "$derived" > "$PUB" ;;
    esac
elif [ ! -f "$KEY" ]; then
    die "pki/out/id_ed25519.pub exists but the private key is missing. Restore id_ed25519 from backup, or delete id_ed25519.pub to create a new lab key."
fi

# Validate before touching authorized_keys: one ed25519 key matching the private key.
pub="$(tr -d '\r' < "$PUB" | head -n 1)"
echo "$pub" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [^ ].*)?$' \
    || die "pki/out/id_ed25519.pub is not a single ssh-ed25519 public key. Nothing was changed."
pub_key="$(echo "$pub" | cut -d' ' -f2)"
key_key="$(ssh-keygen -y -f "$KEY" 2>/dev/null | cut -d' ' -f2)" || true
if [ -z "$key_key" ] || [ "$key_key" != "$pub_key" ]; then
    die "pki/out/id_ed25519.pub does not match pki/out/id_ed25519. Nothing was changed."
fi

# Write via a temp file, and only when the content changes.
if [ -f "$AUTH" ] && [ "$(cat "$AUTH")" = "$pub" ]; then
    echo "keys: lab SSH key and authorized_keys already valid (kept)"
else
    printf '%s\n' "$pub" > "$AUTH.tmp"
    mv "$AUTH.tmp" "$AUTH"
    echo "keys: authorized_keys written from id_ed25519.pub"
fi
echo "keys: private key     : pki/out/id_ed25519 (lab only, never reuse it elsewhere)"
echo "keys: authorized_keys : pki/out/authorized_keys"
