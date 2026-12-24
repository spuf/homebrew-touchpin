#!/bin/bash
# Creates a release certificate and puts its fingerprint into the release workflow and README.
# The output file holds an UNENCRYPTED private key.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
PATH=/usr/bin:$PATH  # `security` can't read the files of Homebrew's OpenSSL.

OUT=$(mktemp -d)
KEYCHAIN="$OUT/check.keychain-db"
trap 'rm -f "$OUT"/*.pem; security delete-keychain "$KEYCHAIN" 2>/dev/null || true' EXIT

openssl ecparam -name secp384r1 -genkey -param_enc named_curve -noout -out "$OUT/key.pem"
openssl req -x509 -new -key "$OUT/key.pem" -out "$OUT/cert.pem" -days 3650 -sha384 \
  -subj "/CN=TouchPIN" -addext "basicConstraints=critical,CA:false" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning"
cat "$OUT/key.pem" "$OUT/cert.pem" > "$OUT/identity.pem"

# Import it as the workflow does, so a bad file fails here.
security create-keychain -p check "$KEYCHAIN"
security import "$OUT/identity.pem" -f pemseq -k "$KEYCHAIN"
security find-identity -p codesigning "$KEYCHAIN" | grep TouchPIN

base64 -i "$OUT/identity.pem" | tr -d '\n' > "$OUT/SIGNING_IDENTITY_PEM_BASE64"
SHA256=$(openssl x509 -in "$OUT/cert.pem" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g')
sed -i '' -E "s/[0-9A-F]{64}/$SHA256/" .github/workflows/release.yml README.md

echo "Set the secret SIGNING_IDENTITY_PEM_BASE64 from $OUT/SIGNING_IDENTITY_PEM_BASE64,"
echo "back it up offline, delete $OUT, and commit."
