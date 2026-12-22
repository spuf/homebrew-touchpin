#!/bin/bash
# Creates a release signing identity and puts its fingerprint into the release workflow and
# README. After rotating it, every user must grant Accessibility once more.
#
# The output, SIGNING_IDENTITY_PEM_BASE64, is an UNENCRYPTED key and certificate:
# `security import` reads only SHA-1/3DES .p12 files, so GitHub's secret store protects it.
set -euo pipefail

NAME="TouchPIN"  # subject CN, and the keychain label
DAYS=3650        # validity: 10 years

cd "$(dirname "$0")/.."
REPO=$(pwd)
OLD=$(sed -n 's/^ *CERT_SHA256: //p' .github/workflows/release.yml)
if ! [[ "$OLD" =~ ^[0-9A-F]{64}$ ]]; then
  echo "No CERT_SHA256 found in .github/workflows/release.yml" >&2
  exit 1
fi

OUT=$(mktemp -d)
cd "$OUT"
umask 077
# Must be absolute, or it lands in ~/Library/Keychains.
KEYCHAIN="$OUT/check.keychain-db"
# Never leave the key behind, even when a command fails.
trap 'rm -f "$OUT/key.pem" "$OUT/cert.pem" "$OUT/identity.pem"; security delete-keychain "$KEYCHAIN" 2>/dev/null || true' EXIT
# macOS's LibreSSL: Homebrew's OpenSSL 3 writes files `security import` can't read.
openssl() { /usr/bin/openssl "$@"; }

# The keychain rejects explicit curve parameters, so name the curve.
openssl ecparam -name secp384r1 -genkey -param_enc named_curve -noout -out key.pem
openssl req -x509 -new -key key.pem -out cert.pem -days "$DAYS" -sha384 -subj "/CN=$NAME" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" \
  -addext "basicConstraints=critical,CA:false"

# `security import` needs the SEC1 key followed by its certificate.
cat key.pem cert.pem > identity.pem
base64 -i identity.pem | tr -d '\n' > SIGNING_IDENTITY_PEM_BASE64
OPENSSL_SHA256=$(openssl x509 -in cert.pem -noout -fingerprint -sha256 | sed 's/.*=//; s/://g')

# Import it as the workflow does, so a bad file fails here.
security create-keychain -p check "$KEYCHAIN"
base64 -D -i SIGNING_IDENTITY_PEM_BASE64 > identity.pem
security import identity.pem -f pemseq -k "$KEYCHAIN" >/dev/null
rm identity.pem
SHA256=$(security find-certificate -Z "$KEYCHAIN" | awk '/^SHA-256/ {print $3}')
if [ "$SHA256" != "$OPENSSL_SHA256" ]; then
  echo "Keychain fingerprint $SHA256 differs from OpenSSL's $OPENSSL_SHA256" >&2
  exit 1
fi
# The key must be paired with the certificate (codesign picks identities by SHA-1).
OPENSSL_SHA1=$(openssl x509 -in "$OUT/cert.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
if ! security find-identity -p codesigning "$KEYCHAIN" | grep -q "$OPENSSL_SHA1"; then
  echo "The keychain has no code signing identity after import" >&2
  exit 1
fi

cd "$REPO"
sed -i '' "s/$OLD/$SHA256/" .github/workflows/release.yml README.md
echo "New certificate $SHA256 in $OUT"
echo "Set the secret SIGNING_IDENTITY_PEM_BASE64 from the file of that name, back it up offline,"
echo "delete the secrets SIGNING_P12_BASE64 and SIGNING_P12_PASSWORD, delete $OUT, and commit."
