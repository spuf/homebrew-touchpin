#!/bin/bash
# Creates a new release signing identity in a temporary directory and points the release
# workflow and README at its certificate's fingerprint. Rotating it means every user grants
# Accessibility once more after the next upgrade.
#
# The output is SIGNING_IDENTITY_PEM_BASE64 (ECDSA P-384 key and certificate as one PEM
# sequence), for the secret of that name. It is not encrypted itself: GitHub's secret store
# encrypts it, and a .p12 could only use SHA-1/3DES, the strongest `security import` reads
# for PKCS#12.
set -euo pipefail

# GitHub's attestations don't use this certificate, and macOS ties Accessibility only
# to the bundle ID and the certificate's fingerprint, so a name is all it needs.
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
# A keychain's path must be absolute, or it lands in ~/Library/Keychains.
KEYCHAIN="$OUT/check.keychain-db"
# Never leave the bare key or the scratch keychain behind, even when a command fails.
trap 'rm -f "$OUT/key.pem" "$OUT/cert.pem" "$OUT/identity.pem"; security delete-keychain "$KEYCHAIN" 2>/dev/null || true' EXIT
# macOS's LibreSSL: Homebrew's OpenSSL 3 writes files `security import` can't read.
openssl() { /usr/bin/openssl "$@"; }

# ECDSA P-384, curve stored by name (the keychain rejects explicit curve parameters).
openssl ecparam -name secp384r1 -genkey -param_enc named_curve -noout -out key.pem
openssl req -x509 -new -key key.pem -out cert.pem -days "$DAYS" -sha384 -subj "/CN=$NAME" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" \
  -addext "basicConstraints=critical,CA:false"

# `security import` reads a SEC1 EC key followed by its certificate as a PEM sequence; it
# rejects a PKCS#8 key on its own.
cat key.pem cert.pem > identity.pem
base64 -i identity.pem | tr -d '\n' > SIGNING_IDENTITY_PEM_BASE64
OPENSSL_SHA256=$(openssl x509 -in cert.pem -noout -fingerprint -sha256 | sed 's/.*=//; s/://g')

# Import it as the workflow does, so a bad file fails here rather than in a release.
security create-keychain -p check "$KEYCHAIN"
base64 -D -i SIGNING_IDENTITY_PEM_BASE64 > identity.pem
security import identity.pem -f pemseq -k "$KEYCHAIN" >/dev/null
rm identity.pem
SHA256=$(security find-certificate -Z "$KEYCHAIN" | awk '/^SHA-256/ {print $3}')
if [ "$SHA256" != "$OPENSSL_SHA256" ]; then
  echo "Keychain fingerprint $SHA256 differs from OpenSSL's $OPENSSL_SHA256" >&2
  exit 1
fi
# The key must have come in paired with the certificate (codesign picks identities by SHA-1).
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
