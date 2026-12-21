#!/bin/bash
# Creates a new release signing certificate in a temporary directory and points the
# release workflow and README at its fingerprint. Rotating it means every user grants
# Accessibility once more after the next upgrade.
set -euo pipefail

# GitHub's attestations don't use this certificate, and macOS ties Accessibility only
# to the bundle ID and the certificate's fingerprint, so a name is all it needs.
NAME="TouchPIN"  # subject CN, and the keychain label
DAYS=3650        # validity: 10 years

cd "$(dirname "$0")/.."

OUT=$(mktemp -d)
cd "$OUT"
umask 077
# macOS's LibreSSL: Homebrew's OpenSSL 3 writes .p12 files `security import` can't read.
openssl() { /usr/bin/openssl "$@"; }

# ECDSA P-384, curve stored by name (the keychain rejects explicit curve parameters).
openssl ecparam -name secp384r1 -genkey -param_enc named_curve -noout -out key.pem
openssl req -x509 -new -key key.pem -out cert.pem -days "$DAYS" -sha384 -subj "/CN=$NAME" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" \
  -addext "basicConstraints=critical,CA:false"
openssl rand -base64 24 | tr -d '\n' > SIGNING_P12_PASSWORD
# 3DES is the strongest .p12 encryption `security import` accepts.
openssl pkcs12 -export -inkey key.pem -in cert.pem -name "$NAME" \
  -out touchpin-release.p12 -passout file:SIGNING_P12_PASSWORD \
  -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha256
base64 -i touchpin-release.p12 | tr -d '\n' > SIGNING_P12_BASE64
rm key.pem cert.pem

# Import it as the workflow does, so a bad .p12 fails here rather than in a release.
# A keychain's path must be absolute, or it lands in ~/Library/Keychains.
KEYCHAIN="$OUT/check.keychain-db"
trap 'security delete-keychain "$KEYCHAIN" 2>/dev/null' EXIT
security create-keychain -p check "$KEYCHAIN"
security import touchpin-release.p12 -f pkcs12 -k "$KEYCHAIN" -P "$(cat SIGNING_P12_PASSWORD)" >/dev/null
SHA256=$(security find-certificate -Z "$KEYCHAIN" | awk '/^SHA-256/ {print $3}')

cd - >/dev/null
OLD=$(sed -n 's/^ *CERT_SHA256: //p' .github/workflows/release.yml)
sed -i '' "s/$OLD/$SHA256/" .github/workflows/release.yml README.md

echo "New certificate $SHA256 in $OUT"
echo "Set the secrets SIGNING_P12_BASE64 and SIGNING_P12_PASSWORD from the files of those names,"
echo "back up touchpin-release.p12 and SIGNING_P12_PASSWORD, delete $OUT, and commit."
