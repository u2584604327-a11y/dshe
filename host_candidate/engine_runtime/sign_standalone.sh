#!/usr/bin/env bash
set -euo pipefail
umask 077
test "$#" = 4
unsigned="$1"
signed="$2"
build_tools="$3"
expected_digest="$4"
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

test -x "$build_tools/apksigner"
test -f "$unsigned" && test ! -L "$unsigned"
test ! -e "$signed" && test ! -L "$signed"
[[ "$expected_digest" =~ ^[a-f0-9]{64}$ ]]
read -r actual_digest _ < <(sha256sum "$unsigned")
test "$actual_digest" = "$expected_digest"
expected_certificate=$(python3 -B "$here/assemble_standalone.py" release-certificate)
: "${DSH_NEXT_KEYSTORE_B64:?DSH_NEXT_KEYSTORE_B64 is required}"
: "${DSH_NEXT_KEYSTORE_PASSWORD:?DSH_NEXT_KEYSTORE_PASSWORD is required}"
work=$(mktemp -d "$(dirname -- "$signed")/.next-sign.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf '%s' "$DSH_NEXT_KEYSTORE_B64" | base64 --decode > "$work/next.p12"
unset DSH_NEXT_KEYSTORE_B64
keytool -exportcert -keystore "$work/next.p12" -storetype PKCS12 -alias dsh-next \
    -storepass:env DSH_NEXT_KEYSTORE_PASSWORD > "$work/next.der" 2> "$work/keytool.log" ||
    { echo NEXT_RELEASE_KEYSTORE_UNAVAILABLE >&2; exit 1; }
read -r actual_certificate _ < <(sha256sum "$work/next.der")
test "$actual_certificate" = "$expected_certificate" ||
    { echo NEXT_RELEASE_KEYSTORE_CERTIFICATE_MISMATCH >&2; exit 1; }
"$build_tools/apksigner" sign --ks "$work/next.p12" --ks-type PKCS12 --ks-key-alias dsh-next \
    --ks-pass env:DSH_NEXT_KEYSTORE_PASSWORD --key-pass env:DSH_NEXT_KEYSTORE_PASSWORD \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --out "$work/signed.apk" "$unsigned" > "$work/apksigner.log" 2>&1 ||
    { echo NEXT_RELEASE_APK_SIGNING_FAILED >&2; exit 1; }
unset DSH_NEXT_KEYSTORE_PASSWORD
python3 -B "$here/assemble_standalone.py" verify-signed "$unsigned" "$work/signed.apk" "$build_tools" "$expected_certificate"
# Link the complete verified APK atomically, and reject an existing output.
ln -T -- "$work/signed.apk" "$signed"
printf 'NEXT_RELEASE_CERTIFICATE_SHA256=%s\n' "$expected_certificate"
