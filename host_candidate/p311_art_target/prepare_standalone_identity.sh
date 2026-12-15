#!/usr/bin/env bash
# Disposable PackageManager fixtures. Include the transformed manifest and
# original resources; omit ARM64 libraries and never launch the application.
set -euo pipefail
sdk="$1"; tools="$2"; work="$3"; original="$4"; manifest="$5"
mkdir "$work" "$work/dex"
python3 -B host_candidate/engine_runtime/main_manifest.py stage-standalone-worker \
  "$manifest" --output "$work/AndroidManifest.xml"
for entry in resources.arsc classes.dex classes2.dex; do
  unzip -p "$original" "$entry" > "$work/dex/$entry"
  test -s "$work/dex/$entry"
done
export DSH_NEXT_FIXTURE_PASS
DSH_NEXT_FIXTURE_PASS=$(openssl rand -hex 24)
for key in candidate foreign; do
  keytool -genkeypair -alias next-fixture -keyalg RSA -validity 1 -storetype PKCS12 -keystore "$work/$key.p12" \
    -storepass:env DSH_NEXT_FIXTURE_PASS -keypass:env DSH_NEXT_FIXTURE_PASS \
    -dname "CN=Disposable DSH Next $key" -noprompt > "$work/keytool.log" 2>&1
done
for version in 139 140; do
  "$tools/aapt" package -f --debug-mode -M "$work/AndroidManifest.xml" \
    -I "$sdk/platforms/android-35/android.jar" -I "$original" --rename-manifest-package com.dsh.android.next \
    --min-sdk-version 26 --target-sdk-version 28 --version-code "$version" --version-name fixture \
    -F "$work/raw-$version.apk"
  (cd "$work/dex" && zip -q -0 "../raw-$version.apk" resources.arsc classes.dex classes2.dex)
  "$tools/zipalign" -f 4 "$work/raw-$version.apk" "$work/aligned-$version.apk"
  "$tools/apksigner" sign --ks "$work/candidate.p12" --ks-key-alias next-fixture \
    --ks-pass env:DSH_NEXT_FIXTURE_PASS --out "$work/next-$version.apk" "$work/aligned-$version.apk"
done
"$tools/apksigner" sign --ks "$work/foreign.p12" --ks-key-alias next-fixture \
  --ks-pass env:DSH_NEXT_FIXTURE_PASS --out "$work/next-140-foreign.apk" "$work/aligned-140.apk"
rm -f "$work/candidate.p12" "$work/foreign.p12"
unset DSH_NEXT_FIXTURE_PASS
echo STANDALONE_ANDROID35_INSTALL_FIXTURES_NO_NATIVE_ASSETS=PREPARED
