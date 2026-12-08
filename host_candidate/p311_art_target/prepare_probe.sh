#!/usr/bin/env bash
set -euo pipefail
# P311 Java-only class-loading observer. P310 built the exact temp signed APK.
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
BT="$SDK/build-tools/35.0.0"
DIR=.p311tmp
mkdir -p "$DIR/classes" "$DIR/dex"
test -s .p310tmp/P310-ART-VERIFY-EMULATOR-ONLY.apk
test -s "$SDK/platforms/android-35/android.jar"
test -x "$BT/d8"
sources="$(printf '%s\n' host_candidate/*/src host_candidate/*/android | paste -sd:)"
javac -sourcepath "$sources" --release 8 -cp "$SDK/platforms/android-35/android.jar" \
  -d "$DIR/classes" host_candidate/p311_art_target/TargetClassProbe.java \
  host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainBindingProbe.java \
  host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainOwnerHandoff.java \
  host_candidate/p37_remote_process/src/com/dsh/p37/P37RemoteProcess.java \
  host_candidate/p37_remote_process/test/com/dsh/p37/P37RemoteProcessTest.java
test -s "$DIR/classes/com/dsh/p311/TargetClassProbe.class"
jar cf "$DIR/probe-classes.jar" -C "$DIR/classes" .
"$BT/d8" --min-api 35 --lib "$SDK/platforms/android-35/android.jar" \
  --output "$DIR/dex" "$DIR/probe-classes.jar" > "$DIR/d8.log" 2>&1
test -s "$DIR/dex/classes.dex"
(cd "$DIR/dex" && zip -q -0 ../P311-PROBE-ANDROID35-TEST-ONLY.jar classes.dex)
test -s "$DIR/P311-PROBE-ANDROID35-TEST-ONLY.jar"
python3 - "$DIR/P311-PROBE-ANDROID35-TEST-ONLY.jar" <<'PY'
import sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
 assert z.namelist()==["classes.dex"]
 assert z.read("classes.dex").startswith(bytes((100,101,120,10)))
print("P311_JAVA_ONLY_TEST_HARNESS_DEX=PASS")
PY
echo P311_PREVIOUS_P310_CANDIDATE_REUSED=YES
echo P311_NO_ORIGINAL_APP_LAUNCH_OR_NODE_EXECUTION=YES

bash host_candidate/engine_runtime/prepare_owned_dex.sh \
  .p43tmp/DSH-vc138-P0-OFFLINE-TEST-fixed-signature.apk "$DIR"

# Bind the current host to the real Android private service in the disposable
# test identity. The original engine DEX is present to instantiate its receiver.
# This APK contains no Node library, runtime assets, or production data.
binding="$DIR/host-binding"
mkdir "$binding" "$binding/dex"
cat > "$binding/AndroidManifest.xml" <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.dsh.p51.networkprobe">
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="DSH emulator host check" android:allowBackup="false">
    <activity android:name="com.dsh.android.engine.OriginalMainBindingProbe" android:exported="true"/>
    <service android:name="com.dsh.android.engine.OriginalMainIsolatedService"
      android:process=":main_isolated" android:isolatedProcess="true" android:exported="false"/>
  </application>
</manifest>
XML
"$BT/aapt" package -f -M "$binding/AndroidManifest.xml" -I "$SDK/platforms/android-35/android.jar" \
    --min-sdk-version 35 --target-sdk-version 35 --version-code 1 -F "$binding/unsigned.apk"
unzip -p "$DIR/owned-runtime.jar" classes.dex > "$binding/dex/classes.dex"
unzip -p "$DIR/owned-runtime.jar" classes2.dex > "$binding/dex/classes2.dex"
cp "$DIR/dex/classes.dex" "$binding/dex/classes3.dex"
(cd "$binding/dex" && zip -q -0 ../unsigned.apk classes.dex classes2.dex classes3.dex)
"$BT/zipalign" -f 4 "$binding/unsigned.apk" "$binding/aligned.apk"
password="$(openssl rand -hex 20)"
keytool -genkeypair -alias temp-host -keyalg RSA -validity 1 -storetype PKCS12 \
    -dname 'CN=Disposable Android host binding probe' -keystore "$binding/temp.p12" \
    -storepass "$password" -keypass "$password" -noprompt > "$binding/keytool.log" 2>&1
"$BT/apksigner" sign --ks "$binding/temp.p12" --ks-key-alias temp-host \
    --ks-pass "pass:$password" --key-pass "pass:$password" \
    --out "$binding/HOST-BINDING-EMULATOR-ONLY.apk" "$binding/aligned.apk"
unset password
rm -f "$binding/temp.p12"
"$BT/apksigner" verify "$binding/HOST-BINDING-EMULATOR-ONLY.apk"
echo ORIGINAL_HOST_BINDING_EMULATOR_APK_WITHOUT_RUNTIME_ASSETS=PASS_BUILD
bash host_candidate/p311_art_target/prepare_standalone_identity.sh "$SDK" "$BT" "$DIR/standalone-identity" \
  .p43tmp/DSH-vc138-P0-OFFLINE-TEST-fixed-signature.apk "$DIR/owned/AndroidManifest.xml"
