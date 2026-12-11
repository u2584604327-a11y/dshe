#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test "$GITHUB_REPOSITORY" = u2584604327-a11y/dshe
work=$(mktemp -d "$RUNNER_TEMP/next-device-vault.XXXXXX")
trap 'rm -rf "$work"' EXIT
umask 077
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 35
package=com.dsh.next.vaultcontrol
activity="$package/com.dsh.android.engine.NextVaultDeviceControl"
sdk="$ANDROID_HOME"
java_api="$sdk/platforms/android-35/android.jar"
tools="$sdk/build-tools/35.0.0"
root=host_candidate/engine_runtime
mkdir "$work/classes" "$work/dex" "$work/assets"
# Exercise the exact generated DEX under ART in the existing disposable app UID.
(cd "$RUNNER_TEMP/next-candidate" && sha256sum -c SHA256SUMS)
python3 - "$RUNNER_TEMP/next-candidate/DSH-Next-v139-unsigned.apk" "$work/assets/candidate-dex.jar" <<'PYTHON'
import re, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as apk, zipfile.ZipFile(sys.argv[2], 'x', zipfile.ZIP_DEFLATED) as dex:
    entries = [n for n in apk.namelist() if re.fullmatch(r'classes(?:[2-9][0-9]*)?\.dex', n)]
    assert 'classes.dex' in entries and 'classes2.dex' in entries
    for name in entries:
        dex.writestr(name, apk.read(name))
PYTHON
cat > "$work/AndroidManifest.xml" <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.dsh.next.vaultcontrol">
    <application android:allowBackup="false">
        <activity android:name="com.dsh.android.engine.NextVaultDeviceControl" android:exported="true" />
    </application>
</manifest>
XML
sources=$(printf '%s\n' "$root/src" "$root/android" | paste -sd:)
javac --release 8 -cp "$java_api" -sourcepath "$sources" -d "$work/classes" \
  "$root/test/fixtures/NextVaultDeviceControl.java"
jar cf "$work/classes.jar" -C "$work/classes" .
"$tools/d8" --min-api 26 --lib "$java_api" --output "$work/dex" "$work/classes.jar"
"$tools/aapt" package -f -A "$work/assets" -M "$work/AndroidManifest.xml" -I "$java_api" --min-sdk-version 26 \
  --target-sdk-version 35 -F "$work/control-raw.apk"
(cd "$work/dex" && zip -q "$work/control-raw.apk" classes.dex)
"$tools/zipalign" -f 4 "$work/control-raw.apk" "$work/control-aligned.apk"
export NEXT_VAULT_CONTROL_PASSWORD
NEXT_VAULT_CONTROL_PASSWORD=$(openssl rand -hex 24)
keytool -genkeypair -storetype PKCS12 -keystore "$work/test.p12" -alias next-vault-control \
  -keyalg RSA -validity 1 -dname 'CN=Next Vault Control' -storepass:env NEXT_VAULT_CONTROL_PASSWORD -noprompt >/dev/null 2>&1
"$tools/apksigner" sign --ks "$work/test.p12" --ks-pass env:NEXT_VAULT_CONTROL_PASSWORD \
  --out "$work/control.apk" "$work/control-aligned.apk"
unset NEXT_VAULT_CONTROL_PASSWORD
adb install "$work/control.apk"

run_mode() {
  local mode="$1" output
  adb shell am start -W -n "$activity" --es mode "$mode" >/dev/null
  for ((i=0;i<35;i++)); do
    output=$(adb logcat -d -s NextVaultControl:I | tr -d '\r' | sed -n "/VAULT_MODE=$mode /s/.*VAULT_MODE=/VAULT_MODE=/p")
    if [[ "$output" == *' FAIL '* ]]; then printf '%s\n' "$output" >&2; return 1; fi
    if [[ "$output" == "VAULT_MODE=$mode PASS pid="* ]]; then printf '%s\n' "$output"; return 0; fi
    sleep 1
  done
  printf 'Missing Android Keystore observation for %s\n' "$mode" >&2
  return 1
}

run_mode candidate_probe
echo NEXT_CANDIDATE_ORIGINAL_UNLEASED_PROBE_AND_P47_DENIAL=PASS_EMULATOR
saved=$(run_mode save)
adb shell am force-stop "$package"
cold=$(run_mode cold)
printf '%s\n' "$saved" "$cold"
test "${saved##*pid=}" != "${cold##*pid=}"

adb reboot
timeout 180s bash -c 'adb wait-for-device; until test "$(adb shell getprop sys.boot_completed | tr -d "\r")" = 1; do sleep 2; done'
adb shell input keyevent 82
run_mode rebooted
run_mode erase
adb shell am force-stop "$package"
run_mode empty
echo NEXT_ANDROID35_KEYSTORE_COLD_START_REBOOT_AND_ERASURE=PASS_EMULATOR
