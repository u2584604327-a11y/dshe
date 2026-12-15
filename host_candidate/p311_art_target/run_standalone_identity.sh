#!/usr/bin/env bash
# Invoked only after the existing disposable Android 35 verifier has installed
# the original-package fixture. Exercise PackageManager without launching it.
set -euo pipefail
serial="$1"; work="$2"; original_uid="$3"
next=com.dsh.android.next
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == u2584604327-a11y/dshe ]]
[[ "$serial" == emulator-5554 && "$(adb -s "$serial" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
[[ "$(adb -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r')" == 35 ]]
if adb -s "$serial" shell pm list packages "$next" | tr -d '\r' | grep -Fxq "package:$next";then
  echo STANDALONE_PREEXISTING_PACKAGE=DENY; exit 2
fi
installed=0
cleanup(){ if [[ "$installed" == 1 ]];then adb -s "$serial" uninstall "$next" >/dev/null 2>&1 || true;fi; }
trap cleanup EXIT
adb -s "$serial" install "$work/next-139.apk" > "$work/install.log" 2>&1
installed=1
grep -Fxq Success "$work/install.log"
next_uid="$(adb -s "$serial" shell pm list packages -U "$next" | tr -d '\r' | sed -n 's/^package:com\.dsh\.android\.next uid:\([0-9]*\)$/\1/p')"
[[ "$next_uid" =~ ^[0-9]+$ && "$next_uid" != "$original_uid" ]]
original_apk="$(adb -s "$serial" shell pm path com.dsh.android | tr -d '\r')"
[[ "$original_apk" == package:*/base.apk ]]
adb -s "$serial" shell "run-as $next sh -c 'echo same-owner-data > next-upgrade-marker'" >/dev/null
if adb -s "$serial" install -r "$work/next-140-foreign.apk" > "$work/wrong-signer.log" 2>&1;then
  echo STANDALONE_ANDROID35_FOREIGN_SIGNER=ACCEPTED; exit 2
fi
grep -Fq INSTALL_FAILED_UPDATE_INCOMPATIBLE "$work/wrong-signer.log"
echo STANDALONE_ANDROID35_FOREIGN_SIGNER=DENY
adb -s "$serial" install -r "$work/next-140.apk" > "$work/upgrade.log" 2>&1
grep -Fxq Success "$work/upgrade.log"
[[ "$(adb -s "$serial" shell run-as "$next" cat next-upgrade-marker | tr -d '\r')" == same-owner-data ]]
adb -s "$serial" shell pm list packages -U "$next" | tr -d '\r' | grep -Fxq "package:$next uid:$next_uid"
[[ "$(adb -s "$serial" shell pm path com.dsh.android | tr -d '\r')" == "$original_apk" ]]
echo STANDALONE_ANDROID35_PAIRED_INSTALL_SAME_SIGNER_UPGRADE_AND_DATA=PASS_EMULATOR_FIXTURE
echo STANDALONE_ANDROID35_FULL_ARM64_RELEASE_INSTALL=NOT_TESTED
