#!/usr/bin/env bash
set -euo pipefail
test "$#" -ge 2
test "${P47_NO_HOST_FALLBACK:-0}" = 1
test "${P181_THREE_ORIGINAL_START_DENY:-0}" = 1
test "${P51_SIDE_BY_SIDE:-0}" = 0
# Build the current owner-bound main DEX independently of the historical P310
# exercise. Only read-only DEX members are sent to the shell-UID VM.
signed="$1"
DIR="$2"
# The historical original-worker input and the independent Next build remain
# separate. Only the explicit upgrade target compiles the original workspace.
workspace=0
case "${V139_STAGE_ORIGINAL_WORKER:-0}:${V139_STAGE_STANDALONE_WORKER:-0}:${V139_STAGE_UPGRADE_WORKER:-0}" in
    0:0:0|1:0:0) ;;
    0:1:0|0:0:1) workspace=1 ;;
    *) echo 'V139_EXCLUSIVE_WORKER_REQUIRED' >&2; exit 1 ;;
esac
decoder=(apktool)
decode_args=()
if test "$workspace" = 1; then
    if test -z "${NEXT_APKTOOL:-}"; then
        NEXT_APKTOOL="$DIR/apktool-2.7.0.jar"
        curl --fail --silent --show-error --location --retry 3 \
          https://github.com/iBotPeaches/Apktool/releases/download/v2.7.0/apktool_2.7.0.jar -o "$NEXT_APKTOOL"
    fi
    printf '%s  %s\n' c11b5eb518d9ac2ab18e959cbe087499079072b04d567cdcae5ceb447f9a7e7d "$NEXT_APKTOOL" | sha256sum -c
    decoder=(java -jar "$NEXT_APKTOOL")
    if test "${V139_STAGE_UPGRADE_WORKER:-0}" = 1; then
        # Do not read or update the developer's global Apktool framework cache.
        mkdir "$DIR/apktool-framework"
        decode_args=(--frame-path "$DIR/apktool-framework")
    fi
fi
"${decoder[@]}" d -f -r --force-manifest "${decode_args[@]}" "$signed" -o "$DIR/owned"
python3 -B host_candidate/p40_exact_trampoline.py patch "$signed" "$DIR/owned" --report "$DIR/owned-p40.json"
python3 -B host_candidate/p47_no_fallback/p47_gate.py patch "$DIR/owned"
python3 -B host_candidate/engine_runtime/original_startup_diagnostics.py "$signed" "$DIR/owned" --owner-bound
standalone_checks=()
if test "$workspace" = 1; then
    python3 -B host_candidate/engine_runtime/next_settings_dex.py "$DIR/owned"
    standalone_checks=(--next-settings)
fi
if test "$workspace" = 1; then
    java -cp "$NEXT_APKTOOL" host_candidate/engine_runtime/AssembleStandaloneDex.java "$DIR/owned/smali" "$DIR/next-main.dex"
else
    apktool b "$DIR/owned" -o "$DIR/owned-build-only.apk"
fi
python3 - "$signed" "$DIR/owned-build-only.apk" "$DIR/owned-runtime.jar" <<'PYCODE'
import os, sys, zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1]) as source:
    with zipfile.ZipFile(sys.argv[3], "w") as out:
        if os.environ.get("V139_STAGE_STANDALONE_WORKER") == "1" or os.environ.get("V139_STAGE_UPGRADE_WORKER") == "1":
            from host_candidate.engine_runtime.canonical_dex_annotations import canonical_annotations
            main = canonical_annotations(Path(sys.argv[2]).with_name("next-main.dex").read_bytes())
        else:
            with zipfile.ZipFile(sys.argv[2]) as staged:
                main = staged.read("classes.dex")
        out.writestr("classes.dex", main)
        out.writestr("classes2.dex", source.read("classes2.dex"))
PYCODE
python3 -B host_candidate/p50_original_arm64_node/verify_config_dex.py "$signed" "$DIR/owned-runtime.jar" --owner-bound "${standalone_checks[@]}" "${@:3}"
# Prepare the original identity's worker inputs separately from the ART jar.
# Neither input is installable. The production owner remains a prerequisite.
if test "${V139_STAGE_ORIGINAL_WORKER:-0}" = 1 || test "$workspace" = 1; then
    sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android 35 SDK is required}}"
    tools="$sdk/build-tools/35.0.0"
    stage="$DIR/original-worker"
    manifest_mode=stage-original-worker
    package_args=()
    standalone_sources=()
    if test "$workspace" = 1; then
        test "${V139_STAGE_ORIGINAL_WORKER:-0}" = 0
        if test "${V139_STAGE_UPGRADE_WORKER:-0}" = 1; then
            stage="$DIR/upgrade-worker"
            manifest_mode=stage-upgrade-worker
        else
            stage="$DIR/standalone-worker"
            manifest_mode=stage-standalone-worker
            package_args=(--rename-manifest-package com.dsh.android.next)
        fi
        standalone_sources=(host_candidate/engine_runtime/android/com/dsh/android/engine/StandaloneSettingsActivity.java)
    fi
    mkdir "$stage" "$stage/classes" "$stage/dex"
    python3 -B host_candidate/engine_runtime/main_manifest.py "$manifest_mode" \
        "$DIR/owned/AndroidManifest.xml" --output "$stage/AndroidManifest.xml"
    "$tools/aapt" package -f -M "$stage/AndroidManifest.xml" \
        -I "$sdk/platforms/android-35/android.jar" -I "$signed" \
        --min-sdk-version 26 --target-sdk-version 28 \
        --version-code 139 --version-name 0.4.1 "${package_args[@]}" -F "$stage/manifest-only.zip"
    unzip -p "$stage/manifest-only.zip" AndroidManifest.xml > "$stage/AndroidManifest.axml"
    source_roots="$(printf '%s\n' host_candidate/*/src host_candidate/*/android | paste -sd:)"
    if test "$manifest_mode" = stage-upgrade-worker; then
        source_roots="host_candidate/engine_runtime/upgrade:$source_roots"
        standalone_sources+=(host_candidate/engine_runtime/upgrade/com/dsh/android/engine/WorkspaceBuild.java)
    fi
    javac --release 8 -cp "$sdk/platforms/android-35/android.jar" -sourcepath "$source_roots" \
        -d "$stage/classes" \
        host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainOwnerHandoff.java \
        host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainIsolatedService.java \
        "${standalone_sources[@]}"
    jar cf "$stage/worker.jar" -C "$stage/classes" .
    "$tools/d8" --min-api 26 --lib "$sdk/platforms/android-35/android.jar" \
        --output "$stage/dex" "$stage/worker.jar"
    test -s "$stage/AndroidManifest.axml" && test -s "$stage/dex/classes.dex"
    if test "$manifest_mode" = stage-upgrade-worker; then
        echo ORIGINAL_UPGRADE_WORKER_V139_AXML_AND_DEX=STAGED_UNSIGNED_INPUTS
    elif test "$manifest_mode" = stage-standalone-worker; then
        echo STANDALONE_WORKER_V139_AXML_AND_DEX=STAGED_UNSIGNED_INPUTS
    else
        echo ORIGINAL_WORKER_V139_AXML_AND_DEX=STAGED_UNSIGNED_INPUTS
    fi
fi
