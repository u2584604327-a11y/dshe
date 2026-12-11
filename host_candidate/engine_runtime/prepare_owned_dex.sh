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
apktool d -f -r --force-manifest "$signed" -o "$DIR/owned"
python3 -B host_candidate/p40_exact_trampoline.py patch "$signed" "$DIR/owned" --report "$DIR/owned-p40.json"
python3 -B host_candidate/p47_no_fallback/p47_gate.py patch "$DIR/owned"
python3 -B host_candidate/engine_runtime/original_startup_diagnostics.py "$signed" "$DIR/owned" --owner-bound
standalone_checks=()
if test "${V139_STAGE_STANDALONE_WORKER:-0}" = 1; then
    python3 -B host_candidate/engine_runtime/next_settings_dex.py "$DIR/owned"
    standalone_checks=(--next-settings)
fi
apktool b "$DIR/owned" -o "$DIR/owned-build-only.apk"
python3 - "$signed" "$DIR/owned-build-only.apk" "$DIR/owned-runtime.jar" <<'PYCODE'
import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as source, zipfile.ZipFile(sys.argv[2]) as staged:
    with zipfile.ZipFile(sys.argv[3], "w") as out:
        main = staged.read("classes.dex")
        if os.environ.get("V139_STAGE_STANDALONE_WORKER") == "1":
            from host_candidate.engine_runtime.canonical_dex_annotations import canonical_annotations
            main = canonical_annotations(main)
        out.writestr("classes.dex", main)
        out.writestr("classes2.dex", source.read("classes2.dex"))
PYCODE
python3 -B host_candidate/p50_original_arm64_node/verify_config_dex.py "$signed" "$DIR/owned-runtime.jar" --owner-bound "${standalone_checks[@]}" "${@:3}"
# Prepare the original identity's worker inputs separately from the ART jar.
# Neither input is installable. The production owner remains a prerequisite.
if test "${V139_STAGE_ORIGINAL_WORKER:-0}" = 1 || test "${V139_STAGE_STANDALONE_WORKER:-0}" = 1; then
    sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android 35 SDK is required}}"
    tools="$sdk/build-tools/35.0.0"
    stage="$DIR/original-worker"
    manifest_mode=stage-original-worker
    package_args=()
    standalone_sources=()
    if test "${V139_STAGE_STANDALONE_WORKER:-0}" = 1; then
        test "${V139_STAGE_ORIGINAL_WORKER:-0}" = 0
        stage="$DIR/standalone-worker"
        manifest_mode=stage-standalone-worker
        package_args=(--rename-manifest-package com.dsh.android.next)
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
    javac --release 8 -cp "$sdk/platforms/android-35/android.jar" -sourcepath "$source_roots" \
        -d "$stage/classes" \
        host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainOwnerHandoff.java \
        host_candidate/engine_runtime/android/com/dsh/android/engine/OriginalMainIsolatedService.java \
        "${standalone_sources[@]}"
    jar cf "$stage/worker.jar" -C "$stage/classes" .
    "$tools/d8" --min-api 26 --lib "$sdk/platforms/android-35/android.jar" \
        --output "$stage/dex" "$stage/worker.jar"
    test -s "$stage/AndroidManifest.axml" && test -s "$stage/dex/classes.dex"
    if test "$manifest_mode" = stage-standalone-worker; then
        echo STANDALONE_WORKER_V139_AXML_AND_DEX=STAGED_UNSIGNED_INPUTS
    else
        echo ORIGINAL_WORKER_V139_AXML_AND_DEX=STAGED_UNSIGNED_INPUTS
    fi
fi
