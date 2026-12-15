#!/usr/bin/env bash
# No signing service, no environment secrets, no install or release.
set -euo pipefail
umask 077
test "$#" = 3 || { echo 'usage: bash build_original_upgrade.sh REVIEWED_SHA V138_APK NEW_OUTPUT_DIR' >&2; exit 2; }
sha=$1
base=$(realpath -e "$2")
dest=$(realpath -m "$3")
repo=$(git rev-parse --show-toplevel)
cd "$repo"
case "$dest/" in "$repo/"*) echo 'OUTPUT_OUTSIDE_CHECKOUT_REQUIRED' >&2; exit 1;; esac
test ! -e "$dest" && test ! -L "$dest" || { echo 'FRESH_OUTPUT_REQUIRED' >&2; exit 1; }
check_source() {
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] && [[ "$(git rev-parse HEAD)" = "$sha" ]] &&
        [[ -z "$(git status --porcelain --untracked-files=all)" ]] || {
        echo 'EXACT_CLEAN_SOURCE_REQUIRED' >&2; exit 1;
    }
}
check_source
tree=$(git rev-parse 'HEAD^{tree}')
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android 35 SDK required}}"
bt=$(realpath -e "$sdk/build-tools/35.0.0")
android_jar=$(realpath -e "$sdk/platforms/android-35/android.jar")
export NEXT_APKTOOL
NEXT_APKTOOL=$(realpath -e "${NEXT_APKTOOL:?Set NEXT_APKTOOL to the pinned local Apktool 2.7.0 jar}")
digest() { sha256sum <"$1" | cut -d' ' -f1; }
base_sha=$(digest "$base")
apktool_sha=$(digest "$NEXT_APKTOOL")
test "$base_sha" = 3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5
test "$apktool_sha" = c11b5eb518d9ac2ab18e959cbe087499079072b04d567cdcae5ceb447f9a7e7d
# Remove tool-injection variables; use the operator's trusted local PATH and venv.
unset JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS CLASSPATH PYTHONPATH PYTHONHOME
export PYTHONNOUSERSITE=1
work=$(mktemp -d "$(dirname "$dest")/dsh139.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
"$bt/apksigner" verify --verbose --print-certs "$base" > "$work/baseline-check"
grep -Eq '^Verified using v2 scheme .*: true$' "$work/baseline-check"
grep -Fxq 'Number of signers: 1' "$work/baseline-check"
grep -Fxq 'Signer #1 certificate SHA-256 digest: 90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8' "$work/baseline-check"
export PYTHONDONTWRITEBYTECODE=1 TZ=UTC LC_ALL=C.UTF-8
export P47_NO_HOST_FALLBACK=1 P181_THREE_ORIGINAL_START_DENY=1 P51_SIDE_BY_SIDE=0
export V139_STAGE_UPGRADE_WORKER=1
scripts=host_candidate/engine_runtime
mkdir "$work/result"
apk="$work/result/DSH-original-v139-unsigned.apk"
bash "$scripts/prepare_owned_dex.sh" "$base" "$work" --negative-checks
python3 "$scripts/assemble_standalone.py" assemble-upgrade "$base" "$work" "$apk" "$bt"
python3 "$scripts/test_upgrade.py" "$base" "$apk" "$bt"
check_source
(
    cd "$work/result"
    sha256sum DSH-original-v139-unsigned.apk > SHA256SUMS
    printf 'SOURCE_SHA=%s\n' "$sha"
    printf 'GIT_TREE=%s\n' "$tree"
    printf 'BASELINE_APK_SHA256=%s\n' "$base_sha"
    printf 'UNSIGNED_APK_SHA256=%s\n' "$(digest DSH-original-v139-unsigned.apk)"
    printf '%s\n' 'PACKAGE=com.dsh.android' 'VERSION_CODE=139' 'ABI=arm64-v8a' 'SIGNING=UNSIGNED'
    printf 'APKTOOL_SHA256=%s\n' "$apktool_sha"
    printf 'ANDROID_JAR_SHA256=%s\n' "$(digest "$android_jar")"
    printf 'AAPT_SHA256=%s\n' "$(digest "$bt/aapt")"
    printf 'D8_JAR_SHA256=%s\n' "$(digest "$bt/lib/d8.jar")"
    printf 'ZIPALIGN_SHA256=%s\n' "$(digest "$bt/zipalign")"
    printf 'APKSIGNER_JAR_SHA256=%s\n' "$(digest "$bt/lib/apksigner.jar")"
    printf 'JAVA_COMPILER=%s\n' "$(javac -version)"
    python3 -c 'import sys,zlib; print("PYTHON_VERSION=" + sys.version.split()[0]); print("ZLIB_VERSION=" + zlib.ZLIB_RUNTIME_VERSION)'
    printf '%s\n' 'DEVICE_DATA_AND_INSTALL=NOT_TESTED' 'FORMAL_V139=BLOCKED'
) > "$work/result/SOURCE.txt"
# Publish to a new private directory only. Never overwrite another build.
mkdir "$dest"
for name in DSH-original-v139-unsigned.apk SHA256SUMS SOURCE.txt; do
    ln "$work/result/$name" "$dest/$name"
done
