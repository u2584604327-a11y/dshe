#!/usr/bin/env python3
"""Read-only identity gate for a signed original-package candidate (not a signer)."""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

PACKAGE = "com.dsh.android"
EXPECTED_CERTIFICATE = "90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8"
# v138 ships its ARM64 runtime as assets, not in lib/. This is the only
# historical build permitted to use the v2-only baseline profile.
PINNED_V138 = "3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5"
HASH = re.compile(r"[0-9a-f]{64}")
MAX_APK_BYTES = 750 * 1024 * 1024

class Denied(Exception):
    pass

def require(ok, label):
    if not ok:
        raise Denied(label)

def sha256(path):
    require(path.is_file() and 0 < path.stat().st_size <= MAX_APK_BYTES, "APK_FILE")
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()

def tool(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, check=True, encoding="utf-8",
                           errors="strict", timeout=90)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Denied("ANDROID_BUILD_TOOLS") from None
    require(len(p.stdout) <= 1024 * 1024, "TOOL_OUTPUT_LIMIT")
    return p.stdout

def check_badging(data, version):
    packages = re.findall(r"^package: name='([^']+)' versionCode='(\d+)' versionName='[^']*'", data, re.M)
    require(packages == [(PACKAGE, str(version))], "PACKAGE_VERSION")
    native = re.findall(r"^native-code:\s*([^\r\n]+)$", data, re.M)
    if version == 138:
        require(not native, "V138_ASSET_LAYOUT")
    else:
        require(version == 139 and native == ["'arm64-v8a'"], "ARM64")

def check_signer(data, version=139):
    counts = re.findall(r"^Number of signers: (\d+)\s*$", data, re.M)
    fingerprints = re.findall(r"^Signer #(\d+) certificate SHA-256 digest: ([a-f0-9]{64})\s*$", data, re.M)
    require(counts == ["1"] and fingerprints == [("1", EXPECTED_CERTIFICATE)], "ORIGINAL_CERTIFICATE")
    v2 = re.findall(r"^Verified using v2 scheme [^\r\n]*: (true|false)\s*$", data, re.M)
    v3 = re.findall(r"^Verified using v3(?:\.0)? scheme [^\r\n]*: (true|false)\s*$", data, re.M)
    if version == 138:
        require(v2 == ["true"] and v3 == ["false"], "APK_V138_V2_ONLY")
    else:
        require(version == 139 and v2 == ["true"] and v3 == ["true"], "APK_V2_V3")

def verify(build_tools, apk, reviewed_digest, version):
    require(version in (138, 139), "PACKAGE_VERSION")
    if version == 138:
        require(reviewed_digest == PINNED_V138, "PINNED_V138")
    require(HASH.fullmatch(reviewed_digest) is not None and sha256(apk) == reviewed_digest, "REVIEWED_APK_SHA256")
    check_badging(tool([str(build_tools / "aapt"), "dump", "badging", str(apk)]), version)
    check_signer(tool([str(build_tools / "apksigner"), "verify", "--verbose", "--print-certs", str(apk)]), version)
    if version == 139:
        tool([str(build_tools / "zipalign"), "-c", "-P", "16", "4", str(apk)])
    require(sha256(apk) == reviewed_digest, "APK_CHANGED")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-tools", required=True, type=Path, help="trusted pinned Android SDK build tools")
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--reviewed-apk-sha256", required=True, help="authenticated and reviewed APK digest")
    parser.add_argument("--historical-baseline", action="store_true", help="only verify v138 baseline identity")
    args = parser.parse_args()
    try:
        verify(args.build_tools.resolve(), args.apk.resolve(), args.reviewed_apk_sha256,
               138 if args.historical_baseline else 139)
    except Denied as refusal:
        print("ORIGINAL_APK_IDENTITY=FAIL:", refusal, file=sys.stderr)
        return 1
    if args.historical_baseline:
        print("PINNED_V138_PACKAGE_AND_V2_CERTIFICATE=PASS")
    else:
        print("ORIGINAL_PACKAGE_VERSION_CERTIFICATES_AND_ABI=PASS")
        print("ORIGINAL_CANDIDATE_ALIGNMENT=PASS_STATIC")
    print("ANDROID_DEVICE_INSTALL_AND_DATA_RESTORE=NOT_ATTESTED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
