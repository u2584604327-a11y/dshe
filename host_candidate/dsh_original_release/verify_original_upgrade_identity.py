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
    require(len(native) == 1 and "'arm64-v8a'" in native[0].split(), "ARM64")

def check_signer(data):
    counts = re.findall(r"^Number of signers: (\d+)\s*$", data, re.M)
    fingerprints = re.findall(r"^Signer #(\d+) certificate SHA-256 digest: ([a-f0-9]{64})\s*$", data, re.M)
    require(counts == ["1"] and fingerprints == [("1", EXPECTED_CERTIFICATE)], "ORIGINAL_CERTIFICATE")
    require(re.search(r"^Verified using v2 scheme .*: true\s*$", data, re.M) and
            re.search(r"^Verified using v3(?: scheme|\.0 scheme).*: true\s*$", data, re.M),
            "APK_V2_V3")

def verify(build_tools, apk, reviewed_digest, version):
    require(HASH.fullmatch(reviewed_digest) is not None and sha256(apk) == reviewed_digest, "REVIEWED_APK_SHA256")
    check_badging(tool([str(build_tools / "aapt"), "dump", "badging", str(apk)]), version)
    check_signer(tool([str(build_tools / "apksigner"), "verify", "--verbose", "--print-certs", str(apk)]))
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
    print("ORIGINAL_PACKAGE_VERSION_CERTIFICATES_AND_ABI=PASS")
    if not args.historical_baseline:
        print("ORIGINAL_CANDIDATE_ALIGNMENT=PASS_STATIC")
    print("ANDROID_DEVICE_INSTALL_AND_DATA_RESTORE=NOT_ATTESTED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
