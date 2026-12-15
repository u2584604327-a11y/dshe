#!/usr/bin/env python3
"""Reject actual AXML component drift and cross-flavor worker DEXs."""
import argparse
from pathlib import Path
import subprocess
import zipfile

from verify_upgrade import verify_manifest, verify_worker
from assemble_standalone import require_package, signature_entry
import p49_original_node_stage as stage


def reject(reason, action):
    try:
        action()
    except (ValueError, RuntimeError) as exc:
        if str(exc) == reason:
            return
        raise
    raise AssertionError("accepted " + reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("original", "candidate", "tools"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--next-worker-dex", type=Path)
    args = parser.parse_args()
    if stage.hash_file(args.original) != stage.ORIGINAL_APK_SHA:
        raise ValueError("UPGRADE_TEST_BASELINE")

    def manifest(path):
        return subprocess.check_output([args.tools / "aapt", "dump", "xmltree", path,
                                        "AndroidManifest.xml"], text=True)

    before, actual = manifest(args.original), manifest(args.candidate)
    verify_manifest(before, actual)
    changes = [
        ('android:exported(0x01010010)=(type 0x12)0x0', 'android:exported(0x01010010)=(type 0x12)0xffffffff'),
        ('android:isolatedProcess(0x010103a9)=(type 0x12)0xffffffff', 'android:isolatedProcess(0x010103a9)=(type 0x12)0x0'),
        (':main_isolated', ':different'),
        ('com.dsh.android.shizuku', 'com.dsh.android.next.shizuku'),
        ('0x40000000', '0x0'),
        ('com.dsh.android.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION', 'com.dsh.android.next.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION'),
        ('com.dsh.android.DshApplication', 'com.dsh.android.OtherApplication'),
        ('android.permission.INTERNET', 'android.permission.LOCATION_HARDWARE'),
        ('android:versionCode(0x0101021b)=(type 0x10)0x8b', 'android:versionCode(0x0101021b)=(type 0x10)0x8a'),
    ]
    for old, new in changes:
        start, found, end = actual.rpartition(old)
        if not found:
            raise AssertionError("missing mutation anchor " + old)
        reject("UPGRADE_MANIFEST_DRIFT", lambda: verify_manifest(before, start + new + end))
    reject("STANDALONE_APK_IDENTITY", lambda: require_package(args.candidate, args.tools))
    with zipfile.ZipFile(args.candidate) as archive:
        if any(signature_entry(name) for name in archive.namelist()):
            raise AssertionError("stale v1 signature")
        verify_worker(archive.read("classes3.dex"))
    if args.next_worker_dex:
        reject("UPGRADE_WORKER_FLAVOR", lambda: verify_worker(args.next_worker_dex.read_bytes()))
        print("ORIGINAL_UPGRADE_NEXT_WORKER_REFUSED=PASS_STATIC")
    print(f"ORIGINAL_UPGRADE_MANIFEST_NEGATIVES={len(changes)} NEXT_SIGNER_INPUT_DENIED=YES")


if __name__ == "__main__":
    main()
