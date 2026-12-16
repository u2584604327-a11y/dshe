#!/usr/bin/env python3
"""Check the exact v139 unsigned handoff and, optionally, ZIP payload parity.

Read-only, standard library, no Android tools, signing, Secrets or network.
This is not a signature check, an approval or a release decision.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import zipfile
from contextlib import contextmanager

UNSIGNED_SIZE = 245_048_498
MAX_APK = 320 * 1024 * 1024
MAX_PAYLOAD = 512 * 1024 * 1024
BLOCK = 1024 * 1024
REVIEWED = {
    "SOURCE_SHA": "ffd7a138621c64fea16189b9ef4c4d39f3b11444",
    "GIT_TREE": "0c2df14518d2fa7b91295e118967ebf044f388d9",
    "BASELINE_APK_SHA256": "3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5",
    "UNSIGNED_APK_SHA256": "68eb54c2d9bb9d00d6a7f415170f95c376687829c94bc7fb867247bb28ed3072",
    "PACKAGE": "com.dsh.android",
    "VERSION_CODE": "139",
    "ABI": "arm64-v8a",
    "SIGNING": "UNSIGNED",
    "DEVICE_DATA_AND_INSTALL": "NOT_TESTED",
    "FORMAL_V139": "BLOCKED",
}
SHA256 = re.compile(r"[a-f0-9]{64}")
RECEIPT_KEY = re.compile(r"[A-Z][A-Z0-9_]*")
V1_SIGNATURE = re.compile(r"META-INF/(?:MANIFEST\.MF|SIG-[^/]+|[^/]+\.(?:SF|RSA|DSA|EC))", re.I)


class Denied(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Denied(reason)


@contextmanager
def regular(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, "INPUT_FILE")
        yield stream


def digest(stream):
    stream.seek(0)
    return hashlib.file_digest(stream, "sha256").hexdigest()


def check_receipt(path):
    with regular(path, 4096) as stream:
        lines = stream.read(4097).decode("ascii").splitlines()
    found = {}
    for line in lines:
        key, sep, value = line.partition("=")
        require(sep and RECEIPT_KEY.fullmatch(key) and key not in found, "RECEIPT_FORMAT")
        found[key] = value
    require(all(found.get(key) == value for key, value in REVIEWED.items()), "RECEIPT_MISMATCH")


def members(archive):
    result = {}
    total = 0
    for entry in archive.infolist():
        name = entry.filename
        require(name == entry.orig_filename and "\\" not in name and
                not entry.is_dir() and all(p not in ("", ".", "..") for p in name.split("/")) and
                not any(ord(c) < 32 or ord(c) == 127 for c in name), "ZIP_NAME")
        require(name not in result, "ZIP_DUPLICATE")
        require(not V1_SIGNATURE.fullmatch(name), "ZIP_V1_SIGNATURE")
        require(entry.flag_bits & 1 == 0 and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG), "ZIP_FORMAT")
        result[name] = entry
        total += entry.file_size
        require(len(result) <= 2048 and total <= MAX_PAYLOAD, "ZIP_LIMIT")
    require("AndroidManifest.xml" in result and "classes.dex" in result, "ZIP_APK_MEMBERS")
    return result


def compare_payloads(unsigned, signed):
    with zipfile.ZipFile(unsigned) as source, zipfile.ZipFile(signed) as result:
        before, after = members(source), members(result)
        require(before.keys() == after.keys(), "ZIP_MEMBER_SET")
        for name, entry in before.items():
            other = after[name]
            require((entry.file_size, entry.compress_type) == (other.file_size, other.compress_type),
                    "ZIP_MEMBER_LAYOUT")
            with source.open(entry) as a, result.open(other) as b:
                while True:
                    block = a.read(BLOCK)
                    require(block == b.read(BLOCK), "ZIP_MEMBER_BYTES")
                    if not block:
                        break
    return len(before)


def verify(unsigned, receipt, signed=None, signed_sha=None):
    check_receipt(receipt)
    expected = REVIEWED["UNSIGNED_APK_SHA256"]
    with regular(unsigned, MAX_APK) as before:
        require(os.fstat(before.fileno()).st_size == UNSIGNED_SIZE and digest(before) == expected, "UNSIGNED_PIN")
        if signed is None:
            with zipfile.ZipFile(before) as archive:
                count = len(members(archive))
        else:
            require(signed_sha != expected and SHA256.fullmatch(signed_sha or ""), "SIGNED_SHA_REQUIRED")
            with regular(signed, MAX_APK) as after:
                require(digest(after) == signed_sha, "SIGNED_PIN")
                count = compare_payloads(before, after)
                require(digest(after) == signed_sha, "SIGNED_CHANGED")
        require(digest(before) == expected, "UNSIGNED_CHANGED")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unsigned", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True, help="SOURCE.txt from reviewed builder")
    parser.add_argument("--signed", type=Path)
    parser.add_argument("--reviewed-signed-sha256", help="digest from authenticated signer-run receipt")
    args = parser.parse_args()
    if (args.signed is None) != (args.reviewed_signed_sha256 is None):
        parser.error("provide both --signed and --reviewed-signed-sha256, or neither")
    try:
        count = verify(args.unsigned, args.receipt, args.signed, args.reviewed_signed_sha256)
    except Denied as failure:
        print("V139_HANDOFF=DENIED:" + str(failure), file=sys.stderr)
        return 1
    except (OSError, UnicodeError, zipfile.BadZipFile, RuntimeError):
        print("V139_HANDOFF=DENIED:UNREADABLE_INPUT", file=sys.stderr)
        return 1
    print("REVIEWED_UNSIGNED_HANDOFF_BYTES=PASS")
    if args.signed:
        print(f"APK_MEMBER_PAYLOAD_PARITY=PASS members={count}")
    print("CERTIFICATE_APPROVAL_AND_DEVICE_ACCEPTANCE=NOT_ATTESTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
