"""Offline handoff regressions. ZIP fixtures are not signed APKs."""
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import verify_handoff as gate

ROWS = [("AndroidManifest.xml", b"synthetic manifest"), ("classes.dex", b"synthetic class"),
        ("lib/arm64-v8a/liboriginal.so", b"test")]
FILE_HASH = "UNSIGNED_APK_SHA256"


def pack(rows=ROWS, method=zipfile.ZIP_STORED, footer=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=method) as output:
        output.comment = footer
        for name, value in rows:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                output.writestr(name, value)
    return buffer.getvalue()


class PayloadTests(unittest.TestCase):
    def compare(self, other):
        return gate.compare_payloads(io.BytesIO(pack()), io.BytesIO(other))

    def test_metadata_only_difference_keeps_members(self):
        self.assertEqual(self.compare(pack(footer=b"unsigned synthetic metadata")), 3)

    def test_modified_same_length_payload_denied(self):
        with self.assertRaisesRegex(gate.Denied, "ZIP_MEMBER_BYTES"):
            self.compare(pack(ROWS[:2] + [(ROWS[2][0], b"fail")]))

    def test_removal_and_addition_denied(self):
        for rows in (ROWS[:2], ROWS + [("assets/unreviewed", b"x")]):
            with self.subTest(rows=rows), self.assertRaisesRegex(gate.Denied, "ZIP_MEMBER_SET"):
                self.compare(pack(rows))

    def test_native_layout_change_denied(self):
        with self.assertRaisesRegex(gate.Denied, "ZIP_MEMBER_LAYOUT"):
            self.compare(pack(method=zipfile.ZIP_DEFLATED))

    def test_ambiguous_member_or_v1_sidecar_denied(self):
        negatives = {"ZIP_DUPLICATE": ROWS[0], "ZIP_NAME": ("../escape", b"x"),
                     "ZIP_V1_SIGNATURE": ("META-INF/test.RSA", b"x")}
        for reason, row in negatives.items():
            with self.subTest(reason=reason), self.assertRaisesRegex(gate.Denied, reason):
                self.compare(pack(ROWS + [row]))


class HandoffTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.unsigned, self.receipt, self.other = (Path(directory) / name
                                                   for name in ("input", "receipt", "output"))
        self.payload = pack()
        self.unsigned.write_bytes(self.payload)
        self.enterContext(patch.dict(gate.REVIEWED, {FILE_HASH: hashlib.sha256(self.payload).hexdigest()}))
        self.enterContext(patch.object(gate, "UNSIGNED_SIZE", len(self.payload)))
        self.receipt.write_text("".join(f"{n}={v}\n" for n, v in gate.REVIEWED.items()), encoding="ascii")

    def test_consistent_handoff_and_independent_output_pin(self):
        self.assertEqual(gate.verify(self.unsigned, self.receipt), 3)
        comparison = pack(footer=b"not a signature")
        self.other.write_bytes(comparison)
        self.assertEqual(gate.verify(self.unsigned, self.receipt, self.other,
                                     hashlib.sha256(comparison).hexdigest()), 3)
        with self.assertRaisesRegex(gate.Denied, "SIGNED_PIN"):
            gate.verify(self.unsigned, self.receipt, self.other, "1" * 64)
        with self.assertRaisesRegex(gate.Denied, "SIGNED_SHA_REQUIRED"):
            gate.verify(self.unsigned, self.receipt, self.unsigned, gate.REVIEWED[FILE_HASH])

    def test_unsigned_pin_does_not_trust_receipt(self):
        self.unsigned.write_bytes(self.payload[:-1] + b"x")
        with self.assertRaisesRegex(gate.Denied, "UNSIGNED_PIN"):
            gate.verify(self.unsigned, self.receipt)

    def test_duplicate_and_mismatched_receipt_denied(self):
        good = self.receipt.read_text()
        self.receipt.write_text(good + "PACKAGE=com.dsh.android\n")
        with self.assertRaisesRegex(gate.Denied, "RECEIPT_FORMAT"):
            gate.verify(self.unsigned, self.receipt)
        self.receipt.write_text(good.replace("VERSION_CODE=139", "VERSION_CODE=138"))
        with self.assertRaisesRegex(gate.Denied, "RECEIPT_MISMATCH"):
            gate.verify(self.unsigned, self.receipt)

    def test_receipt_link_refused(self):
        link = self.receipt.with_name("link")
        link.symlink_to(self.receipt)
        with self.assertRaises(OSError):
            gate.verify(self.unsigned, link)


if __name__ == "__main__":
    unittest.main()
