import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("gate",Path(__file__).with_name("verify_original_upgrade_identity.py"))
gate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
CERT=gate.EXPECTED_CERTIFICATE

def badging(pkg='com.dsh.android', version=139, abi='arm64-v8a'):
    return f"package: name='{pkg}' versionCode='{version}' versionName='0.4.1'\nnative-code: '{abi}'\n"

def signer(cert=CERT, count=1, v2="true", v3="true"):
    return (f"Verified using v2 scheme (APK Signature Scheme v2): {v2}\n"
            f"Verified using v3 scheme (APK Signature Scheme v3): {v3}\n"
            f"Number of signers: {count}\nSigner #1 certificate SHA-256 digest: {cert}\n")

class IdentityTests(unittest.TestCase):
    def test_original_target(self):
        gate.check_badging(badging(),139)
        gate.check_signer(signer())
    def test_next_package_not_original(self):
        with self.assertRaisesRegex(gate.Denied,'PACKAGE_VERSION'):
            gate.check_badging(badging(pkg='com.dsh.android.next'),139)
    def test_v138_not_a_v139_candidate(self):
        with self.assertRaisesRegex(gate.Denied,'PACKAGE_VERSION'):
            gate.check_badging(badging(version=138),139)
        gate.check_badging(badging(version=138).splitlines()[0],138)
    def test_pinned_v138_historical_profile(self):
        with patch.object(gate,'sha256',return_value=gate.PINNED_V138), patch.object(gate,'tool',
                side_effect=[badging(version=138).splitlines()[0],signer(v3='false')]) as calls:
            gate.verify(Path('/tools'),Path('/baseline.apk'),gate.PINNED_V138,138)
            self.assertEqual(calls.call_count,2)
    def test_historical_profile_requires_exact_baseline(self):
        with patch.object(gate,'tool') as calls:
            with self.assertRaisesRegex(gate.Denied,'PINNED_V138'):
                gate.verify(Path('/tools'),Path('/fake.apk'),'a'*64,138)
            calls.assert_not_called()
    def test_v138_never_admits_nonmatching_layout(self):
        with self.assertRaisesRegex(gate.Denied,'V138_ASSET_LAYOUT'):
            gate.check_badging(badging(version=138),138)
        with self.assertRaisesRegex(gate.Denied,'APK_V138_V2_ONLY'):
            gate.check_signer(signer(v2='false',v3='false'),138)
    def test_missing_and_mixed_abi_rejected_for_v139(self):
        for text in (badging().splitlines()[0],badging(abi="arm64-v8a' 'x86_64")):
            with self.assertRaisesRegex(gate.Denied,'ARM64'):
                gate.check_badging(text,139)
    def test_duplicate_v3_record_is_not_authority(self):
        with self.assertRaisesRegex(gate.Denied,'APK_V2_V3'):
            gate.check_signer(signer()+signer().splitlines()[1]+'\n')
    def test_arm64(self):
        with self.assertRaisesRegex(gate.Denied,'ARM64'):
            gate.check_badging(badging(abi='x86_64'),139)
    def test_unexpected_signer(self):
        with self.assertRaisesRegex(gate.Denied,'ORIGINAL_CERTIFICATE'):
            gate.check_signer(signer(cert='0'*64))
    def test_multiple_signers(self):
        with self.assertRaisesRegex(gate.Denied,'ORIGINAL_CERTIFICATE'):
            gate.check_signer(signer(count=2))
    def test_signature_schemes(self):
        with self.assertRaisesRegex(gate.Denied,'APK_V2_V3'):
            gate.check_signer(signer(v3='false'))
    def test_post_sign_verification_order(self):
        root=Path('/fake-pinned-buildtools');apk=Path('/fake-fixture.apk')
        with patch.object(gate,'sha256',return_value='a'*64), patch.object(gate,'tool',side_effect=[badging(),signer(),'']) as calls:
            gate.verify(root,apk,'a'*64,139)
            self.assertEqual([c.args[0][0] for c in calls.call_args_list],
                             [str(root/'aapt'),str(root/'apksigner'),str(root/'zipalign')])
    def test_replaced_candidate(self):
        root=Path('/fake-pinned-buildtools');apk=Path('/fake-fixture.apk')
        with patch.object(gate,'sha256',side_effect=['a'*64,'b'*64]), patch.object(gate,'tool',side_effect=[badging(),signer(),'']):
            with self.assertRaisesRegex(gate.Denied,'APK_CHANGED'):
                gate.verify(root,apk,'a'*64,139)

if __name__=='__main__': unittest.main()
