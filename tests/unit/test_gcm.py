"""GCM test: NIST vectors, round-trip, tamper detection."""

import os
import unittest

from cryptocore.modes.gcm import GCM, AuthenticationError
from tests.vectors.nist_gcm import NIST_GCM_VECTORS

class TestNISTVectors(unittest.TestCase):
    """Test Cases from NIST SP 800-38D Appendix B (data loaded from tests/vectors/nist_gcm.py)."""

    def test_all_vectors(self):
        for v in NIST_GCM_VECTORS:
            with self.subTest(name=v["name"]):
                gcm = GCM(bytes.fromhex(v["key"]), bytes.fromhex(v["iv"]))
                out = gcm.encrypt(bytes.fromhex(v["pt"]), bytes.fromhex(v["aad"]))
                self.assertEqual(out[12:-16].hex(), v["ct"], f"CT mismatch in {v['name']}")
                self.assertEqual(out[-16:].hex(), v["tag"], f"Tag mismatch in {v['name']}")



class TestRoundTrip(unittest.TestCase):
    def test_roundtrip_no_aad(self):
        key = os.urandom(16)
        msg = b"hello world, this is a test message"
        gcm = GCM(key)
        out = gcm.encrypt(msg)
        gcm2 = GCM(key, gcm.nonce)
        self.assertEqual(gcm2.decrypt(out), msg)

    def test_roundtrip_with_aad(self):
        key = os.urandom(16)
        msg = b"another message"
        aad = b"header:meta"
        gcm = GCM(key)
        out = gcm.encrypt(msg, aad)
        gcm2 = GCM(key, gcm.nonce)
        self.assertEqual(gcm2.decrypt(out, aad), msg)

    def test_empty_plaintext(self):
        key = os.urandom(16)
        gcm = GCM(key)
        out = gcm.encrypt(b"")
        gcm2 = GCM(key, gcm.nonce)
        self.assertEqual(gcm2.decrypt(out), b"")


class TestTamperDetection(unittest.TestCase):
    def test_wrong_aad(self):
        key = os.urandom(16)
        gcm = GCM(key)
        out = gcm.encrypt(b"secret", b"correct_aad")
        gcm2 = GCM(key, gcm.nonce)
        with self.assertRaises(AuthenticationError):
            gcm2.decrypt(out, b"wrong_aad")

    def test_tampered_ciphertext(self):
        key = os.urandom(16)
        gcm = GCM(key)
        out = bytearray(gcm.encrypt(b"secret message", b"aad"))
        out[15] ^= 0x01
        gcm2 = GCM(key, gcm.nonce)
        with self.assertRaises(AuthenticationError):
            gcm2.decrypt(bytes(out), b"aad")

    def test_tampered_tag(self):
        key = os.urandom(16)
        gcm = GCM(key)
        out = bytearray(gcm.encrypt(b"secret", b""))
        out[-1] ^= 0x01
        gcm2 = GCM(key, gcm.nonce)
        with self.assertRaises(AuthenticationError):
            gcm2.decrypt(bytes(out), b"")


class TestNonceUniqueness(unittest.TestCase):
    def test_1000_unique_nonces(self):
        key = os.urandom(16)
        nonces = {GCM(key).nonce for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)