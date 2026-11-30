import hashlib
import hmac
import tempfile
import unittest
from pathlib import Path

from crypto_utility import (
    create_hmac, derive_key, generate_salt, hash_file, hash_text,
    verify_file_checksum, verify_hmac,
)


class CryptoUtilityTests(unittest.TestCase):
    def test_sha256_known_vector(self):
        self.assertEqual(
            hash_text("abc", "sha256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_sha512_known_vector(self):
        self.assertEqual(hash_text("abc", "sha512"), hashlib.sha512(b"abc").hexdigest())

    def test_salt_is_hex_and_expected_length(self):
        salt = generate_salt(16)
        self.assertEqual(len(bytes.fromhex(salt)), 16)
        self.assertNotEqual(salt, generate_salt(16))

    def test_pbkdf2_matches_standard_library(self):
        salt = "00112233445566778899aabbccddeeff"
        expected = hashlib.pbkdf2_hmac("sha256", b"password", bytes.fromhex(salt), 1000, 32).hex()
        self.assertEqual(derive_key("password", salt, 1000, 32), expected)

    def test_hmac_valid_and_invalid(self):
        digest = create_hmac("hello", "shared-secret")
        self.assertTrue(verify_hmac("hello", "shared-secret", digest))
        self.assertFalse(verify_hmac("hello!", "shared-secret", digest))

    def test_file_hash_and_checksum(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "sample.txt"
            path.write_text("CodeNova", encoding="utf-8")
            expected = hashlib.sha256(b"CodeNova").hexdigest()
            self.assertEqual(hash_file(path), expected)
            self.assertTrue(verify_file_checksum(path, expected))
            self.assertFalse(verify_file_checksum(path, "0" * 64))

    def test_rejects_short_salt(self):
        with self.assertRaises(ValueError):
            generate_salt(4)


if __name__ == "__main__":
    unittest.main()
