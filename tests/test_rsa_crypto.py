"""Unit tests for pure-Python RSAES-PKCS1-v1_5 encryption."""

from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from neu_ipgw.rsa_crypto import (
    DEFAULT_NEU_RSA_PUBLIC_KEY,
    RSACryptoError,
    parse_spki_rsa_public_key,
    rsa_encrypt_pkcs1_v15_b64,
)


class TestRSACrypto(unittest.TestCase):
    def test_parse_live_neu_public_key(self) -> None:
        n, e = parse_spki_rsa_public_key(DEFAULT_NEU_RSA_PUBLIC_KEY)
        self.assertEqual(e, 65537)
        self.assertEqual(n.bit_length(), 2048)

    def test_encrypt_produces_valid_256_byte_ciphertext(self) -> None:
        c1 = rsa_encrypt_pkcs1_v15_b64("20240001MySecret!@#")
        c2 = rsa_encrypt_pkcs1_v15_b64("20240001MySecret!@#")
        raw1 = base64.b64decode(c1)
        raw2 = base64.b64decode(c2)
        self.assertEqual(len(raw1), 256)
        self.assertEqual(len(raw2), 256)
        # PKCS#1 v1.5 random padding guarantees distinct ciphertexts
        self.assertNotEqual(raw1, raw2)

    def test_encrypt_rejects_oversized_plaintext(self) -> None:
        with self.assertRaises(RSACryptoError):
            rsa_encrypt_pkcs1_v15_b64("A" * 300)

    @unittest.skipUnless(shutil.which("openssl"), "openssl binary required for interoperability test")
    def test_openssl_pkcs1_v15_decrypt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            priv_pem = tmp / "priv.pem"
            pub_pem = tmp / "pub.pem"

            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
                check=True,
                capture_output=True,
            )

            secret_msg = "20240001Pass!@#$_中文测试"
            cipher_b64 = rsa_encrypt_pkcs1_v15_b64(secret_msg, pub_pem.read_text(encoding="utf-8"))
            cipher_bytes = base64.b64decode(cipher_b64)

            dec = subprocess.run(
                ["openssl", "pkeyutl", "-decrypt", "-inkey", str(priv_pem)],
                input=cipher_bytes,
                capture_output=True,
                check=True,
            )
            self.assertEqual(dec.stdout.decode("utf-8"), secret_msg)


if __name__ == "__main__":
    unittest.main()
