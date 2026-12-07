"""Pure-Python X.509 RSA public key parser and RSAES-PKCS1-v1_5 encryption.

Matches JSEncrypt (`RSAEncryptor`) used by NEU's `pass.neu.edu.cn/tpass/comm/neu/js/rsa.js`
without requiring external native cryptography packages.
"""

from __future__ import annotations

import base64
import secrets
from typing import Tuple

# Verified live RSA public key from https://pass.neu.edu.cn/tpass/comm/neu/js/login_neu_new.js
DEFAULT_NEU_RSA_PUBLIC_KEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnjA28DLKXZzxbKmo9/1W"
    "kVLf1mr+wtLXLXt6sC4WiBCtsbzF5ewm7ARZeAdS3iZtqlYPn6IcUoOw42H8nAK/"
    "tfFcIb6dZ1K0atn0U39oWCGPzYuKtLJeMuNZiDXVuAXtojrckOjLW9B3gUnaNGLu"
    "Ix0fYe66l0o9WjU2cGLNZQfiIxs2h00z1EA9IdSnVxiVQWSD+lsP3JZXh2TT287l"
    "a4Y4603SQNKTK/QvXfcmccwTEd1IW6HwGxD6QrkInBiHisKWxmveN7UDSaQRZ/J9"
    "7G0YC32pD38WT53izXeK0p/kU/X37VP555um1wVWFvPIuc9I7gMP1+hq5a+X6c++tQIDAQAB"
)


class RSACryptoError(ValueError):
    """Raised when public key parsing or RSA encryption fails."""


def _read_der_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """Read one ASN.1 DER Tag-Length-Value element starting at offset."""
    if offset >= len(data):
        raise RSACryptoError("Unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise RSACryptoError("Truncated DER length")

    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise RSACryptoError("Invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes

    end = offset + length
    if end > len(data):
        raise RSACryptoError("DER value exceeds input length")
    return tag, data[offset:end], end


def parse_spki_rsa_public_key(public_key_b64_or_pem: str) -> Tuple[int, int]:
    """Parse an X.509 SubjectPublicKeyInfo RSA public key into (modulus n, exponent e)."""
    lines = [
        line.strip()
        for line in public_key_b64_or_pem.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    b64_body = "".join(lines)
    try:
        der = base64.b64decode(b64_body, validate=True)
    except Exception as exc:
        raise RSACryptoError(f"Invalid Base64 RSA public key: {exc}") from exc

    # Outer SEQUENCE (SubjectPublicKeyInfo)
    tag, spki_body, _ = _read_der_tlv(der, 0)
    if tag != 0x30:
        raise RSACryptoError("Expected ASN.1 SEQUENCE for SubjectPublicKeyInfo")

    # First element: AlgorithmIdentifier SEQUENCE (or directly INTEGER if PKCS#1 RSAPublicKey)
    first_tag, first_val, next_off = _read_der_tlv(spki_body, 0)
    if first_tag == 0x02:
        # Raw PKCS#1 RSAPublicKey: SEQUENCE { n INTEGER, e INTEGER }
        second_tag, second_val, _ = _read_der_tlv(spki_body, next_off)
        if second_tag != 0x02:
            raise RSACryptoError("Expected ASN.1 INTEGER for RSA exponent")
        n = int.from_bytes(first_val, "big")
        e = int.from_bytes(second_val, "big")
        return n, e

    if first_tag != 0x30:
        raise RSACryptoError("Expected AlgorithmIdentifier SEQUENCE in SubjectPublicKeyInfo")

    # Second element: BIT STRING encapsulating RSAPublicKey SEQUENCE
    bit_tag, bit_val, _ = _read_der_tlv(spki_body, next_off)
    if bit_tag != 0x03 or not bit_val or bit_val[0] != 0x00:
        raise RSACryptoError("Expected BIT STRING with 0 unused bits")

    rsa_seq_tag, rsa_seq_body, _ = _read_der_tlv(bit_val[1:], 0)
    if rsa_seq_tag != 0x30:
        raise RSACryptoError("Expected RSAPublicKey SEQUENCE inside BIT STRING")

    n_tag, n_bytes, off = _read_der_tlv(rsa_seq_body, 0)
    e_tag, e_bytes, _ = _read_der_tlv(rsa_seq_body, off)
    if n_tag != 0x02 or e_tag != 0x02:
        raise RSACryptoError("Expected INTEGER tags for RSA modulus and exponent")

    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    if n <= 0 or e <= 0:
        raise RSACryptoError("Invalid RSA key parameters")
    return n, e


def _random_nonzero_bytes(length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        chunk = secrets.token_bytes(length - len(out) + 16)
        for b in chunk:
            if b != 0:
                out.append(b)
                if len(out) == length:
                    break
    return bytes(out)


def rsa_encrypt_pkcs1_v15_b64(plaintext: str, public_key: str = DEFAULT_NEU_RSA_PUBLIC_KEY) -> str:
    """Encrypt UTF-8 plaintext using RSAES-PKCS1-v1_5 and return Base64 ciphertext."""
    n, e = parse_spki_rsa_public_key(public_key)
    key_size = (n.bit_length() + 7) // 8
    msg = plaintext.encode("utf-8")
    if len(msg) > key_size - 11:
        raise RSACryptoError(
            f"Plaintext too long for RSA-{key_size * 8} PKCS#1 v1.5 ({len(msg)} > {key_size - 11} bytes)"
        )

    ps_len = key_size - len(msg) - 3
    ps = _random_nonzero_bytes(ps_len)
    em = b"\x00\x02" + ps + b"\x00" + msg
    m = int.from_bytes(em, "big")
    c = pow(m, e, n)
    ciphertext = c.to_bytes(key_size, "big")
    return base64.b64encode(ciphertext).decode("ascii")
