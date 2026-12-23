"""RS256 verification with the standard library only.

An RS256 signature is a PKCS#1 v1.5 padded SHA-256 digest raised to the
public exponent. Verifying it needs big-integer exponentiation, which the
standard library already provides, so no cryptography dependency is added
for the one signature check every OIDC provider needs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping

SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def b64url_decode(segment: str) -> bytes:
    """Decode one base64url segment, restoring its padding."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode("ascii") + padding.encode("ascii"))


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as one unpadded base64url segment."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_json_object(segment: str) -> Mapping[str, object]:
    """Decode a segment as a JSON object, or raise ValueError."""
    try:
        value: object = json.loads(b64url_decode(segment))
    except (ValueError, RecursionError):
        raise ValueError("segment is not a JSON object") from None
    if not isinstance(value, dict):
        raise ValueError("segment is not a JSON object")
    return value


def verify_rs256(signing_input: bytes, signature: bytes, modulus: int, exponent: int) -> bool:
    """Say whether the signature is the expected PKCS#1 v1.5 SHA-256 padding."""
    if modulus <= 0 or exponent <= 0:
        return False
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    recovered = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    suffix = SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(suffix) - 3) + b"\x00" + suffix
    return hmac.compare_digest(recovered, expected)
