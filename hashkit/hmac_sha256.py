"""hmac_sha256(key: bytes, message: bytes) -> str

HMAC-SHA256 (RFC 2104) as 64 lowercase hex characters.

Keys longer than 64 bytes are hashed first. You may import hashkit.sha256 (write it first, or alongside).
"""

from hashkit.sha256 import sha256

_BLOCK = 64


def hmac_sha256(key: bytes, message: bytes) -> str:
    """HMAC-SHA256 of ``message`` under ``key``, as 64 lowercase hex characters."""
    if len(key) > _BLOCK:
        key = bytes.fromhex(sha256(key))
    key = key.ljust(_BLOCK, b"\x00")
    inner = bytes(byte ^ 0x36 for byte in key)
    outer = bytes(byte ^ 0x5C for byte in key)
    inner_digest = bytes.fromhex(sha256(inner + message))
    return sha256(outer + inner_digest)