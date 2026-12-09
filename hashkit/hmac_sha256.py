"""hmac_sha256(key: bytes, message: bytes) -> str

HMAC-SHA256 (RFC 2104) as 64 lowercase hex characters.

Keys longer than 64 bytes are hashed first. You may import hashkit.sha256 (write it first, or alongside).
"""


from hashkit.sha256 import sha256


def hmac_sha256(key: bytes, message: bytes) -> str:
    """HMAC-SHA256 of ``message`` under ``key`` as 64 lowercase hex characters."""
    block = 64
    if len(key) > block:
        key = int(sha256(key), 16).to_bytes(32, "big")
    key = key.ljust(block, b"\x00")
    inner_pad = bytes(byte ^ 0x36 for byte in key)
    outer_pad = bytes(byte ^ 0x5c for byte in key)
    inner = sha256(inner_pad + message)
    return sha256(outer_pad + int(inner, 16).to_bytes(32, "big"))
