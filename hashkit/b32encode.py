"""b32encode(data: bytes) -> str

Base32 (RFC 4648, alphabet A-Z 2-7) with '=' padding to a multiple of 8 characters.
"""

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_GROUP_BYTES = 5
_GROUP_CHARS = 8


def b32encode(data: bytes) -> str:
    """Base32 encode ``data`` per RFC 4648, padded with '=' to a multiple of 8 characters."""
    out = []
    for start in range(0, len(data), _GROUP_BYTES):
        chunk = data[start:start + _GROUP_BYTES]
        # A short final chunk is zero-padded to a full 40 bits; the padding
        # removed below discards the characters those invented bits produced.
        value = int.from_bytes(chunk.ljust(_GROUP_BYTES, b"\x00"), "big")
        characters = "".join(
            _ALPHABET[(value >> shift) & 31] for shift in (35, 30, 25, 20, 15, 10, 5, 0)
        )
        significant = (len(chunk) * 8 + 4) // 5
        out.append(characters[:significant] + "=" * (_GROUP_CHARS - significant))
    return "".join(out)