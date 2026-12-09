"""b64encode(data: bytes) -> str

Standard Base64 (RFC 4648, alphabet A-Z a-z 0-9 + /) with '=' padding, no line breaks.
"""

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_GROUP_BYTES = 3
_GROUP_CHARS = 4


def b64encode(data: bytes) -> str:
    """Base64 encode ``data`` per RFC 4648, padded with '=' to a multiple of 4 characters."""
    out = []
    for start in range(0, len(data), _GROUP_BYTES):
        chunk = data[start:start + _GROUP_BYTES]
        # A short final chunk is padded with zero bits so every group is a
        # full 24 bits; the padding removed below discards the characters
        # those invented zero bits produced.
        value = int.from_bytes(chunk.ljust(_GROUP_BYTES, b"\x00"), "big")
        characters = "".join(
            _ALPHABET[(value >> shift) & 63] for shift in (18, 12, 6, 0)
        )
        significant = len(chunk) + 1
        out.append(characters[:significant] + "=" * (_GROUP_CHARS - significant))
    return "".join(out)