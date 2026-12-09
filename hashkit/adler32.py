"""adler32(data: bytes) -> int

Adler-32 checksum (RFC 1950): A starts at 1, B at 0, both modulo 65521; result is B << 16 | A.
"""

_BASE = 65521


def adler32(data: bytes) -> int:
    """Adler-32 checksum of ``data``."""
    a = 1
    b = 0
    for byte in data:
        a = (a + byte) % _BASE
        b = (b + a) % _BASE
    return (b << 16) | a