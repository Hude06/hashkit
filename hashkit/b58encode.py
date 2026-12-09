"""b58encode(data: bytes) -> str

Base58 with the Bitcoin alphabet 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz.

Treat the bytes as one big-endian number; every leading zero byte becomes a leading '1'. b'' encodes to ''.
"""

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE = len(_ALPHABET)


def b58encode(data: bytes) -> str:
    """Base58 encode ``data`` using the Bitcoin alphabet."""
    leading_zeros = 0
    for byte in data:
        if byte:
            break
        leading_zeros += 1
    value = int.from_bytes(data, "big")
    digits = []
    while value:
        value, remainder = divmod(value, _BASE)
        digits.append(_ALPHABET[remainder])
    digits.reverse()
    return "1" * leading_zeros + "".join(digits)