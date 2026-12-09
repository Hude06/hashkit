"""b64decode(text: str) -> bytes

Inverse of b64encode.

Strict: raise ValueError on any character outside the alphabet (including whitespace), on a length that is not a multiple of 4, or on misplaced padding.
"""

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_INDEX = {char: value for value, char in enumerate(_ALPHABET)}


def b64decode(text: str) -> bytes:
    """Decode standard Base64 ``text`` back to bytes."""
    if len(text) % 4:
        raise ValueError("base64 length is not a multiple of 4")
    body = text.rstrip("=")
    padding = len(text) - len(body)
    if padding > 2:
        raise ValueError("too much padding")
    if "=" in body:
        raise ValueError("padding is not at the end")
    for char in body:
        if char not in _INDEX:
            raise ValueError(f"character outside the base64 alphabet: {char!r}")
    out = bytearray()
    for start in range(0, len(text), 4):
        # Padding characters stand in for zero bits and are trimmed off below.
        values = [_INDEX.get(char, 0) for char in text[start:start + 4]]
        group = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3]
        out += group.to_bytes(3, "big")
    return bytes(out[:len(out) - padding]) if padding else bytes(out)