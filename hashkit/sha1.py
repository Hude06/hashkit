"""sha1(data: bytes) -> str

SHA-1 digest (FIPS 180-4) as 40 lowercase hex characters.
"""

_MASK = 0xFFFFFFFF


def _rotate(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK


def _pad(data: bytes) -> bytes:
    bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data += b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + bits.to_bytes(8, "big")


def sha1(data: bytes) -> str:
    """SHA-1 digest of ``data`` as 40 lowercase hex characters."""
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = _pad(data)
    for start in range(0, len(padded), 64):
        words = [
            int.from_bytes(padded[start + i:start + i + 4], "big")
            for i in range(0, 64, 4)
        ]
        for i in range(16, 80):
            previous = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]
            words.append(_rotate(previous, 1))
        a, b, c, d, e = state
        for i in range(80):
            if i < 20:
                mixed = (b & c) | (~b & d)
                constant = 0x5A827999
            elif i < 40:
                mixed = b ^ c ^ d
                constant = 0x6ED9EBA1
            elif i < 60:
                mixed = (b & c) | (b & d) | (c & d)
                constant = 0x8F1BBCDC
            else:
                mixed = b ^ c ^ d
                constant = 0xCA62C1D6
            temp = (_rotate(a, 5) + mixed + e + constant + words[i]) & _MASK
            e = d
            d = c
            c = _rotate(b, 30)
            b = a
            a = temp
        state = [
            (old + new) & _MASK for old, new in zip(state, (a, b, c, d, e))
        ]
    return "".join(f"{word:08x}" for word in state)