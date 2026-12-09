"""md5(data: bytes) -> str

MD5 digest (RFC 1321) as 32 lowercase hex characters.
"""

_MASK = 0xFFFFFFFF
_SHIFT = (
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
)
_K = (
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
)


def _rotate(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK


def _pad(data: bytes) -> bytes:
    bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data += b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + bits.to_bytes(8, "little")


def md5(data: bytes) -> str:
    """MD5 digest of ``data`` as 32 lowercase hex characters."""
    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    padded = _pad(data)
    for start in range(0, len(padded), 64):
        words = [
            int.from_bytes(padded[start + i:start + i + 4], "little")
            for i in range(0, 64, 4)
        ]
        aa, bb, cc, dd = a, b, c, d
        for i in range(64):
            if i < 16:
                mixed = (bb & cc) | (~bb & dd)
                index = i
            elif i < 32:
                mixed = (dd & bb) | (~dd & cc)
                index = (5 * i + 1) % 16
            elif i < 48:
                mixed = bb ^ cc ^ dd
                index = (3 * i + 5) % 16
            else:
                mixed = cc ^ (bb | (~dd & _MASK))
                index = (7 * i) % 16
            mixed = (mixed + aa + _K[i] + words[index]) & _MASK
            aa = dd
            dd = cc
            cc = bb
            bb = (bb + _rotate(mixed, _SHIFT[i])) & _MASK
        a = (a + aa) & _MASK
        b = (b + bb) & _MASK
        c = (c + cc) & _MASK
        d = (d + dd) & _MASK
    # MD5 stores each state word in little-endian byte order.
    return "".join(
        word.to_bytes(4, "little").hex() for word in (a, b, c, d)
    )