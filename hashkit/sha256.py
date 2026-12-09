"""sha256(data: bytes) -> str

SHA-256 digest (FIPS 180-4) as 64 lowercase hex characters.
"""

_MASK = 0xFFFFFFFF
_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)
_IV = (
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
)


def _rotate(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & _MASK


def _pad(data: bytes) -> bytes:
    bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data += b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    return data + bits.to_bytes(8, "big")


def sha256(data: bytes) -> str:
    """SHA-256 digest of ``data`` as 64 lowercase hex characters."""
    state = list(_IV)
    padded = _pad(data)
    for start in range(0, len(padded), 64):
        words = [
            int.from_bytes(padded[start + i:start + i + 4], "big")
            for i in range(0, 64, 4)
        ]
        for i in range(16, 64):
            s0 = _rotate(words[i - 15], 7) ^ _rotate(words[i - 15], 18) ^ (words[i - 15] >> 3)
            s1 = _rotate(words[i - 2], 17) ^ _rotate(words[i - 2], 19) ^ (words[i - 2] >> 10)
            words.append((words[i - 16] + s0 + words[i - 7] + s1) & _MASK)
        a, b, c, d, e, f, g, h = state
        for i in range(64):
            S1 = _rotate(e, 6) ^ _rotate(e, 11) ^ _rotate(e, 25)
            choose = (e & f) ^ (~e & g)
            temp1 = (h + S1 + choose + _K[i] + words[i]) & _MASK
            S0 = _rotate(a, 2) ^ _rotate(a, 13) ^ _rotate(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + majority) & _MASK
            h = g
            g = f
            f = e
            e = (d + temp1) & _MASK
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & _MASK
        state = [
            (old + new) & _MASK for old, new in zip(state, (a, b, c, d, e, f, g, h))
        ]
    return "".join(f"{word:08x}" for word in state)