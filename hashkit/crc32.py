"""crc32(data: bytes) -> int

CRC-32 (the one in zip, PNG and Ethernet: reflected polynomial 0xEDB88320, initial value and final XOR 0xFFFFFFFF), as an unsigned int.
"""

_POLYNOMIAL = 0xEDB88320
_INITIAL = 0xFFFFFFFF


def crc32(data: bytes) -> int:
    """CRC-32 of ``data`` as an unsigned 32-bit int."""
    register = _INITIAL
    for byte in data:
        register ^= byte
        for _ in range(8):
            if register & 1:
                register = (register >> 1) ^ _POLYNOMIAL
            else:
                register >>= 1
    return register ^ _INITIAL