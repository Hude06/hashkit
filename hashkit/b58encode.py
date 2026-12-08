"""b58encode(data: bytes) -> str

Base58 with the Bitcoin alphabet 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz.

Treat the bytes as one big-endian number; every leading zero byte becomes a leading '1'. b'' encodes to ''.
"""


def b58encode(*args, **kwargs):
    # TODO(swarm task): implement b58encode. Signature: b58encode(data: bytes) -> str
    raise NotImplementedError("b58encode is not implemented yet")
