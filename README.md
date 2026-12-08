# hashkit

CRC-32, Adler-32, Base64/32/58, MD5, SHA-1, SHA-256 and HMAC written from scratch in pure Python, each checked against Python's own implementation. hashlib, zlib, base64 and friends are off limits.

**Rule:** implementations may not import `hashlib`, `zlib`, `binascii`, `base64`, `hmac`, `ssl`, `ctypes` or load modules dynamically. The check fails any module that mentions them.

## Functions

| Module | Signature |
|---|---|
| `crc32` | `crc32(data: bytes) -> int` |
| `adler32` | `adler32(data: bytes) -> int` |
| `b64encode` | `b64encode(data: bytes) -> str` |
| `b64decode` | `b64decode(text: str) -> bytes` |
| `b32encode` | `b32encode(data: bytes) -> str` |
| `b58encode` | `b58encode(data: bytes) -> str` |
| `md5` | `md5(data: bytes) -> str` |
| `sha1` | `sha1(data: bytes) -> str` |
| `sha256` | `sha256(data: bytes) -> str` |
| `hmac_sha256` | `hmac_sha256(key: bytes, message: bytes) -> str` |

Each `hashkit/<name>.py` holds one stub; its exact behaviour is in the module docstring and `tests/test_<name>.py`.

## Checks

```
python3 scripts/checks/run_tests.py              # everything; unimplemented functions SKIP
python3 scripts/checks/run_tests.py --only NAME  # one function; must fully pass
```

Pure Python 3.11+, standard library only. `tests/` and `scripts/checks/` are protected.

This project is worked on by agents through a Swarm Board.
