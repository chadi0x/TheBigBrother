"""Hashing helpers used by infrastructure tools."""
from __future__ import annotations

import base64
import hashlib


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 x86 32-bit (unsigned)."""
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    rounded = length & ~3

    for offset in range(0, rounded, 4):
        k1 = int.from_bytes(data[offset:offset + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[rounded:]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 & 0xFFFFFFFF


def mmh3_hash(value: bytes | str, seed: int = 0, *, signed: bool = True) -> int:
    data = value.encode("utf-8") if isinstance(value, str) else value
    result = murmurhash3_x86_32(data, seed=seed)
    if signed and result >= 0x80000000:
        result -= 0x100000000
    return result


def shodan_favicon_hash(icon: bytes) -> int:
    """Shodan's favicon hash: mmh3 of base64 with 76-char newlines."""
    encoded = base64.encodebytes(icon)
    return mmh3_hash(encoded, signed=True)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
