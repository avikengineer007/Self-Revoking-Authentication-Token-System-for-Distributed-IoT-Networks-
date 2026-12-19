"""Compact Bloom filter for constrained IoT devices / edge gateways."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

from shared.crypto import b64url_decode, b64url_encode


@dataclass
class BloomFilter:
    m_bits: int
    k_hashes: int
    bitset: bytearray

    @classmethod
    def create(cls, expected_items: int = 1000, fp_rate: float = 0.01) -> BloomFilter:
        n = max(1, expected_items)
        p = min(max(fp_rate, 1e-6), 0.5)
        m = max(64, int(math.ceil(-(n * math.log(p)) / (math.log(2) ** 2))))
        k = max(1, int(round((m / n) * math.log(2))))
        byte_len = (m + 7) // 8
        return cls(m_bits=m, k_hashes=k, bitset=bytearray(byte_len))

    def _hashes(self, item: str) -> list[int]:
        digest = hashlib.sha256(item.encode("utf-8")).digest()
        h1 = int.from_bytes(digest[:8], "big")
        h2 = int.from_bytes(digest[8:16], "big") | 1
        return [(h1 + i * h2) % self.m_bits for i in range(self.k_hashes)]

    def add(self, item: str) -> None:
        for idx in self._hashes(item):
            self.bitset[idx // 8] |= 1 << (idx % 8)

    def might_contain(self, item: str) -> bool:
        return all((self.bitset[idx // 8] >> (idx % 8)) & 1 for idx in self._hashes(item))

    def to_dict(self) -> dict[str, int | str]:
        return {
            "m_bits": self.m_bits,
            "k_hashes": self.k_hashes,
            "bitset_b64": b64url_encode(bytes(self.bitset)),
        }

    @classmethod
    def from_dict(cls, data: dict[str, int | str]) -> BloomFilter:
        return cls(
            m_bits=int(data["m_bits"]),
            k_hashes=int(data["k_hashes"]),
            bitset=bytearray(b64url_decode(str(data["bitset_b64"]))),
        )
