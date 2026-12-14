"""Bounded in-memory store holding compressed, authenticated-encrypted UTF-8 source text."""

from __future__ import annotations

from dataclasses import dataclass
import secrets
import time
from typing import Callable
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .analysis_cache import AnalysisCache
from .settings import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
    DEFAULT_PUBLIC_SOURCE_MAX_BYTES,
)


@dataclass(frozen=True, slots=True)
class SealedPayload:
    """Compressed and AES-256-GCM encrypted byte buffer; never holds plaintext directly."""

    ciphertext: bytes
    key: bytes
    nonce: bytes

    @classmethod
    def seal(cls, plaintext: bytes) -> SealedPayload:
        key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        compressed = zlib.compress(plaintext, level=1)
        ciphertext = AESGCM(key).encrypt(nonce, compressed, None)
        return cls(ciphertext=ciphertext, key=key, nonce=nonce)

    def unseal(self) -> bytes:
        compressed = AESGCM(self.key).decrypt(self.nonce, self.ciphertext, None)
        return zlib.decompress(compressed)


class SealedSourceStore:
    """Bounded in-memory store holding compressed, AES-256-GCM sealed UTF-8 source text."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_PUBLIC_SOURCE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache = AnalysisCache(
            max_entries=max_entries,
            max_bytes=max_bytes,
            ttl_seconds=ttl_seconds,
            clock=clock,
        )

    def has_valid(self, vendor_id: str, source_digest: str, *, touch: bool = False) -> bool:
        return self._cache.has_valid(vendor_id, source_digest, touch=touch)

    def put_text(self, vendor_id: str, source_digest: str, text: str) -> None:
        if self._cache.has_valid(vendor_id, source_digest, touch=True):
            return
        self._cache.put(vendor_id, source_digest, SealedPayload.seal(text.encode("utf-8")))

    def put_bytes(self, vendor_id: str, source_digest: str, raw_utf8: bytes) -> None:
        if self._cache.has_valid(vendor_id, source_digest, touch=True):
            return
        self._cache.put(vendor_id, source_digest, SealedPayload.seal(raw_utf8))

    def get_text(self, vendor_id: str, source_digest: str) -> str | None:
        sealed = self._cache.get(vendor_id, source_digest)
        if sealed is None:
            return None
        return sealed.unseal().decode("utf-8")

    def evict(self, vendor_id: str, source_digest: str) -> bool:
        return self._cache.evict(vendor_id, source_digest)

    def clear(self) -> None:
        self._cache.clear()

    def stats(self) -> dict[str, int]:
        return self._cache.stats()

    def __len__(self) -> int:
        return len(self._cache)
