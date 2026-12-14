"""Transport-independent coordinator for source sessions, sealed evidence, and analysis caching."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import json
import threading
from typing import Any, Callable

from fwmigrate.application.errors import SourceCacheExpired


@dataclass(frozen=True, slots=True)
class SourceProvenance:
    """Non-secret collection and source metadata preserved across cache hits and restorations."""

    source_name: str | None = None
    collection_status: Any = None
    evidence_metadata: dict[str, Any] | None = None


def analysis_cache_key(
    vendor: str,
    digest: str,
    options: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Build a deterministic cache key from source identity and relevant analysis options."""
    if not options:
        return vendor, digest
    encoded = json.dumps(options, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    opt_hash = hashlib.sha256(encoded).hexdigest()[:16]
    return vendor, f"{digest}:{opt_hash}"


def extract_evidence_metadata(evidence: dict[str, Any] | None) -> dict[str, Any] | None:
    """Extract non-secret collection/snapshot metadata without retaining raw source text."""
    if not isinstance(evidence, dict):
        return None
    meta: dict[str, Any] = {}
    for key in ("format", "vendor", "source_name", "status", "parts", "warnings", "metadata", "method"):
        if key in evidence and evidence[key] is not None:
            meta[key] = evidence[key]
    return meta or None


class SourceSessionCoordinator:
    """Coordinates AnalysisCache, SealedSourceStore, and SourceSessionStore lifecycles."""

    def __init__(
        self,
        *,
        analysis_cache: Any = None,
        sealed_source_store: Any = None,
        source_session_store: Any = None,
        max_metadata_entries: int = 1024,
    ) -> None:
        self.analysis_cache = analysis_cache
        self.sealed_source_store = sealed_source_store
        self.source_session_store = source_session_store
        self._max_metadata_entries = max(1, int(max_metadata_entries))
        self._lock = threading.RLock()
        self._provenance: OrderedDict[tuple[str, str], SourceProvenance] = OrderedDict()
        self._variant_keys: dict[tuple[str, str], set[tuple[str, str]]] = {}
        self._restorations = 0
        self._reanalyses = 0
        self._generation = 0

    @property
    def has_backing_stores(self) -> bool:
        return self.analysis_cache is not None or self.sealed_source_store is not None

    def _record_provenance(
        self,
        vendor: str,
        digest: str,
        *,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> None:
        if source_name is None and collection_status is None and evidence_metadata is None:
            return
        key = (vendor, digest)
        with self._lock:
            existing = self._provenance.get(key)
            merged = SourceProvenance(
                source_name=source_name if source_name is not None else (existing.source_name if existing else None),
                collection_status=(
                    collection_status
                    if collection_status is not None
                    else (existing.collection_status if existing else None)
                ),
                evidence_metadata=(
                    evidence_metadata
                    if evidence_metadata is not None
                    else (existing.evidence_metadata if existing else None)
                ),
            )
            self._provenance[key] = merged
            self._provenance.move_to_end(key)
            while len(self._provenance) > self._max_metadata_entries:
                self._provenance.popitem(last=False)

    def get_provenance(self, vendor: str, digest: str) -> SourceProvenance | None:
        with self._lock:
            prov = self._provenance.get((vendor, digest))
            if prov is not None:
                self._provenance.move_to_end((vendor, digest))
            return prov

    def register(
        self,
        session_id: str | None,
        vendor: str,
        digest: str,
        *,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> None:
        self._record_provenance(
            vendor,
            digest,
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=evidence_metadata,
        )
        if self.source_session_store is not None and self.has_backing_stores:
            self.source_session_store.register(session_id, vendor, digest)

    def authorize(self, session_id: str | None, vendor: str, digest: str) -> bool:
        if self.source_session_store is None:
            return False
        return bool(self.source_session_store.authorize(session_id, vendor, digest))

    def store_source_bytes(
        self,
        vendor: str,
        digest: str,
        raw_utf8: bytes,
        *,
        session_id: str | None = None,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> None:
        self.register(
            session_id,
            vendor,
            digest,
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=evidence_metadata,
        )
        if self.sealed_source_store is not None:
            self.sealed_source_store.put_bytes(vendor, digest, raw_utf8)

    def store_analysis(
        self,
        vendor: str,
        digest: str,
        analysis: Any,
        raw_utf8: bytes,
        *,
        session_id: str | None = None,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
        analysis_options: dict[str, Any] | None = None,
    ) -> None:
        self.store_source_bytes(
            vendor,
            digest,
            raw_utf8,
            session_id=session_id,
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=evidence_metadata,
        )
        if self.analysis_cache is not None:
            key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
            with self._lock:
                self._variant_keys.setdefault((vendor, digest), set()).add((key_vendor, key_digest))
            self.analysis_cache.put(key_vendor, key_digest, analysis)

    def get_or_load_analysis(
        self,
        vendor: str,
        digest: str,
        loader: Callable[[], Any],
        *,
        analysis_options: dict[str, Any] | None = None,
    ) -> tuple[Any, bool]:
        """Return (analysis, cache_hit) using single-flight loading when AnalysisCache is present."""
        if self.analysis_cache is None:
            return loader(), False
        key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
        with self._lock:
            self._variant_keys.setdefault((vendor, digest), set()).add((key_vendor, key_digest))
            start_gen = self._generation
        loaded = False

        def _wrapped() -> Any:
            nonlocal loaded
            loaded = True
            return loader()

        analysis = self.analysis_cache.get_or_load(key_vendor, key_digest, _wrapped)
        if loaded:
            with self._lock:
                if self._generation == start_gen:
                    self._reanalyses += 1
        return analysis, not loaded

    def resolve_by_digest(
        self,
        session_id: str | None,
        vendor: str,
        digest: str,
        loader: Callable[[str], Any],
        *,
        analysis_options: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, SourceProvenance | None, bool, bool]:
        """Authorize session, hit analysis cache or restore from sealed source.

        Returns (analysis, restored_text, provenance, cache_hit, restored_from_sealed).
        """
        if not self.authorize(session_id, vendor, digest):
            raise SourceCacheExpired("Cached source expired; please re-send configuration.")

        provenance = self.get_provenance(vendor, digest)
        key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
        if self.analysis_cache is not None:
            cached = self.analysis_cache.get(key_vendor, key_digest)
            if cached is not None:
                return cached, None, provenance, True, False

        sealed_text = (
            self.sealed_source_store.get_text(vendor, digest)
            if self.sealed_source_store is not None
            else None
        )
        if sealed_text is None:
            raise SourceCacheExpired("Cached source expired; please re-send configuration.")

        if self.analysis_cache is not None:
            with self._lock:
                self._variant_keys.setdefault((vendor, digest), set()).add((key_vendor, key_digest))
            loaded = False

            def _restore_load() -> Any:
                nonlocal loaded
                loaded = True
                return loader(sealed_text)

            analysis = self.analysis_cache.get_or_load(key_vendor, key_digest, _restore_load)
            if loaded:
                with self._lock:
                    self._restorations += 1
            return analysis, sealed_text, provenance, not loaded, loaded

        with self._lock:
            self._restorations += 1
        return loader(sealed_text), sealed_text, provenance, False, True

    def get_source_text(self, session_id: str | None, vendor: str, digest: str) -> str | None:
        """Retrieve sealed source text only if the session is authorized."""
        if not self.authorize(session_id, vendor, digest):
            return None
        if self.sealed_source_store is None:
            return None
        return self.sealed_source_store.get_text(vendor, digest)

    def evict(self, vendor: str, digest: str) -> None:
        with self._lock:
            self._provenance.pop((vendor, digest), None)
            variants = self._variant_keys.pop((vendor, digest), set())
        if self.analysis_cache is not None:
            self.analysis_cache.evict(vendor, digest)
            for key_vendor, key_digest in variants:
                self.analysis_cache.evict(key_vendor, key_digest)
        if self.sealed_source_store is not None:
            self.sealed_source_store.evict(vendor, digest)

    def reset_session(self, session_id: str | None) -> None:
        """Revoke one session's access and evict any orphaned cached analyses/sources."""
        if not session_id or self.source_session_store is None:
            return
        orphaned = self.source_session_store.clear_session(session_id)
        for vendor, digest in orphaned:
            self.evict(vendor, digest)

    def clear_all(self) -> None:
        with self._lock:
            self._generation += 1
            self._provenance.clear()
            self._variant_keys.clear()
            self._restorations = 0
            self._reanalyses = 0
        if self.analysis_cache is not None:
            self.analysis_cache.clear()
        if self.sealed_source_store is not None:
            self.sealed_source_store.clear()
        if self.source_session_store is not None:
            self.source_session_store.clear()

    def stats(self) -> dict[str, int]:
        analysis_stats = self.analysis_cache.stats() if self.analysis_cache is not None else {}
        source_stats = self.sealed_source_store.stats() if self.sealed_source_store is not None else {}
        session_stats = self.source_session_store.stats() if self.source_session_store is not None else {}
        with self._lock:
            restorations = self._restorations
            reanalyses = self._reanalyses
        return {
            "hits": analysis_stats.get("hits", 0),
            "misses": analysis_stats.get("misses", 0),
            "loads": analysis_stats.get("loads", 0),
            "restorations": restorations,
            "reanalyses": reanalyses,
            "evictions": analysis_stats.get("evictions", 0),
            "load_errors": analysis_stats.get("load_errors", 0),
            "singleflight_waits": analysis_stats.get("singleflight_waits", 0),
            "session_rejections": session_stats.get("rejections", 0),
            "analysis_entries": analysis_stats.get("entries", 0),
            "analysis_estimated_bytes": analysis_stats.get("estimated_bytes", 0),
            "source_entries": source_stats.get("entries", 0),
            "source_estimated_bytes": source_stats.get("estimated_bytes", 0),
            "session_entries": session_stats.get("entries", 0),
        }
