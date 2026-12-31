"""Transport-independent coordinator for source sessions, sealed evidence, and analysis caching."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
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
    evidence_id: str | None = None


def _normalize_collection_status(status: Any) -> str | None:
    if status is None:
        return None
    value = getattr(status, "value", status)
    return str(value)


def compute_evidence_identity(
    *,
    source_name: str | None = None,
    collection_status: Any = None,
    evidence_metadata: dict[str, Any] | None = None,
) -> str:
    """Build a deterministic identity for one source/collection evidence submission."""
    payload = {
        "source_name": source_name,
        "collection_status": _normalize_collection_status(collection_status),
        "evidence_metadata": evidence_metadata,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24]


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
    for key in (
        "format",
        "vendor",
        "vendor_id",
        "source_name",
        "status",
        "parts",
        "warnings",
        "metadata",
        "method",
        "collection_method",
    ):
        if key in evidence and evidence[key] is not None:
            meta[key] = deepcopy(evidence[key])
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
        max_variants_per_source: int = 64,
    ) -> None:
        self.analysis_cache = analysis_cache
        self.sealed_source_store = sealed_source_store
        self.source_session_store = source_session_store
        self._max_metadata_entries = max(1, int(max_metadata_entries))
        self._max_variants_per_source = max(1, int(max_variants_per_source))
        self._lock = threading.RLock()
        self._provenance: OrderedDict[tuple[str, str, str, str], SourceProvenance] = OrderedDict()
        self._session_evidence_order: dict[tuple[str, str, str], OrderedDict[str, None]] = {}
        self._variant_keys: OrderedDict[tuple[str, str], OrderedDict[tuple[str, str], None]] = OrderedDict()
        self._session_generations: OrderedDict[str, int] = OrderedDict()
        self._restorations = 0
        self._reanalyses = 0
        self._generation = 0

    @property
    def has_backing_stores(self) -> bool:
        return self.analysis_cache is not None or self.sealed_source_store is not None

    def _session_generation_locked(self, session_id: str | None) -> int:
        if not session_id:
            return 0
        return self._session_generations.get(session_id, 0)

    def _bump_session_generation_locked(self, session_id: str) -> None:
        self._session_generations[session_id] = self._session_generations.get(session_id, 0) + 1
        self._session_generations.move_to_end(session_id)
        max_tracked = self._max_metadata_entries * 2
        while len(self._session_generations) > max_tracked:
            self._session_generations.popitem(last=False)

    def _track_variant_key_locked(self, vendor: str, digest: str, key_vendor: str, key_digest: str) -> None:
        base_key = (vendor, digest)
        variants = self._variant_keys.get(base_key)
        if variants is None:
            variants = OrderedDict()
            self._variant_keys[base_key] = variants
        self._variant_keys.move_to_end(base_key)
        variants[(key_vendor, key_digest)] = None
        variants.move_to_end((key_vendor, key_digest))
        while len(variants) > self._max_variants_per_source:
            variants.popitem(last=False)
        while len(self._variant_keys) > self._max_metadata_entries:
            self._variant_keys.popitem(last=False)

    def _drop_session_source_provenance_locked(self, session_id: str, vendor: str, digest: str) -> None:
        order = self._session_evidence_order.pop((session_id, vendor, digest), None)
        if not order:
            return
        for eid in order:
            self._provenance.pop((session_id, vendor, digest, eid), None)

    def _clone_provenance(self, prov: SourceProvenance) -> SourceProvenance:
        return SourceProvenance(
            source_name=prov.source_name,
            collection_status=prov.collection_status,
            evidence_metadata=deepcopy(prov.evidence_metadata) if prov.evidence_metadata is not None else None,
            evidence_id=prov.evidence_id,
        )

    def _has_active_session_authorization(self, session_id: str | None, vendor: str, digest: str) -> bool:
        if not session_id:
            return False
        if self.source_session_store is None or not self.has_backing_stores:
            return True
        if hasattr(self.source_session_store, "is_authorized"):
            return bool(self.source_session_store.is_authorized(session_id, vendor, digest))
        return bool(self.source_session_store.is_owned_by_any(vendor, digest))

    def _revoke_evicted_sessions(self, evicted_scopes: list[tuple[str, str, str]]) -> None:
        if not evicted_scopes or self.source_session_store is None:
            return
        with self._lock:
            for ev_sid, ev_vendor, ev_digest in evicted_scopes:
                if self._session_evidence_order.get((ev_sid, ev_vendor, ev_digest)):
                    continue
                if hasattr(self.source_session_store, "revoke"):
                    self.source_session_store.revoke(ev_sid, ev_vendor, ev_digest)
                self._evict_if_orphaned_locked(ev_vendor, ev_digest)

    def _record_provenance(
        self,
        vendor: str,
        digest: str,
        *,
        session_id: str | None = None,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
        evidence_id: str | None = None,
    ) -> SourceProvenance | None:
        if not session_id:
            return None
        if (
            source_name is None
            and collection_status is None
            and evidence_metadata is None
            and evidence_id is None
        ):
            return None
        meta_copy = deepcopy(evidence_metadata) if evidence_metadata is not None else None
        eid = evidence_id or compute_evidence_identity(
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=meta_copy,
        )
        entry = SourceProvenance(
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=meta_copy,
            evidence_id=eid,
        )
        key = (session_id, vendor, digest, eid)
        scope = (session_id, vendor, digest)
        evicted_scopes: list[tuple[str, str, str]] = []
        with self._lock:
            self._provenance[key] = entry
            self._provenance.move_to_end(key)
            order = self._session_evidence_order.setdefault(scope, OrderedDict())
            order[eid] = None
            order.move_to_end(eid)
            while len(self._provenance) > self._max_metadata_entries:
                ev_key, _ = self._provenance.popitem(last=False)
                ev_sid, ev_vendor, ev_digest, ev_eid = ev_key
                ev_scope = (ev_sid, ev_vendor, ev_digest)
                ev_order = self._session_evidence_order.get(ev_scope)
                if ev_order is not None:
                    ev_order.pop(ev_eid, None)
                    if not ev_order:
                        self._session_evidence_order.pop(ev_scope, None)
                        evicted_scopes.append(ev_scope)
        self._revoke_evicted_sessions(evicted_scopes)
        return self._clone_provenance(entry)

    def get_provenance(
        self,
        vendor: str,
        digest: str,
        *,
        session_id: str | None = None,
        evidence_id: str | None = None,
    ) -> SourceProvenance | None:
        if not session_id:
            return None
        if not self._has_active_session_authorization(session_id, vendor, digest):
            with self._lock:
                self._drop_session_source_provenance_locked(session_id, vendor, digest)
            return None
        scope = (session_id, vendor, digest)
        with self._lock:
            if evidence_id is not None:
                key = (session_id, vendor, digest, evidence_id)
                prov = self._provenance.get(key)
                if prov is None:
                    return None
                self._provenance.move_to_end(key)
                order = self._session_evidence_order.get(scope)
                if order is not None and evidence_id in order:
                    order.move_to_end(evidence_id)
                return self._clone_provenance(prov)
            order = self._session_evidence_order.get(scope)
            if not order:
                return None
            latest_eid = next(reversed(order))
            key = (session_id, vendor, digest, latest_eid)
            prov = self._provenance.get(key)
            if prov is None:
                order.pop(latest_eid, None)
                if not order:
                    self._session_evidence_order.pop(scope, None)
                return None
            self._provenance.move_to_end(key)
            return self._clone_provenance(prov)

    def register(
        self,
        session_id: str | None,
        vendor: str,
        digest: str,
        *,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
        evidence_id: str | None = None,
    ) -> SourceProvenance | None:
        with self._lock:
            if self.source_session_store is not None and self.has_backing_stores:
                if session_id and hasattr(self.source_session_store, "is_authorized"):
                    if not self.source_session_store.is_authorized(session_id, vendor, digest):
                        self._drop_session_source_provenance_locked(session_id, vendor, digest)
                self.source_session_store.register(session_id, vendor, digest)
            return self._record_provenance(
                vendor,
                digest,
                session_id=session_id,
                source_name=source_name,
                collection_status=collection_status,
                evidence_metadata=evidence_metadata,
                evidence_id=evidence_id,
            )

    def authorize(self, session_id: str | None, vendor: str, digest: str) -> bool:
        with self._lock:
            if self.source_session_store is None:
                return False
            authorized = bool(self.source_session_store.authorize(session_id, vendor, digest))
            if not authorized and session_id:
                self._drop_session_source_provenance_locked(session_id, vendor, digest)
            return authorized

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
        evidence_id: str | None = None,
    ) -> SourceProvenance | None:
        with self._lock:
            start_gen = self._generation
            start_sess_gen = self._session_generation_locked(session_id)
            provenance = self.register(
                session_id,
                vendor,
                digest,
                source_name=source_name,
                collection_status=collection_status,
                evidence_metadata=evidence_metadata,
                evidence_id=evidence_id,
            )
        if self.sealed_source_store is not None:
            with self._lock:
                if self._generation != start_gen or (
                    session_id and self._session_generation_locked(session_id) != start_sess_gen
                ):
                    return provenance
            self.sealed_source_store.put_bytes(vendor, digest, raw_utf8)
            with self._lock:
                changed = self._generation != start_gen or (
                    bool(session_id) and self._session_generation_locked(session_id) != start_sess_gen
                )
                if changed:
                    self._evict_if_orphaned_locked(vendor, digest)
        return provenance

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
        evidence_id: str | None = None,
        analysis_options: dict[str, Any] | None = None,
    ) -> SourceProvenance | None:
        with self._lock:
            start_gen = self._generation
            start_sess_gen = self._session_generation_locked(session_id)
        provenance = self.store_source_bytes(
            vendor,
            digest,
            raw_utf8,
            session_id=session_id,
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=evidence_metadata,
            evidence_id=evidence_id,
        )
        if self.analysis_cache is not None:
            key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
            with self._lock:
                if self._generation != start_gen or (
                    session_id and self._session_generation_locked(session_id) != start_sess_gen
                ):
                    return provenance
                self._track_variant_key_locked(vendor, digest, key_vendor, key_digest)
            self.analysis_cache.put(key_vendor, key_digest, analysis)
            with self._lock:
                changed = self._generation != start_gen or (
                    bool(session_id) and self._session_generation_locked(session_id) != start_sess_gen
                )
                if changed:
                    self._evict_if_orphaned_locked(vendor, digest)
        return provenance

    def get_or_load_analysis(
        self,
        vendor: str,
        digest: str,
        loader: Callable[[], Any],
        *,
        session_id: str | None = None,
        analysis_options: dict[str, Any] | None = None,
    ) -> tuple[Any, bool]:
        """Return (analysis, cache_hit) using single-flight loading when AnalysisCache is present."""
        if self.analysis_cache is None:
            return loader(), False
        key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
        with self._lock:
            start_gen = self._generation
            start_sess_gen = self._session_generation_locked(session_id)
            authorized = not (
                session_id is not None
                and self.source_session_store is not None
                and self.has_backing_stores
                and not self._has_active_session_authorization(session_id, vendor, digest)
            )
            if authorized:
                self._track_variant_key_locked(vendor, digest, key_vendor, key_digest)
        if not authorized:
            return loader(), False
        loaded = False

        def _wrapped() -> Any:
            nonlocal loaded
            loaded = True
            return loader()

        analysis = self.analysis_cache.get_or_load(key_vendor, key_digest, _wrapped)
        with self._lock:
            changed = self._generation != start_gen or (
                bool(session_id) and self._session_generation_locked(session_id) != start_sess_gen
            )
            if changed:
                self._evict_if_orphaned_locked(vendor, digest)
            elif loaded:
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
        evidence_id: str | None = None,
    ) -> tuple[Any, str | None, SourceProvenance | None, bool, bool]:
        """Authorize session, hit analysis cache or restore from sealed source.

        Returns (analysis, restored_text, provenance, cache_hit, restored_from_sealed).
        """
        with self._lock:
            start_gen = self._generation
            start_sess_gen = self._session_generation_locked(session_id)
        if not self.authorize(session_id, vendor, digest):
            raise SourceCacheExpired("Cached source expired; please re-send configuration.")

        provenance = self.get_provenance(vendor, digest, session_id=session_id, evidence_id=evidence_id)
        if evidence_id is not None and provenance is None:
            raise SourceCacheExpired("Cached source evidence expired; please re-send configuration.")

        key_vendor, key_digest = analysis_cache_key(vendor, digest, analysis_options)
        if self.analysis_cache is not None:
            cached = self.analysis_cache.get(key_vendor, key_digest)
            if cached is not None:
                with self._lock:
                    if (self._generation != start_gen
                            or self._session_generation_locked(session_id) != start_sess_gen
                            or not self._has_active_session_authorization(session_id, vendor, digest)):
                        raise SourceCacheExpired("Cached source expired; please re-send configuration.")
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
                if (self._generation != start_gen or self._session_generation_locked(session_id) != start_sess_gen
                        or not self._has_active_session_authorization(session_id, vendor, digest)):
                    raise SourceCacheExpired("Cached source expired; please re-send configuration.")
                self._track_variant_key_locked(vendor, digest, key_vendor, key_digest)
            loaded = False

            def _restore_load() -> Any:
                nonlocal loaded
                loaded = True
                return loader(sealed_text)

            analysis = self.analysis_cache.get_or_load(key_vendor, key_digest, _restore_load)
            with self._lock:
                changed = self._generation != start_gen or (
                    bool(session_id) and self._session_generation_locked(session_id) != start_sess_gen
                )
                if changed or not self._has_active_session_authorization(session_id, vendor, digest):
                    self._evict_if_orphaned_locked(vendor, digest)
                    raise SourceCacheExpired("Cached source expired; please re-send configuration.")
                if loaded:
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
            matching_scopes = [
                scope for scope in self._session_evidence_order if scope[1] == vendor and scope[2] == digest
            ]
            for scope in matching_scopes:
                self._drop_session_source_provenance_locked(*scope)
            variants = self._variant_keys.pop((vendor, digest), None)
            variant_list = list(variants.keys()) if variants is not None else []
            if self.analysis_cache is not None:
                self.analysis_cache.evict(vendor, digest)
                for key_vendor, key_digest in variant_list:
                    self.analysis_cache.evict(key_vendor, key_digest)
            if self.sealed_source_store is not None:
                self.sealed_source_store.evict(vendor, digest)

    def _evict_if_orphaned_locked(self, vendor: str, digest: str) -> None:
        if self.source_session_store is None or not self.source_session_store.is_owned_by_any(vendor, digest):
            self.evict(vendor, digest)

    def touch_session(self, session_id: str | None) -> int:
        """Refresh live authorized sources and their backing cache entries for session_id."""
        if not session_id or self.source_session_store is None:
            return 0
        if not hasattr(self.source_session_store, "touch_session"):
            return 0
        refreshed = self.source_session_store.touch_session(session_id)
        if not refreshed:
            return 0
        with self._lock:
            for vendor, digest in refreshed:
                if self.sealed_source_store is not None and hasattr(self.sealed_source_store, "has_valid"):
                    self.sealed_source_store.has_valid(vendor, digest, touch=True)
                if self.analysis_cache is not None and hasattr(self.analysis_cache, "has_valid"):
                    self.analysis_cache.has_valid(vendor, digest, touch=True)
                    variants = self._variant_keys.get((vendor, digest))
                    if variants:
                        for kv, kd in list(variants.keys()):
                            self.analysis_cache.has_valid(kv, kd, touch=True)
        return len(refreshed)

    def prune_expired(self) -> None:
        """Prune expired authorizations without touching active live entries."""
        if self.source_session_store is not None and hasattr(self.source_session_store, "stats"):
            self.source_session_store.stats()

    def reset_session(self, session_id: str | None) -> None:
        """Revoke one session's access and evict any orphaned cached analyses/sources."""
        if not session_id:
            return
        with self._lock:
            self._bump_session_generation_locked(session_id)
            matching_scopes = [scope for scope in self._session_evidence_order if scope[0] == session_id]
            for scope in matching_scopes:
                self._drop_session_source_provenance_locked(*scope)
            if self.source_session_store is not None:
                for vendor, digest in self.source_session_store.clear_session(session_id):
                    self._evict_if_orphaned_locked(vendor, digest)

    def clear_all(self) -> None:
        with self._lock:
            self._generation += 1
            self._provenance.clear()
            self._session_evidence_order.clear()
            self._variant_keys.clear()
            self._session_generations.clear()
            self._restorations = 0
            self._reanalyses = 0
            if self.analysis_cache is not None:
                self.analysis_cache.clear()
            if self.sealed_source_store is not None:
                self.sealed_source_store.clear()
            if self.source_session_store is not None:
                self.source_session_store.clear()

    def stats(self) -> dict[str, int | float]:
        analysis_stats = self.analysis_cache.stats() if self.analysis_cache is not None else {}
        source_stats = self.sealed_source_store.stats() if self.sealed_source_store is not None else {}
        session_stats = self.source_session_store.stats() if self.source_session_store is not None else {}
        with self._lock:
            restorations = self._restorations
            reanalyses = self._reanalyses
            provenance_entries = len(self._provenance)
            variant_sources = len(self._variant_keys)
        return {
            "hits": analysis_stats.get("hits", 0),
            "misses": analysis_stats.get("misses", 0),
            "cache_hits": analysis_stats.get("cache_hits", analysis_stats.get("hits", 0)),
            "cache_misses": analysis_stats.get("cache_misses", analysis_stats.get("misses", 0)),
            "loads": analysis_stats.get("loads", 0),
            "restorations": restorations,
            "reanalyses": reanalyses,
            "evictions": analysis_stats.get("evictions", 0),
            "load_errors": analysis_stats.get("load_errors", 0),
            "singleflight_waits": analysis_stats.get("singleflight_waits", 0),
            "rejected_by_byte_limit": analysis_stats.get("rejected_by_byte_limit", 0),
            "rejected_by_traversal_limit": analysis_stats.get("rejected_by_traversal_limit", 0),
            "estimation_time_ms": analysis_stats.get("estimation_time_ms", 0.0),
            "objects_visited": analysis_stats.get("objects_visited", 0),
            "derived_cache_hits": analysis_stats.get("derived_cache_hits", 0),
            "derived_cache_bytes": analysis_stats.get("derived_cache_bytes", 0),
            "core_cache_bytes": analysis_stats.get("core_cache_bytes", 0),
            "derived_evictions": analysis_stats.get("derived_evictions", 0),
            "derived_admission_skips": analysis_stats.get("derived_admission_skips", 0),
            "session_rejections": session_stats.get("rejections", 0),
            "analysis_entries": analysis_stats.get("entries", 0),
            "analysis_estimated_bytes": analysis_stats.get("estimated_bytes", 0),
            "source_entries": source_stats.get("entries", 0),
            "source_estimated_bytes": source_stats.get("estimated_bytes", 0),
            "session_entries": session_stats.get("entries", 0),
            "provenance_entries": provenance_entries,
            "variant_sources": variant_sources,
        }
