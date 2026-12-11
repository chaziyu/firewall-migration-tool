"""Source analysis service independent of Flask request and application contexts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from time import perf_counter

from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import FORMAT, MAX_BYTES, make_snapshot, parse_snapshot, sanitize_source
from fwmigrate.source_reporting import source_reporters

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class SourceCacheExpiredError(ValueError):
    """Raised when a requested source digest is no longer available in memory."""


class SourceSizeError(ValueError):
    """Source evidence exceeds its configured size limit."""


@dataclass(frozen=True)
class RequestSource:
    source_vendor: str
    source_digest: str
    analysis: object
    source_name: str | None = None
    collection_status: CollectionStatus | None = None
    evidence: dict | None = None


def compute_source_digest(text: str, vendor: str, *, collection_snapshot: bool = False) -> str:
    return compute_source_digest_bytes(text.encode("utf-8"), vendor, collection_snapshot=collection_snapshot)


def compute_source_digest_bytes(raw_utf8: bytes, vendor: str, *, collection_snapshot: bool = False) -> str:
    hasher = hashlib.sha256(raw_utf8)
    hasher.update(b"\0")
    hasher.update(vendor.encode("utf-8"))
    if collection_snapshot and vendor == "cisco_asa":
        hasher.update(b"\0collection-snapshot-v1")
    return hasher.hexdigest()


def require_complete_collection(entry: RequestSource) -> None:
    status = getattr(entry, "collection_status", None)
    if status is not None and status != CollectionStatus.SUCCESS:
        raise ValueError("Migration requires a complete live collection; this source is PARTIAL or FAILED.")
    evidence = getattr(entry, "evidence", None)
    if isinstance(evidence, dict) and evidence.get("format") == FORMAT and any(
        not part.get("complete") or part.get("status") not in {"SUCCESS", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "EMPTY"}
        for part in evidence.get("parts", ())
    ):
        raise ValueError("Migration requires a complete live collection; one or more collection parts are incomplete.")


class SourceApplicationService:
    """Analyze sanitized source text and manage its injected in-memory caches."""

    def __init__(self, analysis_cache=None, sealed_source_store=None, reporter_registry=source_reporters) -> None:
        self._analysis_cache = analysis_cache
        self._sealed_source_store = sealed_source_store
        self._reporters = reporter_registry

    def _analyze(self, vendor: str, text: str, metrics=None):
        started = perf_counter()
        try:
            options = {"metrics": metrics} if metrics is not None else {}
            return self._reporters.get(vendor).analyze_source(text, **options)
        finally:
            if metrics is not None:
                metrics.add("source analysis", (perf_counter() - started) * 1000)

    def cache(
        self,
        vendor: str,
        digest: str,
        analysis: object,
        text: str,
        *,
        collection_status: CollectionStatus | None = None,
        evidence: dict | None = None,
    ) -> None:
        if vendor == "cisco_asa":
            return
        if self._analysis_cache is not None:
            self._analysis_cache.put(vendor, digest, analysis)
        if self._sealed_source_store is not None:
            self._sealed_source_store.put_bytes(vendor, digest, text.encode("utf-8"))
            metadata = self._source_metadata(collection_status, evidence)
            if metadata is not None:
                self._sealed_source_store.put_metadata(vendor, digest, metadata)

    def analyze_text(
        self,
        vendor: str,
        text: str,
        *,
        source_name: str | None = None,
        collection_status: CollectionStatus | None = None,
        evidence: dict | None = None,
        collection_snapshot: bool = False,
        metrics=None,
        use_cache: bool = False,
    ) -> RequestSource:
        raw = text.encode("utf-8")
        digest = compute_source_digest_bytes(raw, vendor, collection_snapshot=collection_snapshot)
        if metrics is not None:
            metrics.set_metadata("input_bytes", len(raw))
        cache = self._analysis_cache if use_cache and not collection_snapshot else None
        sealed_store = self._sealed_source_store if use_cache and not collection_snapshot else None
        if sealed_store is not None:
            sealed_store.put_bytes(vendor, digest, raw)
        if cache is None:
            analysis = self._analyze(vendor, text, metrics)
        else:
            loaded = False

            def load_analysis():
                nonlocal loaded
                loaded = True
                return self._analyze(vendor, text, metrics)

            analysis = cache.get_or_load(vendor, digest, load_analysis)
            if metrics is not None:
                metrics.set_metadata("cache_hit", not loaded)
        metadata = self._source_metadata(collection_status, evidence)
        if metadata is not None and sealed_store is not None:
            sealed_store.put_metadata(vendor, digest, metadata)
        return RequestSource(vendor, digest, analysis, source_name, collection_status, evidence)

    def analyze_evidence(
        self,
        vendor: str,
        evidence: dict | str,
        *,
        max_bytes: int = MAX_BYTES,
        metrics=None,
        use_cache: bool = False,
    ) -> RequestSource:
        """Resolve vendor-native evidence or a portable collection snapshot without Flask."""
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except json.JSONDecodeError as exc:
                raise ValueError("Invalid source evidence") from exc
        if not isinstance(evidence, dict):
            raise ValueError("Source evidence must be an object")

        if evidence.get("format"):
            raw_snapshot = json.dumps(evidence).encode("utf-8")
            if len(raw_snapshot) > MAX_BYTES:
                raise SourceSizeError("Snapshot exceeds the size limit")
            collected = self._timed(
                metrics, "snapshot validation and sanitization", lambda: parse_snapshot(raw_snapshot)
            )
            if collected.vendor_id != vendor:
                raise ValueError("Snapshot vendor does not match the requested vendor")
            return self.analyze_text(
                vendor,
                collected.source_text,
                source_name=collected.source_name,
                collection_status=collected.status,
                evidence=make_snapshot(collected),
                collection_snapshot=vendor == "cisco_asa",
                metrics=metrics,
                use_cache=use_cache,
            )

        if evidence.get("vendor") != vendor or not isinstance(evidence.get("source_text"), str):
            raise ValueError("Vendor-native source evidence is required")
        source_name = evidence.get("source_name")
        if source_name is not None and (not isinstance(source_name, str) or len(source_name) > 255):
            raise ValueError("Source name must be a string of at most 255 characters")
        source_text = evidence["source_text"]
        if len(source_text.encode("utf-8")) > max_bytes:
            raise SourceSizeError("Source configuration exceeds the size limit.")
        sanitized = self._timed(metrics, "source sanitization", lambda: sanitize_source(vendor, source_text))
        canonical_evidence = {"vendor": vendor, "source_text": sanitized, "source_name": source_name}
        return self.analyze_text(
            vendor,
            sanitized,
            source_name=source_name,
            evidence=canonical_evidence,
            metrics=metrics,
            use_cache=use_cache,
        )

    def analyze_reference(
        self,
        vendor: str,
        digest: str,
        *,
        source_name: str | None = None,
        metrics=None,
    ) -> RequestSource:
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest.strip()):
            raise ValueError("Invalid source digest")
        if source_name is not None and (not isinstance(source_name, str) or len(source_name) > 255):
            raise ValueError("Source name must be a string of at most 255 characters")
        return self.analyze_digest(vendor, digest.strip(), source_name=source_name, metrics=metrics)

    def source_evidence(self, vendor: str, digest: str, *, source_name: str | None = None) -> dict:
        """Resolve a source reference to bounded, in-memory evidence for tools that need text."""
        entry = self.analyze_reference(vendor, digest, source_name=source_name)
        evidence = entry.evidence if isinstance(entry.evidence, dict) else {}
        text = evidence.get("source_text")
        if not isinstance(text, str):
            text = self._sealed_source_store.get_text(vendor, digest) if self._sealed_source_store is not None else None
        if not isinstance(text, str):
            raise SourceCacheExpiredError("Cached source expired; please re-send configuration.")
        return {**evidence, "vendor": vendor, "source_text": text,
                "source_name": source_name or entry.source_name}

    @staticmethod
    def _timed(metrics, stage, operation):
        if metrics is None:
            return operation()
        started = perf_counter()
        try:
            return operation()
        finally:
            metrics.add(stage, (perf_counter() - started) * 1000)

    def analyze_digest(self, vendor: str, digest: str, *, source_name: str | None = None, metrics=None) -> RequestSource:
        metadata = self._sealed_source_store.get_metadata(vendor, digest) if self._sealed_source_store is not None else None
        analysis = self._analysis_cache.get(vendor, digest) if self._analysis_cache is not None else None
        if analysis is not None:
            if metrics is not None:
                metrics.set_metadata("cache_hit", True)
            evidence = self._metadata_evidence(vendor, digest, source_name, metadata)
            return RequestSource(
                vendor,
                digest,
                analysis,
                source_name or (metadata or {}).get("source_name"),
                (metadata or {}).get("collection_status"),
                evidence,
            )
        if metrics is not None:
            metrics.set_metadata("cache_hit", False)
        text = self._sealed_source_store.get_text(vendor, digest) if self._sealed_source_store is not None else None
        if text is None:
            raise SourceCacheExpiredError("Cached source expired; please re-send configuration.")
        analysis = self._analyze(vendor, text, metrics)
        if self._analysis_cache is not None:
            self._analysis_cache.put(vendor, digest, analysis)
        evidence = self._metadata_evidence(vendor, digest, source_name, metadata, source_text=text)
        if evidence is None:
            evidence = {"vendor": vendor, "source_text": text, "source_name": source_name}
        return RequestSource(
            vendor,
            digest,
            analysis,
            source_name or (metadata or {}).get("source_name"),
            (metadata or {}).get("collection_status"),
            evidence,
        )

    @staticmethod
    def _source_metadata(collection_status, evidence):
        if collection_status is None and not (isinstance(evidence, dict) and evidence.get("format") == FORMAT):
            return None
        result = {"collection_status": collection_status}
        if isinstance(evidence, dict) and evidence.get("format") == FORMAT:
            result["source_name"] = evidence.get("source_name")
            result["evidence"] = {
                "format": FORMAT,
                "parts": evidence.get("parts", []),
                "source_name": evidence.get("source_name"),
            }
        return result

    def _metadata_evidence(self, vendor, digest, source_name, metadata, *, source_text=None):
        if not metadata:
            return None
        evidence = metadata.get("evidence")
        if not isinstance(evidence, dict):
            return None
        text = source_text
        if text is None and self._sealed_source_store is not None:
            text = self._sealed_source_store.get_text(vendor, digest)
        return {
            **evidence,
            "vendor": vendor,
            "source_text": text,
            "source_name": source_name or metadata.get("source_name"),
        }

    def clear(self) -> None:
        if self._analysis_cache is not None:
            self._analysis_cache.clear()
        if self._sealed_source_store is not None:
            self._sealed_source_store.clear()
