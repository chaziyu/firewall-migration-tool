"""Transport-independent source intake, decoding, sanitization, and cache lookup."""

from __future__ import annotations

import hashlib
import json
import os
import re
from time import perf_counter
from typing import Any

from fwmigrate.application.contracts import AnalysisResult, SourceInput
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import (
    SourceDecodeError,
    SourceLimitError,
    ValidationError,
)
from fwmigrate.application.source.detection import (
    AUTO_DETECT_ERROR_MSG,  # noqa: F401
    VendorAutoDetectError,  # noqa: F401
    detect_source_vendor,  # noqa: F401
)
from fwmigrate.application.source.session import (
    SourceSessionCoordinator,
    analysis_cache_key,
    compute_evidence_identity,
    extract_evidence_metadata,
)
from fwmigrate.collection.snapshot import (
    FORMAT,
    MAX_BYTES,
    make_snapshot,
    parse_snapshot_data,
    sanitize_source,
    validate_snapshot_size,
)

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _timed(metrics: Any, stage: str, operation: Any) -> Any:
    if metrics is None:
        return operation()
    started = perf_counter()
    try:
        return operation()
    finally:
        metrics.add(stage, (perf_counter() - started) * 1000)


def decode_configuration(raw: bytes) -> str:
    """Decode uploaded UTF-8 configuration bytes losslessly."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceDecodeError(
            "Configuration file is not valid UTF-8 near byte offset "
            f"{exc.start}. Extraction was stopped to avoid silent configuration loss."
        ) from exc


def compute_source_digest(text: str, vendor: str, *, collection_snapshot: bool = False) -> str:
    return compute_source_digest_bytes(text.encode("utf-8"), vendor, collection_snapshot=collection_snapshot)


def compute_source_digest_bytes(raw_utf8: bytes, vendor: str, *, collection_snapshot: bool = False) -> str:
    hasher = hashlib.sha256()
    hasher.update(raw_utf8)
    hasher.update(b"\0")
    hasher.update(vendor.encode("utf-8"))
    if collection_snapshot and vendor == "cisco_asa":
        hasher.update(b"\0collection-snapshot-v1")
    return hasher.hexdigest()


class SourceIntakeService:
    """Transport-independent source intake, sanitization, caching, and analysis."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps
        self._coordinator = deps.session_coordinator or SourceSessionCoordinator(
            analysis_cache=deps.analysis_cache,
            sealed_source_store=deps.sealed_source_store,
            source_session_store=deps.source_session_store,
        )

    def _limit(self, source_input: SourceInput) -> int:
        if source_input.max_bytes is not None:
            return int(source_input.max_bytes)
        return int(self.deps.max_source_bytes or MAX_BYTES)

    def _ensure_source_size(self, text: str, limit: int) -> str:
        if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
            raise SourceLimitError("Source configuration exceeds the size limit.")
        return text

    def resolve_source_text(self, entry: AnalysisResult, *, session_id: str | None = None) -> str | None:
        evidence = getattr(entry, "evidence", None)
        if isinstance(evidence, dict) and isinstance(evidence.get("source_text"), str):
            return evidence["source_text"]
        return self._coordinator.get_source_text(session_id, entry.source_vendor, entry.source_digest)

    def cache_source_analysis(
        self,
        vendor: str,
        digest: str,
        analysis: Any,
        text: str,
        *,
        session_id: str | None = None,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> None:
        if vendor == "cisco_asa":
            return
        self._coordinator.store_analysis(
            vendor,
            digest,
            analysis,
            text.encode("utf-8"),
            session_id=session_id,
            source_name=source_name,
            collection_status=collection_status,
            evidence_metadata=evidence_metadata,
        )

    def _invoke_reporter(self, vendor: str, payload: Any, *, metrics: Any = None) -> Any:
        reporter = self.deps.source_reporters.get(vendor)
        loader_fn = getattr(reporter, "_load", None)
        if metrics is not None and callable(loader_fn) and getattr(reporter, "_reporter", None) is None:
            _timed(metrics, "module_import", loader_fn)
        options = {"metrics": metrics} if metrics is not None else {}
        return _timed(
            metrics,
            "source analysis",
            lambda: reporter.analyze_source(payload, **options),
        )

    def _estimation_time_ms(self) -> float:
        cache = self._coordinator.analysis_cache
        return float(cache.stats()["estimation_time_ms"]) if cache is not None else 0.0

    def _record_cache_estimation(
        self,
        metrics: Any,
        est_before: float,
        cache_hit: bool,
        *,
        skip_zero: bool = False,
    ) -> None:
        if metrics is None:
            return
        if self._coordinator.analysis_cache is not None:
            est_delta = max(0.0, self._estimation_time_ms() - est_before)
            if not skip_zero or est_delta > 0:
                metrics.add("cache_estimation", est_delta)
        metrics.set_metadata("cache_hit", cache_hit)

    def analyze_text(
        self,
        vendor: str,
        text: str,
        *,
        digest: str | None = None,
        session_id: str | None = None,
        source_name: str | None = None,
        collection_status: Any = None,
        evidence: dict[str, Any] | None = None,
        use_cache: bool = True,
        collection_snapshot: bool = False,
        parsed_source: Any = None,
        metrics: Any = None,
    ) -> AnalysisResult:
        """Analyze validated/sanitized source text through the shared coordinator and cache."""
        text_bytes = text.encode("utf-8")
        if digest is None:
            digest = compute_source_digest_bytes(
                text_bytes,
                vendor,
                collection_snapshot=collection_snapshot,
            )
        if metrics is not None:
            metrics.set_metadata("input_bytes", len(text_bytes))
        asa_snapshot = collection_snapshot and vendor == "cisco_asa"
        if collection_snapshot and (evidence is None or collection_status is None):
            raise ValidationError("Collection snapshot requires collection status and evidence metadata.")
        evidence_meta = extract_evidence_metadata(evidence)
        can_cache = bool(use_cache and not asa_snapshot)
        evidence_id: str | None = None
        payload = parsed_source if parsed_source is not None else text
        if can_cache:
            prov = self._coordinator.store_source_bytes(
                vendor,
                digest,
                text_bytes,
                session_id=session_id,
                source_name=source_name,
                collection_status=collection_status,
                evidence_metadata=evidence_meta,
            )
            del text_bytes
            evidence_id = (
                prov.evidence_id
                if prov is not None
                else compute_evidence_identity(
                    source_name=source_name,
                    collection_status=collection_status,
                    evidence_metadata=evidence_meta,
                )
            )
            est_before = self._estimation_time_ms() if metrics is not None else 0.0
            analysis, cache_hit = self._coordinator.get_or_load_analysis(
                vendor,
                digest,
                lambda: self._invoke_reporter(vendor, payload, metrics=metrics),
                session_id=session_id,
            )
            self._record_cache_estimation(metrics, est_before, cache_hit)
        else:
            del text_bytes
            if source_name is not None or collection_status is not None or evidence_meta is not None:
                evidence_id = compute_evidence_identity(
                    source_name=source_name,
                    collection_status=collection_status,
                    evidence_metadata=evidence_meta,
                )
            analysis = self._invoke_reporter(vendor, payload, metrics=metrics)
            cache_hit = False
        analysis_cached = bool(
            can_cache
            and self._coordinator.analysis_cache is not None
            and self._coordinator.analysis_cache.has_valid(*analysis_cache_key(vendor, digest))
        )
        return AnalysisResult(
            vendor,
            digest,
            analysis,
            source_name,
            collection_status,
            evidence,
            cache_hit=cache_hit,
            evidence_id=evidence_id,
            cache_key=(analysis_cache_key(vendor, digest) if can_cache and self._coordinator.analysis_cache is not None else None),
            analysis_cached=analysis_cached,
        )

    def analyze(self, source_input: SourceInput, *, metrics: Any = None) -> AnalysisResult:
        vendor = source_input.vendor
        limit = self._limit(source_input)
        evidence = source_input.evidence
        if source_input.evidence_id is not None and (not isinstance(source_input.evidence_id, str) or len(source_input.evidence_id) > 128):
            raise ValidationError("Invalid source evidence identity")
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except json.JSONDecodeError as exc:
                raise ValidationError("Invalid source evidence") from exc

        status = None
        name = source_input.source_name
        asa_snapshot = False

        if evidence is not None:
            if not isinstance(evidence, dict):
                raise ValidationError("Source evidence must be an object")
            if evidence.get("format"):
                try:
                    validate_snapshot_size(evidence, max_bytes=MAX_BYTES, message="Snapshot exceeds the size limit")
                except ValueError as exc:
                    if "size limit" in str(exc):
                        raise SourceLimitError(str(exc)) from exc
                    raise ValidationError(str(exc)) from exc
                collected = _timed(metrics, "snapshot validation and sanitization", lambda: parse_snapshot_data(evidence))
                if collected.vendor_id != vendor:
                    raise ValidationError("Snapshot vendor does not match the requested vendor")
                asa_snapshot = vendor == "cisco_asa"
                text, name, status = collected.source_text, collected.source_name, collected.status
                evidence = make_snapshot(collected)
            else:
                if evidence.get("vendor") != vendor or not isinstance(evidence.get("source_text"), str):
                    raise ValidationError("Vendor-native source evidence is required")
                name = evidence.get("source_name")
                if name is not None and (not isinstance(name, str) or len(name) > 255):
                    raise ValidationError("Source name must be a string of at most 255 characters")
                text = _timed(
                    metrics,
                    "source sanitization",
                    lambda: sanitize_source(vendor, self._ensure_source_size(evidence["source_text"], limit)),
                )
                evidence = {"vendor": vendor, "source_text": text, "source_name": name}
        elif source_input.raw_bytes is not None:
            if len(source_input.raw_bytes) > limit:
                raise SourceLimitError("Source configuration exceeds the size limit.")
            raw_text = _timed(metrics, "input_decoding", lambda: decode_configuration(source_input.raw_bytes))
            stripped_upload = raw_text.lstrip("\ufeff \t\r\n")
            parsed_upload = None
            if stripped_upload.startswith("{"):
                try:
                    parsed_upload = json.loads(stripped_upload)
                except json.JSONDecodeError:
                    parsed_upload = None
            if isinstance(parsed_upload, dict) and parsed_upload.get("format") == FORMAT:
                try:
                    validate_snapshot_size(parsed_upload, max_bytes=MAX_BYTES, message="Snapshot exceeds the size limit")
                except ValueError as exc:
                    if "size limit" in str(exc):
                        raise SourceLimitError(str(exc)) from exc
                    raise ValidationError(str(exc)) from exc
                collected = _timed(metrics, "snapshot validation and sanitization", lambda: parse_snapshot_data(parsed_upload))
                if collected.vendor_id != vendor:
                    raise ValidationError("Snapshot vendor does not match the requested vendor")
                asa_snapshot = vendor == "cisco_asa"
                filename = os.path.basename(source_input.filename) if source_input.filename else None
                text = collected.source_text
                name = collected.source_name or filename
                status = collected.status
                evidence = make_snapshot(collected)
            else:
                text = _timed(metrics, "source_sanitization", lambda: sanitize_source(vendor, raw_text))
                name = os.path.basename(source_input.filename) if source_input.filename else name
                evidence = {"vendor": vendor, "source_text": text, "source_name": name}
            del raw_text, stripped_upload, parsed_upload
        elif source_input.source_digest is not None:
            digest_arg = source_input.source_digest
            if not isinstance(digest_arg, str) or not _DIGEST_RE.fullmatch(digest_arg.strip()):
                raise ValidationError("Invalid source digest")
            digest = digest_arg.strip()
            if name is not None and (not isinstance(name, str) or len(name) > 255):
                raise ValidationError("Source name must be a string of at most 255 characters")
            est_before = self._estimation_time_ms() if metrics is not None else 0.0
            analysis, restored_text, provenance, cache_hit, _restored = self._coordinator.resolve_by_digest(
                source_input.session_id,
                vendor,
                digest,
                lambda sealed_text: self._invoke_reporter(vendor, sealed_text, metrics=metrics),
                evidence_id=source_input.evidence_id,
            )
            self._record_cache_estimation(metrics, est_before, cache_hit, skip_zero=True)
            resolved_name = name if name is not None else (provenance.source_name if provenance else None)
            resolved_status = provenance.collection_status if provenance else None
            resolved_evidence_id = provenance.evidence_id if provenance else source_input.evidence_id
            if restored_text is not None:
                resolved_evidence: dict[str, Any] | None = {
                    **(provenance.evidence_metadata if provenance and provenance.evidence_metadata else {}),
                    "vendor": vendor,
                    "source_text": restored_text,
                    "source_name": resolved_name,
                }
            else:
                resolved_evidence = dict(provenance.evidence_metadata) if provenance and provenance.evidence_metadata else None
            analysis_cached = bool(
                self._coordinator.analysis_cache is not None
                and self._coordinator.analysis_cache.has_valid(*analysis_cache_key(vendor, digest))
            )
            return AnalysisResult(
                vendor,
                digest,
                analysis,
                resolved_name,
                resolved_status,
                resolved_evidence,
                cache_hit=cache_hit,
                evidence_id=resolved_evidence_id,
                cache_key=(analysis_cache_key(vendor, digest) if self._coordinator.analysis_cache is not None else None),
                analysis_cached=analysis_cached,
            )
        else:
            raise ValidationError("A vendor-native source file or snapshot is required")

        return self.analyze_text(
            vendor,
            text,
            session_id=source_input.session_id,
            source_name=name,
            collection_status=status,
            evidence=evidence,
            use_cache=source_input.use_cache,
            collection_snapshot=asa_snapshot,
            metrics=metrics,
        )
