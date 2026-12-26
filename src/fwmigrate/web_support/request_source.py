"""Flask-to-application adapter for request-owned source evidence."""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from time import perf_counter
from typing import Any

from flask import current_app, has_app_context, has_request_context, request, session

from fwmigrate.application.contracts import AnalysisResult, SourceInput
from fwmigrate.application.dependencies import ApplicationDependencies, build_application_dependencies
from fwmigrate.application.errors import SourceCacheExpired, SourceDecodeError, SourceLimitError
from fwmigrate.application.migration.design import clone_analysis, require_complete_collection
from fwmigrate.application.source.intake import (
    SourceIntakeService,
    compute_source_digest,  # noqa: F401
    compute_source_digest_bytes,  # noqa: F401
)
from fwmigrate.collection import source_collectors
from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.conversion import migration_planners
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting import source_reporters
from .reporting import ConfigurationDecodeError, SourceSizeError

_DEFAULT_MAX_BYTES = MAX_BYTES
_SOURCE_SESSION_KEY = "_fwmigrate_source_session"

SourceCacheExpiredError = SourceCacheExpired
RequestSource = AnalysisResult


def _source_session_id() -> str | None:
    """Get or create the signed-cookie session identity used to scope cached sources."""
    if not has_request_context():
        return None
    session_id = session.get(_SOURCE_SESSION_KEY)
    if not isinstance(session_id, str) or not session_id:
        session_id = secrets.token_urlsafe(32)
        session[_SOURCE_SESSION_KEY] = session_id
    return session_id


def _max_source_bytes() -> int:
    if MAX_BYTES != _DEFAULT_MAX_BYTES:
        return MAX_BYTES
    if has_app_context():
        return int(current_app.config.get("MAX_SOURCE_BYTES", MAX_BYTES))
    return MAX_BYTES


def build_app_dependencies(*, collector_registry: Any = None, use_cache: bool = True) -> ApplicationDependencies:
    """Reuse composition-root ApplicationDependencies with explicit request/app overrides."""
    in_app = has_app_context()
    base = current_app.extensions.get("application_dependencies") if in_app else None
    active_collectors = collector_registry
    if active_collectors is None and in_app:
        active_collectors = current_app.config.get("SOURCE_COLLECTOR_REGISTRY")
    if active_collectors is None:
        active_collectors = base.source_collectors if base is not None else source_collectors

    if use_cache and in_app:
        analysis_cache = current_app.extensions.get("analysis_cache")
        sealed_source_store = current_app.extensions.get("sealed_source_store")
        source_session_store = current_app.extensions.get("source_session_store")
        coordinator = current_app.extensions.get("source_session_coordinator")
        if coordinator is not None and (
            coordinator.analysis_cache is not analysis_cache
            or coordinator.sealed_source_store is not sealed_source_store
            or coordinator.source_session_store is not source_session_store
        ):
            coordinator = None
    else:
        analysis_cache = None
        sealed_source_store = None
        source_session_store = None
        coordinator = None

    if base is not None and use_cache and coordinator is base.session_coordinator:
        return build_application_dependencies(
            base=base,
            source_collectors=active_collectors,
            analysis_cache=analysis_cache,
            sealed_source_store=sealed_source_store,
            source_session_store=source_session_store,
            session_coordinator=coordinator,
            max_source_bytes=_max_source_bytes(),
            use_cache=True,
        )

    return build_application_dependencies(
        base=base,
        source_reporters=source_reporters,
        source_collectors=active_collectors,
        migration_planners=migration_planners,
        migration_workflows=migration_workflows,
        analysis_cache=analysis_cache,
        sealed_source_store=sealed_source_store,
        source_session_store=source_session_store,
        session_coordinator=coordinator,
        max_source_bytes=_max_source_bytes(),
        use_cache=use_cache,
    )


def _ensure_source_size(text: str) -> str:
    limit = _max_source_bytes()
    if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
        raise SourceSizeError("Source configuration exceeds the size limit.")
    return text


def _read_uploaded_bytes(uploaded: Any) -> bytes:
    limit = _max_source_bytes()
    # FileStorage (including the browser's read-only mount) is normally seekable.
    # Reading limit + 1 from a buffered file can reserve the entire configured
    # ceiling, even for a small configuration. Use its actual remaining size.
    if uploaded.seekable():
        position = uploaded.tell()
        uploaded.seek(0, 2)
        remaining = uploaded.tell() - position
        uploaded.seek(position)
        if not 0 <= remaining <= limit:
            raise SourceSizeError("Source configuration exceeds the size limit.")
        raw = uploaded.read(remaining + 1)
        if len(raw) > limit:
            raise SourceSizeError("Source configuration exceeds the size limit.")
        return raw
    raw = bytearray()
    while chunk := uploaded.read(min(1024**2, limit + 1 - len(raw))):
        raw.extend(chunk)
        if len(raw) > limit:
            raise SourceSizeError("Source configuration exceeds the size limit.")
    return bytes(raw)


def _read_uploaded_source(uploaded: Any) -> str:
    raw = _read_uploaded_bytes(uploaded)
    try:
        from fwmigrate.application.source.intake import decode_configuration

        return decode_configuration(raw)
    except SourceDecodeError as exc:
        raise ConfigurationDecodeError(str(exc)) from exc


def cache_source_analysis(vendor: str, digest: str, analysis: object, text: str) -> None:
    if not has_app_context():
        return
    deps = build_app_dependencies(use_cache=True)
    SourceIntakeService(deps).cache_source_analysis(
        vendor,
        digest,
        analysis,
        text,
        session_id=_source_session_id(),
    )


def analyze_request_source(payload, vendor, *, target=False, metrics=None, use_cache=False):
    if not isinstance(payload, dict):
        raise ValueError("Source request must be an object")
    evidence = payload.get("target_source" if target else "source")
    uploaded = request.files.get("target_file" if target else "file")
    raw_bytes = None
    filename = None
    if evidence is None and uploaded and uploaded.filename:
        raw_bytes = _read_uploaded_bytes(uploaded)
        filename = uploaded.filename

    deps = build_app_dependencies(use_cache=True)
    source_input = SourceInput(
        vendor=vendor,
        evidence=evidence,
        raw_bytes=raw_bytes,
        filename=filename,
        source_digest=payload.get("target_source_digest" if target else "source_digest"),
        source_name=payload.get("target_source_name" if target else "source_name"),
        session_id=_source_session_id(),
        use_cache=use_cache,
        max_bytes=_max_source_bytes(),
        evidence_id=payload.get("target_evidence_id" if target else "evidence_id"),
    )
    try:
        return SourceIntakeService(deps).analyze(source_input, metrics=metrics)
    except SourceLimitError as exc:
        raise SourceSizeError(str(exc)) from exc
    except SourceDecodeError as exc:
        raise ConfigurationDecodeError(str(exc)) from exc


def _clone_preview(entry):
    """Give pair-specific transforms their own mutable view of cached analysis."""
    return clone_analysis(entry)


def _require_complete_collection(entry):
    require_complete_collection(entry)


def resolve_entry_source_text(entry: AnalysisResult) -> str:
    """Return source_text from an AnalysisResult or its authorized sealed store entry."""
    evidence = getattr(entry, "evidence", None)
    if isinstance(evidence, dict):
        source_text = evidence.get("source_text")
        if isinstance(source_text, str):
            return source_text
        if evidence.get("format"):
            from fwmigrate.collection.snapshot import parse_snapshot
            import json

            return parse_snapshot(json.dumps(evidence).encode("utf-8")).source_text
    if has_app_context():
        deps = build_app_dependencies(use_cache=True)
        text = SourceIntakeService(deps).resolve_source_text(entry, session_id=_source_session_id())
        if text is not None:
            return text
    raise ValueError("Source configuration text is unavailable")


def cached_migration_review(entry, options, builder, *, target_entry=None, lookup_only=False, **destination):
    """Retain deterministic review work in the existing bounded analysis cache.

    Both source and destination have already been resolved through request-owned
    evidence. No plan or approval supplied by the caller enters this cache.
    """
    def build():
        started = perf_counter()
        try:
            return builder(entry.analysis, options, entry.source_digest, **destination)
        finally:
            logging.getLogger(__name__).debug(
                "migration review %s built in %.1f ms",
                builder.__module__, (perf_counter() - started) * 1000,
            )

    cache = build_app_dependencies(use_cache=True).analysis_cache
    session_id = _source_session_id()
    if cache is None or not entry.cache_key or not session_id:
        return None if lookup_only else build()
    if destination.get("target") is not None and (target_entry is None or not target_entry.cache_key):
        return None if lookup_only else build()

    def evidence_identity(value):
        return None if value is None else (
            value.source_vendor, value.source_digest, value.evidence_id,
            str(value.collection_status),
        )

    # Keep list order and mapping insertion order: any input difference can
    # safely miss the cache, but must never reuse a different design.
    context = {
        "source": evidence_identity(entry),
        "target": evidence_identity(target_entry),
        "options": options,
        "metadata": destination.get("target_metadata"),
        "target_digest": destination.get("target_digest"),
        "include_plan": destination.get("_include_plan", False),
    }
    digest = hashlib.sha256(json.dumps(context, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    key = f"migration.review.{session_id}.{builder.__module__}.{digest}"
    if lookup_only:
        review = cache.get_derived(*entry.cache_key, key)
        return dict(review) if review is not None else None
    started = perf_counter()
    review = cache.get_or_build_derived(*entry.cache_key, key, build)
    logging.getLogger(__name__).debug(
        "migration review %s resolved in %.1f ms",
        builder.__module__, (perf_counter() - started) * 1000,
    )
    # Callers may remove internal fields before JSON projection, not mutate
    # the retained review or its plan.
    return dict(review)
