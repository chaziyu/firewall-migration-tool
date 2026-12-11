"""Request-owned source evidence; no parsed configuration survives a request."""
import os
import re

from flask import current_app, has_app_context, request
from fwmigrate.collection.snapshot import MAX_BYTES, sanitize_source
from fwmigrate.source_reporting import source_reporters
from fwmigrate.application.source import (
    RequestSource,
    SourceApplicationService,
    SourceCacheExpiredError,
    compute_source_digest,
    require_complete_collection,
)
from .reporting import SourceSizeError, _decode_configuration, _timed

__all__ = [
    "RequestSource",
    "SourceCacheExpiredError",
    "analyze_request_source",
    "cache_source_analysis",
    "compute_source_digest",
    "require_complete_collection",
    "get_source_application_service",
]

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_MAX_BYTES = MAX_BYTES


def _max_source_bytes() -> int:
    if MAX_BYTES != _DEFAULT_MAX_BYTES:
        return MAX_BYTES
    if has_app_context():
        return int(current_app.config.get("MAX_SOURCE_BYTES", MAX_BYTES))
    return MAX_BYTES


def _ensure_source_size(text: str) -> str:
    limit = _max_source_bytes()
    if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
        raise SourceSizeError("Source configuration exceeds the size limit.")
    return text


def cache_source_analysis(
    vendor: str,
    digest: str,
    analysis: object,
    text: str,
    *,
    collection_status=None,
    evidence=None,
) -> None:
    if not has_app_context() or vendor == "cisco_asa":
        return
    _application_service().cache(
        vendor,
        digest,
        analysis,
        text,
        collection_status=collection_status,
        evidence=evidence,
    )


def _application_service() -> SourceApplicationService:
    if not has_app_context():
        return SourceApplicationService()
    return SourceApplicationService(
        current_app.extensions.get("analysis_cache"),
        current_app.extensions.get("sealed_source_store"),
        source_reporters,
    )


def get_source_application_service() -> SourceApplicationService:
    """Return the source service configured for the current HTTP request context."""
    return _application_service()


def _read_uploaded_source(uploaded) -> str:
    limit = _max_source_bytes()
    raw = uploaded.read(limit + 1)
    if len(raw) > limit:
        raise SourceSizeError("Source configuration exceeds the size limit.")
    return _decode_configuration(raw)


def analyze_request_source(payload, vendor, *, target=False, metrics=None, use_cache=False):
    if not isinstance(payload, dict):
        raise ValueError('Source request must be an object')
    evidence = payload.get('target_source' if target else 'source')
    uploaded = request.files.get('target_file' if target else 'file')
    if evidence is not None:
        return _application_service().analyze_evidence(
            vendor,
            evidence,
            max_bytes=_max_source_bytes(),
            metrics=metrics,
            use_cache=use_cache,
        )
    if uploaded and uploaded.filename:
        text = _timed(metrics, 'source decode and sanitization', lambda: sanitize_source(vendor, _read_uploaded_source(uploaded)))
        name = os.path.basename(uploaded.filename)
        evidence = {'vendor': vendor, 'source_text': text, 'source_name': name}
    else:
        digest_arg = payload.get('target_source_digest' if target else 'source_digest')
        if digest_arg is not None:
            name = payload.get('target_source_name' if target else 'source_name')
            return _application_service().analyze_reference(vendor, digest_arg, source_name=name, metrics=metrics)
        raise ValueError('A vendor-native source file or snapshot is required')
    return _application_service().analyze_text(
        vendor,
        text,
        source_name=name,
        evidence=evidence,
        metrics=metrics,
        use_cache=use_cache,
    )


def _clone_preview(entry):
    return entry.analysis


_require_complete_collection = require_complete_collection
