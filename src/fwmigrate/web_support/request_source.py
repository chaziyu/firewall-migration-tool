"""Request-owned source evidence; no parsed configuration survives a request."""
from dataclasses import dataclass
import hashlib
import json
import os
import re
import secrets

from flask import current_app, has_app_context, has_request_context, request, session
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import FORMAT, MAX_BYTES, parse_snapshot, sanitize_source, make_snapshot
from fwmigrate.source_reporting import source_reporters
from .reporting import SourceSizeError, _decode_configuration, _timed

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_MAX_BYTES = MAX_BYTES
_SOURCE_SESSION_KEY = "_fwmigrate_source_session"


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


class SourceCacheExpiredError(ValueError):
    """Raised when a client-referenced source_digest is not present in server RAM caches."""


@dataclass(frozen=True)
class RequestSource:
    source_vendor: str
    source_digest: str
    analysis: object
    source_name: str | None = None
    collection_status: CollectionStatus | None = None
    evidence: dict | None = None


def _ensure_source_size(text: str) -> str:
    limit = _max_source_bytes()
    if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
        raise SourceSizeError("Source configuration exceeds the size limit.")
    return text


def compute_source_digest(text: str, vendor: str, *, collection_snapshot: bool = False) -> str:
    return _compute_source_digest_bytes(text.encode('utf-8'), vendor, collection_snapshot=collection_snapshot)


def _compute_source_digest_bytes(raw_utf8: bytes, vendor: str, *, collection_snapshot: bool = False) -> str:
    hasher = hashlib.sha256()
    hasher.update(raw_utf8)
    hasher.update(b'\0')
    hasher.update(vendor.encode('utf-8'))
    if collection_snapshot and vendor == 'cisco_asa':
        hasher.update(b'\0collection-snapshot-v1')
    return hasher.hexdigest()


def cache_source_analysis(vendor: str, digest: str, analysis: object, text: str) -> None:
    if not has_app_context() or vendor == "cisco_asa":
        return
    cache = current_app.extensions.get("analysis_cache")
    sealed_store = current_app.extensions.get("sealed_source_store")
    session_store = current_app.extensions.get("source_session_store")
    if session_store is not None and (cache is not None or sealed_store is not None):
        session_store.register(_source_session_id(), vendor, digest)
    if cache is not None:
        cache.put(vendor, digest, analysis)
    if sealed_store is not None:
        sealed_store.put_bytes(vendor, digest, text.encode("utf-8"))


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
    if isinstance(evidence, str):
        try: evidence = json.loads(evidence)
        except json.JSONDecodeError as exc: raise ValueError('Invalid source evidence') from exc
    status = None
    name = None
    asa_snapshot = False
    if evidence is not None:
        if not isinstance(evidence, dict):
            raise ValueError('Source evidence must be an object')
        if evidence.get('format'):
            raw_snapshot = json.dumps(evidence).encode('utf-8')
            if len(raw_snapshot) > MAX_BYTES:
                raise SourceSizeError('Snapshot exceeds the size limit')
            collected = _timed(metrics, 'snapshot validation and sanitization', lambda: parse_snapshot(raw_snapshot))
            del raw_snapshot
            if collected.vendor_id != vendor:
                raise ValueError('Snapshot vendor does not match the requested vendor')
            asa_snapshot = vendor == 'cisco_asa'
            text, name, status = collected.source_text, collected.source_name, collected.status
            evidence = make_snapshot(collected)
        else:
            if evidence.get('vendor') != vendor or not isinstance(evidence.get('source_text'), str):
                raise ValueError('Vendor-native source evidence is required')
            name = evidence.get('source_name')
            if name is not None and (not isinstance(name, str) or len(name) > 255):
                raise ValueError('Source name must be a string of at most 255 characters')
            text = _timed(metrics, 'source sanitization', lambda: sanitize_source(vendor, _ensure_source_size(evidence['source_text'])))
            evidence = {'vendor': vendor, 'source_text': text, 'source_name': name}
    elif uploaded and uploaded.filename:
        raw_text = _read_uploaded_source(uploaded)
        stripped_upload = raw_text.lstrip("\ufeff \t\r\n")
        if stripped_upload.startswith("{"):
            try:
                parsed_upload = json.loads(stripped_upload)
            except json.JSONDecodeError:
                parsed_upload = None
            if isinstance(parsed_upload, dict) and parsed_upload.get("format") == FORMAT:
                raw_snapshot = raw_text.encode("utf-8")
                collected = _timed(metrics, "snapshot validation and sanitization", lambda: parse_snapshot(raw_snapshot))
                del raw_snapshot
                if collected.vendor_id != vendor:
                    raise ValueError("Snapshot vendor does not match the requested vendor")
                asa_snapshot = vendor == "cisco_asa"
                text, name, status = collected.source_text, collected.source_name or os.path.basename(uploaded.filename), collected.status
                evidence = make_snapshot(collected)
            else:
                text = _timed(metrics, "source decode and sanitization", lambda: sanitize_source(vendor, raw_text))
                name = os.path.basename(uploaded.filename)
                evidence = {"vendor": vendor, "source_text": text, "source_name": name}
        else:
            text = _timed(metrics, "source decode and sanitization", lambda: sanitize_source(vendor, raw_text))
            name = os.path.basename(uploaded.filename)
            evidence = {"vendor": vendor, "source_text": text, "source_name": name}
    else:
        digest_arg = payload.get('target_source_digest' if target else 'source_digest')
        if digest_arg is not None:
            if not isinstance(digest_arg, str) or not _DIGEST_RE.fullmatch(digest_arg.strip()):
                raise ValueError('Invalid source digest')
            digest = digest_arg.strip()
            name = payload.get('target_source_name' if target else 'source_name')
            if name is not None and (not isinstance(name, str) or len(name) > 255):
                raise ValueError('Source name must be a string of at most 255 characters')
            options = {'metrics': metrics} if metrics is not None else {}
            cache = current_app.extensions.get('analysis_cache') if has_app_context() else None
            sealed_store = current_app.extensions.get('sealed_source_store') if has_app_context() else None
            session_store = current_app.extensions.get('source_session_store') if has_app_context() else None
            if session_store is None or not session_store.authorize(_source_session_id(), vendor, digest):
                raise SourceCacheExpiredError('Cached source expired; please re-send configuration.')
            analysis = cache.get(vendor, digest) if cache is not None else None
            if analysis is not None:
                if metrics is not None:
                    metrics.set_metadata('cache_hit', True)
                return RequestSource(vendor, digest, analysis, name, None, None)
            sealed_text = sealed_store.get_text(vendor, digest) if sealed_store is not None else None
            if sealed_text is None:
                raise SourceCacheExpiredError('Cached source expired; please re-send configuration.')
            if cache is not None:
                loaded = False

                def load_analysis():
                    nonlocal loaded
                    loaded = True
                    return _timed(
                        metrics,
                        'source analysis',
                        lambda: source_reporters.get(vendor).analyze_source(sealed_text, **options),
                    )

                analysis = cache.get_or_load(vendor, digest, load_analysis)
                if metrics is not None:
                    metrics.set_metadata('cache_hit', not loaded)
            else:
                analysis = _timed(
                    metrics,
                    'source analysis',
                    lambda: source_reporters.get(vendor).analyze_source(sealed_text, **options),
                )
                if metrics is not None:
                    metrics.set_metadata('cache_hit', False)
            return RequestSource(vendor, digest, analysis, name, None, {'vendor': vendor, 'source_text': sealed_text, 'source_name': name})
        raise ValueError('A vendor-native source file or snapshot is required')
    text_bytes = text.encode('utf-8')
    digest = _compute_source_digest_bytes(text_bytes, vendor, collection_snapshot=asa_snapshot)
    if metrics is not None:
        metrics.set_metadata('input_bytes', len(text_bytes))
    options = {'metrics': metrics} if metrics is not None else {}
    cache = current_app.extensions.get('analysis_cache') if (use_cache and has_app_context() and not asa_snapshot) else None
    sealed_store = current_app.extensions.get('sealed_source_store') if (use_cache and has_app_context() and not asa_snapshot) else None
    session_store = current_app.extensions.get('source_session_store') if (use_cache and has_app_context() and not asa_snapshot) else None
    if session_store is not None and (cache is not None or sealed_store is not None):
        session_store.register(_source_session_id(), vendor, digest)
    if sealed_store is not None:
        sealed_store.put_bytes(vendor, digest, text_bytes)
    if cache is not None:
        loaded = False

        def load_analysis():
            nonlocal loaded
            loaded = True
            return _timed(metrics, 'source analysis', lambda: source_reporters.get(vendor).analyze_source(text, **options))

        analysis = cache.get_or_load(vendor, digest, load_analysis)
        if metrics is not None:
            metrics.set_metadata('cache_hit', not loaded)
    else:
        analysis = _timed(metrics, 'source analysis', lambda: source_reporters.get(vendor).analyze_source(text, **options))
    return RequestSource(vendor, digest, analysis, name, status, evidence)


def _clone_preview(entry):
    """Give pair-specific transforms their own mutable view of cached analysis."""
    from copy import deepcopy

    return deepcopy(entry.analysis)


def _require_complete_collection(entry):
    if getattr(entry, 'collection_status', None) is not None and entry.collection_status != CollectionStatus.SUCCESS:
        raise ValueError('Migration requires a complete live collection; this source is PARTIAL or FAILED.')
    evidence = getattr(entry, 'evidence', None)
    if isinstance(evidence, dict) and evidence.get('format') == FORMAT and any(
        not part.get('complete') or part.get('status') not in {'SUCCESS', 'SUCCESS_WITH_DATA', 'SUCCESS_EMPTY', 'EMPTY'}
        for part in evidence.get('parts', ())
    ):
        raise ValueError('Migration requires a complete live collection; one or more collection parts are incomplete.')
