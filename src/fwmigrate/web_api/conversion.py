"""Single unified HTTP API for all offline configuration conversion pairs.

Endpoints:
    GET    /api/conversion/pairs
    POST   /api/conversion
    PATCH  /api/conversion/<conversion_id>
    GET    /api/conversion/<conversion_id>/result
    GET    /api/conversion/<conversion_id>/export
    DELETE /api/conversion/<conversion_id>
"""

from __future__ import annotations

import logging

from flask import Response, jsonify, request

from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import (
    _source_session_id,
    analyze_request_source,
)

_LOGGER = logging.getLogger(__name__)

_START_FIELDS = frozenset({
    "source_id",
    "evidence_id",
    "source_digest",
    "source_name",
    "source",
    "pair",
    "scope",
    "target_settings",
    "mappings",
    "selected_keys",
})
_PATCH_FIELDS = frozenset({
    "revision",
    "scope",
    "target_settings",
    "mappings",
    "selected_keys",
})


def _get_engine(app) -> ConversionEngine:
    engine = app.extensions.get("conversion_engine")
    if engine is None:
        register_builtin_conversion_pairs()
        engine = ConversionEngine(
            registry=conversion_pairs,
            cache=ConversionCache(),
            source_reporters=source_reporters,
        )
        app.extensions["conversion_engine"] = engine
    return engine


def _resolve_source_entry(payload: dict, source_vendor: str):
    """Resolve source analysis from existing cached evidence or uploaded payload."""
    source_id = payload.get("source_id") or payload.get("evidence_id")
    src_payload: dict = {"use_cache": True}
    if source_id:
        src_payload["evidence_id"] = source_id
    if payload.get("source_digest"):
        src_payload["source_digest"] = payload["source_digest"]
    if payload.get("source_name"):
        src_payload["source_name"] = payload["source_name"]
    if payload.get("source") is not None:
        src_payload["source"] = payload["source"]
    if not src_payload.get("evidence_id") and not src_payload.get("source_digest") and src_payload.get("source") is None:
        raise ValidationError("A valid source_id or source payload is required")
    return analyze_request_source(src_payload, source_vendor, use_cache=True)


def _error_response(exc: Exception):
    if isinstance(exc, NotFoundError):
        return jsonify({"success": False, "error": str(exc)}), 404
    if isinstance(exc, ConflictError):
        return jsonify({"success": False, "error": str(exc)}), 409
    if isinstance(exc, (ValidationError, ValueError, TypeError)):
        return jsonify({"success": False, "error": str(exc)}), 400
    _LOGGER.error("Conversion request failed")
    return jsonify({"success": False, "error": "Conversion request failed"}), 500


def register_conversion_routes(app) -> None:
    engine = _get_engine(app)

    @app.get("/api/conversion/pairs")
    def conversion_list_pairs():
        source_vendor = request.args.get("source_vendor")
        return jsonify({
            "success": True,
            "pairs": engine.list_pairs(source_vendor=source_vendor),
        })

    @app.post("/api/conversion")
    def conversion_start():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Request body must be a JSON object"}), 400
        unknown = set(payload) - _START_FIELDS
        if unknown:
            return jsonify({"success": False, "error": f"Unsupported fields: {', '.join(sorted(unknown))}"}), 400
        pair_id = payload.get("pair")
        if not isinstance(pair_id, str) or not pair_id.strip():
            return jsonify({"success": False, "error": "A valid 'pair' identifier is required"}), 400
        try:
            reg = engine.registry.get_pair(pair_id)
        except KeyError:
            return jsonify({"success": False, "error": f"Conversion pair '{pair_id}' is not supported"}), 404
        try:
            entry = _resolve_source_entry(payload, reg.source_vendor)
            conv = engine.convert(
                entry,
                pair_id=reg.pair_id,
                scope=payload.get("scope", "full"),
                target_settings=payload.get("target_settings"),
                mappings=payload.get("mappings"),
                selected_keys=payload.get("selected_keys"),
                session_id=_source_session_id(),
            )
            return jsonify(conv.to_response()), 201
        except Exception as exc:
            return _error_response(exc)

    @app.patch("/api/conversion/<conversion_id>")
    def conversion_patch(conversion_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Request body must be a JSON object"}), 400
        unknown = set(payload) - _PATCH_FIELDS
        if unknown:
            return jsonify({"success": False, "error": f"Unsupported fields: {', '.join(sorted(unknown))}"}), 400
        revision = payload.get("revision")
        if type(revision) is not int or revision < 1:
            return jsonify({"success": False, "error": "A positive integer 'revision' is required"}), 400
        session_id = _source_session_id()
        try:
            existing = engine.get_session(conversion_id, session_id=session_id)
            entry = _resolve_source_entry(
                {"evidence_id": existing.source_id, "source_digest": existing.source_digest},
                existing.source_vendor,
            )
            conv = engine.update(
                conversion_id,
                expected_revision=revision,
                entry=entry,
                scope=payload.get("scope"),
                target_settings=payload.get("target_settings"),
                mappings=payload.get("mappings"),
                selected_keys=payload.get("selected_keys"),
                session_id=session_id,
            )
            return jsonify(conv.to_response())
        except Exception as exc:
            return _error_response(exc)

    @app.get("/api/conversion/<conversion_id>/result")
    def conversion_result(conversion_id: str):
        try:
            return jsonify(engine.get_result(conversion_id, session_id=_source_session_id()))
        except Exception as exc:
            return _error_response(exc)

    @app.get("/api/conversion/<conversion_id>/export")
    @limit_export_response
    def conversion_export(conversion_id: str):
        export_format = (request.args.get("format") or "commands").strip().casefold()
        rev_raw = request.args.get("revision")
        expected_revision = None
        if rev_raw is not None:
            try:
                expected_revision = int(rev_raw)
            except ValueError:
                return jsonify({"success": False, "error": "Invalid revision parameter"}), 400
        session_id = _source_session_id()
        output = None
        try:
            entry = None
            if export_format == "bundle":
                conv = engine.get_session(conversion_id, session_id=session_id)
                try:
                    entry = _resolve_source_entry(
                        {"evidence_id": conv.source_id, "source_digest": conv.source_digest},
                        conv.source_vendor,
                    )
                except Exception:
                    entry = None
                output = artifact_file_for_app(app)
            artifact = engine.export(
                conversion_id,
                expected_revision=expected_revision,
                export_format=export_format,
                entry=entry,
                session_id=session_id,
                output=output,
            )
            if isinstance(artifact.content, (bytes, bytearray)):
                return Response(
                    bytes(artifact.content),
                    mimetype=artifact.mimetype,
                    headers={"Content-Disposition": f'attachment; filename="{artifact.filename}"'},
                )
            return artifact_response(artifact)
        except ArtifactStorageBusyError as exc:
            if output is not None:
                output.close()
            return jsonify({"success": False, "error": str(exc), "error_code": "export_storage_busy"}), 429
        except ArtifactSizeLimitError as exc:
            if output is not None:
                output.close()
            return jsonify({"success": False, "error": str(exc)}), 413
        except Exception as exc:
            if output is not None:
                output.close()
            return _error_response(exc)

    @app.delete("/api/conversion/<conversion_id>")
    def conversion_delete(conversion_id: str):
        deleted = engine.delete(conversion_id, session_id=_source_session_id())
        if not deleted:
            return jsonify({"success": False, "error": "Conversion session not found"}), 404
        return jsonify({"success": True, "deleted": True})


__all__ = ["register_conversion_routes"]
