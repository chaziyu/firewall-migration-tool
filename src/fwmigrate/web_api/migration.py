"""HTTP endpoints for the FortiGate to PAN-OS migration workflow."""

from __future__ import annotations

import io
import logging
from time import perf_counter

from flask import jsonify, request, send_file

from fwmigrate.application.errors import ConflictError
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.application.migration.artifacts import MigrationArtifactsService
from fwmigrate.application.migration.design import MigrationDesignService
from fwmigrate.application.migration.execution import MigrationExecutionService
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import (
    _require_complete_collection,
    analyze_request_source,
    build_app_dependencies,
    cached_migration_review,
)

_LOGGER = logging.getLogger(__name__)


_PREPARATION_FIELDS = frozenset({
    "source", "source_digest", "source_name", "evidence_id", "source_vendor", "target_vendor",
    "workflow_mode", "workspace_review", "compact_review", "draft_overrides",
    "service_name_overrides", "conversion_settings",
})
_GENERATION_FIELDS = _PREPARATION_FIELDS | {"draft_digest", "selected_groups"}


def _offline_options(payload, *, generate=False):
    allowed = _GENERATION_FIELDS if generate else _PREPARATION_FIELDS
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise ValueError("Only source-only offline conversion inputs are accepted")
    if (payload.get("workflow_mode", "OFFLINE_EXPORT") != "OFFLINE_EXPORT"
            or payload.get("source_vendor", "fortigate") != "fortigate"
            or payload.get("target_vendor", "palo_alto") != "palo_alto"):
        raise ValueError("Only FortiGate to PAN-OS offline export is supported")
    return {
        "workflow_mode": "OFFLINE_EXPORT",
        "draft_overrides": payload.get("draft_overrides", {}),
        "service_name_overrides": payload.get("service_name_overrides", {}),
        "conversion_settings": payload.get("conversion_settings", {}),
    }


def register_migration_routes(app, *, uuid_factory) -> None:
    def _deps():
        return build_app_dependencies(use_cache=True)

    def _migration_source(payload):
        entry = analyze_request_source(payload, 'fortigate', use_cache=True)
        _require_complete_collection(entry)
        return entry

    def _workspace_draft(entry, options):
        def build(analysis, values, source_digest):
            return MigrationDesignService(_deps()).prepare_offline_design(entry, values)
        return cached_migration_review(entry, options, build)

    @app.route('/api/migration/design/prepare', methods=['POST'])
    def prepare_migration_design():
        payload = request.get_json(silent=True)
        options = _offline_options(payload)
        entry = _migration_source(payload)
        started = perf_counter()
        prepared = _workspace_draft(entry, options)
        response = jsonify({"success": True, "source_digest": entry.source_digest,
                            "draft": prepared["state"]["_draft_body"]})
        _LOGGER.debug("offline PAN preparation %.1f ms, response %d bytes",
                      (perf_counter() - started) * 1000, response.calculate_content_length())
        return response

    @app.route('/api/migration/design/generate', methods=['POST'])
    def generate_migration_design():
        """Approve and render the exact server-owned offline draft in one request."""
        payload = request.get_json(silent=True)
        # Source intake errors retain their usual 400/409 status and safe messages.
        try:
            options = _offline_options(payload, generate=True)
        except (ValueError, TypeError):
            return jsonify({'success': False, 'error': 'Invalid offline conversion inputs'}), 409
        entry = _migration_source(payload)
        try:
            prepared = _workspace_draft(entry, options)
            response = MigrationExecutionService(_deps()).generate_offline_design(
                entry, prepared, payload.get("draft_digest"), payload.get("selected_groups"),
                uuid_factory=uuid_factory,
            )
            return jsonify(response)
        except (ValueError, KeyError, TypeError):
            _LOGGER.warning('Offline migration generation rejected')
            return jsonify({'success': False, 'error': 'Invalid selection or stale draft; prepare and review again'}), 409

    @app.route('/api/migration/bundle', methods=['POST'])
    @limit_export_response
    def migration_bundle():
        payload = request.get_json(silent=True) or {}
        output = None
        try:
            output = artifact_file_for_app(app)
            artifact = MigrationArtifactsService(_deps()).build_fortigate_to_palo_alto_bundle(
                payload,
                _migration_source,
                envelope_verifier=verify_envelope,
                output=output,
            )
            return artifact_response(artifact)
        except ArtifactStorageBusyError as exc:
            if output is not None:
                output.close()
            return jsonify({'success': False, 'error': str(exc), 'error_code': 'export_storage_busy'}), 429
        except ArtifactSizeLimitError as exc:
            if output is not None:
                output.close()
            return jsonify({'success': False, 'error': str(exc)}), 413
        except ConflictError as exc:
            if output is not None:
                output.close()
            return jsonify({'success': False, 'error': str(exc)}), 422
        except ValueError:
            if output is not None:
                output.close()
            raise
        except Exception:
            if output is not None:
                output.close()
            _LOGGER.error('Migration bundle export failed')
            return jsonify({'success': False, 'error': 'Migration bundle export failed'}), 500

    @app.route('/api/migration/command-preview', methods=['POST'])
    def migration_command_preview():
        payload = request.get_json(silent=True) or {}
        try:
            return jsonify(
                MigrationArtifactsService(_deps()).build_command_preview(
                    payload,
                    envelope_verifier=verify_envelope,
                )
            )
        except ConflictError as exc:
            return jsonify({'success': False, 'error': str(exc)}), 422

    @app.route('/api/migration/download', methods=['POST'])
    def migration_download():
        payload = request.get_json(silent=True) or {}
        try:
            artifact = MigrationArtifactsService(_deps()).build_command_download(
                payload,
                envelope_verifier=verify_envelope,
            )
            return send_file(
                io.BytesIO(artifact.content),
                mimetype=artifact.mimetype,
                as_attachment=True,
                download_name=artifact.filename,
            )
        except ConflictError as exc:
            return jsonify({'success': False, 'error': str(exc)}), 422
