"""HTTP endpoints for the FortiGate to PAN-OS migration workflow."""

from __future__ import annotations

from functools import lru_cache
import io
import logging
import json
from time import perf_counter

from flask import jsonify, request, send_file

from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.errors import ConflictError
from fwmigrate.application.migration.approval import MigrationApprovalService
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.application.migration.artifacts import MigrationArtifactsService
from fwmigrate.application.migration.design import MigrationDesignService
from fwmigrate.application.migration.execution import MigrationExecutionService
from fwmigrate.application.migration.review import MigrationReviewService, TargetEvidenceContext
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import (
    _clone_preview,
    _require_complete_collection,
    analyze_request_source,
    build_app_dependencies,
    cached_migration_review,
    resolve_entry_source_text,
)

_LOGGER = logging.getLogger(__name__)
_SAFE_COLLECTION_ERROR = 'Migration requires a complete live collection; this source is PARTIAL or FAILED.'
_SAFE_TARGET_SOURCE_ERROR = 'Vendor-native source evidence is required'
_SAFE_DECISION_SOURCE_ERROR = 'Migration decisions belong to a different source configuration'


@lru_cache(maxsize=1)
def _app():
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


def confirm_interface_mappings(*args, **kwargs):
    """Defer importing interface mapping confirmation until first use."""
    return _app().confirm_interface_mappings(*args, **kwargs)


_TargetEvidenceContext = TargetEvidenceContext


def _target_evidence(payload):
    review_service = MigrationReviewService(build_app_dependencies(use_cache=True))
    app_mod = _app()
    if app_mod.draft_context('', workflow_mode=payload.get('workflow_mode'))['workflow_mode'] == 'OFFLINE_EXPORT':
        return None
    if (
        not payload.get('target_source')
        and not payload.get('target_source_digest')
        and not request.files.get('target_file')
    ):
        return None
    entry = analyze_request_source(payload, 'palo_alto', target=True, use_cache=True)
    return review_service.build_target_context(
        entry,
        workflow_mode=payload.get('workflow_mode'),
        target_device=payload.get('target_device'),
        source_text=resolve_entry_source_text(entry),
    )


def _build_migration_review_state(entry, payload, apply_deterministic=False):
    """Adapt request-owned evidence into the pair-specific review service."""
    review_service = MigrationReviewService(build_app_dependencies(use_cache=True))
    target_context = _target_evidence(payload)
    return review_service.build_fortigate_to_palo_alto_review(
        entry,
        previous_document=payload.get('decision_document'),
        target_context=target_context,
        reference_role=payload.get('reference_role'),
        apply_deterministic=apply_deterministic,
        include_configuration=payload.get('_deterministic_draft', False),
    )


def register_migration_routes(
    app,
    *,
    migration_planner_registry,
    object_reuse_classifier,
    uuid_factory,
) -> None:
    def _deps():
        return build_application_dependencies(
            base=build_app_dependencies(use_cache=True),
            migration_planners=migration_planner_registry,
            object_reuse_classifier=object_reuse_classifier,
        )

    def _migration_source(payload):
        entry = analyze_request_source(payload, 'fortigate', use_cache=True)
        _require_complete_collection(entry)
        return entry

    def _workspace_options(payload):
        # Only the new, source-only workspace contract is eligible. Older API
        # clients and reviewed documents with independent edits use the full path.
        if (payload.get("workspace_review") is not True
                or payload.get("workflow_mode") != "OFFLINE_EXPORT"
                or any(payload.get(key) is not None for key in (
                    "reference_role", "target_intent", "target_source",
                    "target_source_digest", "target_device"))):
            return None
        return {
            "workflow_mode": "OFFLINE_EXPORT",
            "draft_overrides": payload.get("draft_overrides", {}),
            "service_name_overrides": payload.get("service_name_overrides", {}),
            "conversion_settings": payload.get("conversion_settings", {}),
        }

    def _workspace_draft(entry, options, *, lookup_only=False):
        def build(analysis, values, source_digest):
            state, draft, _ = MigrationDesignService(_deps()).build_deterministic_state(
                values, entry, target_context_loader=_target_evidence,
                envelope_verifier=verify_envelope,
                include_presentation=False,
            )
            document = _app().build_decision_document(entry.source_digest, state["decisions"])
            document["draft_required"] = True
            # Retain only approval-relevant state; do not retain the cloned
            # analysis, review evidence, or redundant presentation data.
            return {"state": {"decisions": state["decisions"], "target_context": None},
                    "draft": draft, "document": document}
        return cached_migration_review(entry, options, build, lookup_only=lookup_only)

    def _approval_state(payload, entry, design_service):
        options = _workspace_options(payload)
        if options is not None:
            prepared = _workspace_draft(entry, options)
            # Compare the complete server-generated document in JSON form.
            # Modified/legacy documents must pass the original rebuild path.
            if json.dumps(payload.get("decision_document"), sort_keys=True) == json.dumps(prepared["document"], sort_keys=True):
                return prepared["state"], prepared["draft"], None
        return design_service.build_deterministic_state(
            payload, entry, target_context_loader=_target_evidence,
            envelope_verifier=verify_envelope,
        )

    @app.route('/api/migration/design/prepare', methods=['POST'])
    def prepare_migration_design():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError('A JSON object is required')
        entry = _migration_source(payload)
        options = _workspace_options(payload)
        if options is not None and payload.get("decision_document") is None:
            started = perf_counter()
            prepared = _workspace_draft(entry, options)
            response = jsonify({
                "success": True, "source_digest": entry.source_digest,
                "decisions": prepared["state"]["decisions"].to_dict(),
                "decision_document": prepared["document"],
                "draft": prepared["draft"].to_dict(),
            })
            _LOGGER.debug("offline PAN preparation %.1f ms, response %d bytes",
                          (perf_counter() - started) * 1000, response.calculate_content_length())
            return response
        response = MigrationDesignService(_deps()).prepare_fortigate_to_palo_alto_design(
            payload,
            entry,
            target_context_loader=_target_evidence,
            envelope_verifier=verify_envelope,
        )
        return jsonify(response)

    @app.route('/api/migration/design/approve', methods=['POST'])
    def approve_migration_design():
        try:
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            design_service = MigrationDesignService(_deps())
            entry = _migration_source(payload)
            result = MigrationApprovalService().approve_design(
                payload,
                entry,
                deterministic_state_builder=lambda p, e: _approval_state(p, e, design_service),
                envelope_verifier=verify_envelope,
            )
            return jsonify(result)
        except (ValueError, KeyError, TypeError):
            _LOGGER.warning('Migration design approval failed')
            return jsonify({'success': False, 'error': 'Invalid request or stale draft'}), 409

    @app.route('/api/migration/requirements', methods=['POST'])
    def migration_requirements():
        payload = request.get_json(silent=True) or request.form
        try:
            entry = _migration_source(payload)
            state = _build_migration_review_state(entry, payload)
            return jsonify(MigrationReviewService(_deps()).build_review_payload(entry, state))
        except (ValueError, KeyError, TypeError) as exc:
            _LOGGER.warning('Invalid migration requirements request')
            message = 'Invalid migration requirements request'
            if isinstance(exc, ValueError):
                if str(exc) == _SAFE_COLLECTION_ERROR:
                    message = _SAFE_COLLECTION_ERROR
                elif str(exc) == _SAFE_TARGET_SOURCE_ERROR:
                    message = _SAFE_TARGET_SOURCE_ERROR
            return jsonify({'success': False, 'error': message}), 400
        except Exception:
            _LOGGER.error('Migration requirements failed')
            return jsonify({'success': False, 'error': 'Migration requirements failed'}), 500

    @app.route('/api/migration/interfaces/confirm', methods=['POST'])
    def migration_interfaces_confirm():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('An interface confirmation request is required')
            entry = _migration_source(payload)
            response = MigrationReviewService(_deps()).confirm_fortigate_to_palo_alto_interfaces(
                payload,
                entry,
                target_context_loader=_target_evidence,
                envelope_verifier=verify_envelope,
                confirm_fn=confirm_interface_mappings,
            )
            return jsonify(response)
        except Exception as exc:
            if isinstance(exc, app_mod.InterfaceMappingConfirmationError):
                return jsonify({'success': False, 'error': 'Interface mapping confirmation failed.', 'errors': exc.errors}), 400
            if isinstance(exc, (ValueError, KeyError, TypeError)):
                return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400
            raise

    @app.route('/api/migration/decisions/approve', methods=['POST'])
    def approve_migration_decisions():
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict) or not isinstance(payload.get('decision_keys'), list) or not payload['decision_keys']:
                raise ValueError('decision_keys must be a non-empty array')
            if any(not isinstance(key, str) for key in payload['decision_keys']) or len(set(payload['decision_keys'])) != len(payload['decision_keys']):
                raise ValueError('decision_keys must contain unique strings')
            entry = _migration_source(payload)
            return jsonify(
                MigrationApprovalService().approve_decisions(
                    payload,
                    entry,
                    target_context_loader=_target_evidence,
                    cloned_analysis=_clone_preview(entry),
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/automation/run', methods=['POST'])
    def run_migration_automation():
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            return jsonify(
                MigrationExecutionService(_deps()).run_fortigate_to_palo_alto_automation(
                    payload,
                    entry,
                    target_context_loader=_target_evidence,
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/target-intent/import', methods=['POST'])
    def import_target_intent():
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            return jsonify(
                MigrationExecutionService(_deps()).import_target_intent(
                    payload,
                    entry,
                    target_context_loader=_target_evidence,
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/target-intent/export', methods=['POST'])
    def export_target_intent_document():
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            return jsonify(MigrationExecutionService(_deps()).export_target_intent(payload, entry))
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/rules/apply', methods=['POST'])
    def apply_migration_rule():
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            return jsonify(
                MigrationReviewService(_deps()).apply_migration_rule(
                    payload,
                    entry,
                    target_context_loader=_target_evidence,
                )
            )
        except (ValueError, KeyError, TypeError):
            _LOGGER.error('Invalid migration rule request')
            return jsonify({'success': False, 'error': 'Invalid migration rule request'}), 400
        except Exception:
            _LOGGER.error('Migration re-evaluation failed')
            return jsonify({'success': False, 'error': 'Migration re-evaluation failed'}), 500

    @app.route('/api/migration/mapping/import', methods=['POST'])
    def import_migration_mapping():
        import yaml

        try:
            raw_yaml = request.get_json(force=True).get('yaml', '')
            return jsonify(MigrationExecutionService(_deps()).import_mapping_yaml(raw_yaml))
        except (ValueError, TypeError, yaml.YAMLError):
            _LOGGER.warning('Invalid migration mapping payload')
            return jsonify({'success': False, 'error': 'Invalid migration mapping payload'}), 400
        except Exception:
            _LOGGER.error('Migration mapping import failed')
            return jsonify({'success': False, 'error': 'Migration mapping import failed'}), 500

    @app.route('/api/migration/decisions/export', methods=['POST'])
    def export_migration_decisions():
        payload = request.get_json(silent=True) or {}
        entry = _migration_source(payload)
        try:
            return jsonify(
                MigrationApprovalService().export_decisions(
                    payload,
                    entry,
                    cloned_analysis=_clone_preview(entry),
                    envelope_verifier=verify_envelope,
                )
            )
        except (ValueError, KeyError, TypeError):
            _LOGGER.warning("Failed to export migration decisions due to invalid input.")
            return jsonify({'success': False, 'error': 'Invalid decision document payload.'}), 400

    @app.route('/api/migration/decisions/import', methods=['POST'])
    def import_migration_decisions():
        payload = request.get_json(silent=True) or {}
        entry = _migration_source(payload)
        try:
            return jsonify(
                MigrationApprovalService().import_decisions(
                    payload,
                    entry,
                    envelope_verifier=verify_envelope,
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            _LOGGER.warning('Invalid migration decisions import request')
            message = (
                _SAFE_DECISION_SOURCE_ERROR
                if isinstance(exc, ValueError) and str(exc) == _SAFE_DECISION_SOURCE_ERROR
                else 'Invalid decision document'
            )
            return jsonify({'success': False, 'error': message}), 400

    def _retained_offline_plan(entry, approval):
        context = approval["context"]
        if context.get("workflow_mode") != "OFFLINE_EXPORT" or context.get("reference_role") is not None:
            return None
        options = {"workflow_mode": "OFFLINE_EXPORT",
                   "draft_overrides": context.get("overrides", {}),
                   "service_name_overrides": context.get("service_names", {}),
                   "conversion_settings": context.get("conversion_settings", {})}
        retained = _workspace_draft(entry, options, lookup_only=True)
        if retained is None or retained["draft"].to_dict()["digest"] != approval.get("draft_digest"):
            return None
        return retained["draft"]

    @app.route('/api/migrate', methods=['POST'])
    def migrate():
        """Plan the supported FortiGate to Palo Alto configuration."""
        payload = request.get_json(silent=True) or request.form
        source_vendor = payload.get('source_vendor', 'fortigate')
        target_vendor = payload.get('target_vendor', 'palo_alto')
        if not isinstance(source_vendor, str) or not isinstance(target_vendor, str):
            return jsonify({'success': False, 'error': 'source_vendor and target_vendor must be strings'}), 400
        if (source_vendor.casefold(), target_vendor.casefold()) != ('fortigate', 'palo_alto'):
            return jsonify({'success': False, 'error': 'Only fortigate -> palo_alto is supported'}), 400

        try:
            entry = _migration_source(payload)
            response = MigrationExecutionService(_deps()).execute_fortigate_to_palo_alto(
                payload,
                entry,
                source_vendor=source_vendor,
                target_vendor=target_vendor,
                target_context_loader=_target_evidence,
                uuid_factory=uuid_factory,
                envelope_verifier=verify_envelope,
                prepared_plan_loader=lambda approval: _retained_offline_plan(entry, approval),
            )
            return jsonify(response)
        except (ValueError, KeyError, TypeError) as exc:
            _LOGGER.warning('Migration request validation failed')
            message = safe_validation_message(exc, 'Invalid migration request')
            return jsonify({'success': False, 'error': message}), 400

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
