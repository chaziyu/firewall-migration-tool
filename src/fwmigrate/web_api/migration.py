"""HTTP endpoints for the FortiGate to PAN-OS migration workflow."""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
import io
import json
import logging
import time
import zipfile

from flask import jsonify, request, send_file

from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.artifact_signing import verify_artifact, verify_envelope
from fwmigrate.web_support.request_source import (
    _clone_preview,
    _require_complete_collection,
    analyze_request_source,
)

from fwmigrate.web_support.public_errors import safe_validation_message

_LOGGER = logging.getLogger(__name__)
_SAFE_COLLECTION_ERROR = 'Migration requires a complete live collection; this source is PARTIAL or FAILED.'
_SAFE_TARGET_SOURCE_ERROR = 'Vendor-native source evidence is required'
_SAFE_DECISION_SOURCE_ERROR = 'Migration decisions belong to a different source configuration'


@lru_cache(maxsize=1)
def _app():
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


@lru_cache(maxsize=1)
def _fingerprint():
    import fwmigrate.vendors.palo_alto.config_fingerprint as mod

    return mod


def confirm_interface_mappings(*args, **kwargs):
    """Defer importing interface mapping confirmation until first use."""
    return _app().confirm_interface_mappings(*args, **kwargs)


@dataclass(frozen=True)
class _TargetEvidenceContext:
    analysis: object
    source_digest: str
    devices: tuple[str, ...]
    selected_device: str | None
    baseline_sha256: str

    @property
    def metadata(self):
        app_mod = _app()
        fp_mod = _fingerprint()
        return {"vendor": "palo_alto", "config_digest": self.source_digest, "device": self.selected_device,
                "serial": app_mod.target_serial(self.analysis, self.selected_device),
                "baseline_sha256": self.baseline_sha256, "baseline_format": fp_mod.BASELINE_FORMAT}


def _target_evidence(payload):
    app_mod = _app()
    if app_mod.draft_context('', workflow_mode=payload.get('workflow_mode'))['workflow_mode'] == 'OFFLINE_EXPORT':
        return None
    if not payload.get('target_source') and not request.files.get('target_file'):
        return None
    entry = analyze_request_source(payload, 'palo_alto', target=True)
    analysis = _clone_preview(entry)
    devices = app_mod.target_devices(analysis)
    selected = payload.get('target_device') or (devices[0] if len(devices) == 1 else None)
    if selected and selected not in devices:
        raise ValueError('Selected target device is not in the uploaded PAN-OS configuration')
    return _TargetEvidenceContext(analysis, entry.source_digest, tuple(devices), selected,
                                  _fingerprint().destination_fingerprint(entry.evidence['source_text']))


def _build_migration_review_state(entry, payload, apply_deterministic=False):
    """Adapt request-owned evidence into the pair-specific review service."""
    _require_complete_collection(entry)
    analysis = _clone_preview(entry)
    prior = payload.get('decision_document')
    target_context = _target_evidence(payload)
    target_metadata = target_context.metadata if target_context else None
    state = _app().build_review_state(
        analysis.extracted.config,
        analysis.derived,
        entry.source_digest,
        previous_document=prior,
        target=target_context.analysis if target_context and payload.get('reference_role') != 'TEMPLATE' else None,
        target_device=target_context.selected_device if target_context and payload.get('reference_role') != 'TEMPLATE' else None,
        target_metadata=target_metadata if payload.get('reference_role') != 'TEMPLATE' else None,
        target_device_count=len(target_context.devices) if target_context else 0,
        apply_deterministic=apply_deterministic,
        include_configuration=payload.get('_deterministic_draft', False),
    )
    return {'analysis': analysis, 'target_context': target_context, **state}


def register_migration_routes(
    app,
    *,
    migration_planner_registry,
    object_reuse_classifier,
    uuid_factory,
) -> None:
    def _migration_source(payload):
        entry = analyze_request_source(payload, 'fortigate')
        _require_complete_collection(entry)
        return entry

    def _request_artifact(payload):
        artifact = payload.get('artifact')
        rendered = verify_artifact(artifact)
        document = artifact.get('decision_document')
        if not isinstance(document, dict):
            raise ValueError('A migration artifact is required')
        approval = verify_envelope(document.get('design_approval'))
        _app().validate_artifact_approval(rendered, document, approval)
        return rendered

    def _decision_approval_snapshot(decisions):
        fields = ('value', 'review_state', 'approved_operation', 'approval_context',
                  'evidence_source', 'evidence_type', 'evidence_value', 'target_object',
                  'evidence_target_digest', 'evidence_target_device')
        result = {}
        for row in decisions.decisions:
            data = row.to_dict()
            result[row.key] = {field: data[field] for field in fields}
        return result

    def _reviewed_design_document(payload, entry, *, strict=False):
        app_mod = _app()
        document = payload.get('decision_document')
        if not isinstance(document, dict):
            return document, None
        decisions = app_mod.load_decision_document(document, entry.source_digest)
        approval = document.get('design_approval')
        if approval is None:
            if any(row.approved_operation for row in decisions.decisions):
                raise ValueError('Draft operations require a signed engineer approval')
            return document, None
        verify_envelope(approval)
        if approval.get('envelope_type') != 'pan_design_approval':
            raise ValueError('A signed design approval is required')
        bound = approval['context']
        target_context = _target_evidence({**payload, 'workflow_mode': payload.get('workflow_mode', bound.get('workflow_mode'))})
        context = app_mod.draft_context(entry.source_digest, target_context.metadata if target_context else None,
            payload.get('reference_role', bound['reference_role']),
            target_context.selected_device if target_context else None,
            payload.get('target_intent', bound['intent']),
            payload.get('workflow_mode', bound.get('workflow_mode')),
            payload.get('conversion_settings', bound.get('conversion_settings')))
        context['overrides'] = payload.get('draft_overrides', bound.get('overrides', {}))
        if 'service_names' in bound or 'service_name_overrides' in payload:
            context['service_names'] = payload.get('service_name_overrides', bound.get('service_names', {}))
        current = _decision_approval_snapshot(decisions)
        stale = not app_mod.approval_is_current(approval) or context != bound or current != approval.get('decisions')
        if stale:
            if strict:
                raise ValueError('Approved design is stale or modified; prepare and review it again')
            decisions = app_mod.PANMigrationDecisionSet(tuple(replace(row, value=None,
                review_state=app_mod.PANDecisionReviewState.PENDING, approved_operation=None, approval_context=None,
                evidence_source=None, evidence_type=None, evidence_value=None, target_object=None)
                if row.approved_operation or row.approval_context else row for row in decisions.decisions))
            return app_mod.build_decision_document(entry.source_digest, decisions), None
        return document, approval

    def _deterministic_state(payload, entry):
        document, approval = _reviewed_design_document(payload, entry)
        bound = (approval or {}).get('context', {})
        payload = {**payload, 'decision_document': document,
                   '_deterministic_draft': True,
                   'reference_role': payload.get('reference_role', bound.get('reference_role')),
                   'workflow_mode': payload.get('workflow_mode', bound.get('workflow_mode'))}
        state = _build_migration_review_state(entry, payload)
        target_context = state['target_context']
        draft = _app().build_deterministic_draft(state['analysis'].extracted.config, state['analysis'].derived,
            state['decisions'], source_digest=entry.source_digest,
            target=target_context.analysis if target_context else None,
            target_device=target_context.selected_device if target_context else None,
            reference=target_context.metadata if target_context else None,
            reference_role=payload.get('reference_role'),
            intent=payload.get('target_intent', bound.get('intent')),
            overrides=payload.get('draft_overrides', bound.get('overrides')),
            service_names=payload.get('service_name_overrides', bound.get('service_names')),
            conversion_settings=payload.get('conversion_settings', bound.get('conversion_settings')),
            workflow_mode=payload.get('workflow_mode'), requirements=state['requirements'],
            source_inventory=state['analysis'].extracted.source_objects)
        return state, draft, approval

    @app.route('/api/migration/design/prepare', methods=['POST'])
    def prepare_migration_design():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError('A JSON object is required')
        entry = _migration_source(payload)
        state, draft, approval = _deterministic_state(payload, entry)
        response = _migration_review_payload(entry, state)
        response['draft'] = draft.to_dict()
        response['approval_readiness'] = {'current': bool(approval), 'expires_at': approval.get('expires_at') if approval else None}
        response['decision_document']['draft_required'] = True
        if approval:
            response['decision_document']['design_approval'] = approval
        return jsonify(response)

    @app.route('/api/migration/design/approve', methods=['POST'])
    def approve_migration_design():
        app_mod = _app()
        try:
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            signed = verify_envelope(payload.get('draft'))
            if signed.get('envelope_type') != 'pan_migration_draft':
                raise ValueError('A signed deterministic draft is required')
            entry = _migration_source(payload)
            state, draft, previous_approval = _deterministic_state(payload, entry)
            body = draft.to_dict()
            if signed.get('digest') != body['digest'] or payload.get('draft_digest') != body['digest']:
                raise ValueError('Draft is stale; prepare and review the current configuration')
            selected = payload.get('selected_groups')
            confirmed = app_mod.approve_draft(state['decisions'], draft, selected,
                approved_groups=tuple('item:' + key for key in (previous_approval or {}).get('configuration', {})))
            selected = set(selected)
            approved_rows = dict((previous_approval or {}).get('configuration', {}))
            approved_rows.update({row['item_key']: row for row in body['configuration'] if row['group_key'] in selected})
            # Bind the exact approved operations, values, scope, evidence and dependency context.
            approval = {'envelope_type': 'pan_design_approval', 'context': body['context'],
                'draft_digest': body['digest'], 'configuration': approved_rows,
                'expires_at': time.time() + app_mod.DESIGN_APPROVAL_TTL_SECONDS,
                'decisions': _decision_approval_snapshot(confirmed)}
            document = app_mod.build_decision_document(entry.source_digest, confirmed,
                state['target_context'].metadata if state['target_context'] and body['context']['reference_role'] == 'DESTINATION' else None)
            document['design_approval'] = approval
            document['draft_required'] = True
            return jsonify({'success': True, 'approved_count': len(selected), 'decision_document': document,
                            'decisions': confirmed.to_dict()})
        except (ValueError, KeyError, TypeError):
            _LOGGER.warning('Migration design approval failed')
            return jsonify({'success': False, 'error': 'Invalid request or stale draft'}), 409


    def _migration_review_payload(entry, state):
        app_mod = _app()
        target_context = state['target_context']
        target = target_context.analysis if target_context else None
        decisions = state['decisions']
        return {'success': True, 'source_digest': entry.source_digest, 'requirements': state['requirements'],
                        'decisions': decisions.to_dict(),
                        'design_session': state['design_session'].to_dict(),
                        'decision_document': {**app_mod.build_decision_document(entry.source_digest, decisions,
                                                                 target_context.metadata if target_context else None), 'draft_required': True},
                        'target_devices': list(target_context.devices) if target_context else [],
                        'target_device': state['target_device'],
                        'target_device_metadata': app_mod.target_device_metadata(target) if target else [],
                        'decision_context': state['review_context'],
                        'decision_candidates': state['decision_candidates'],
                        **state['review_workflow'],
                        'target_warnings': state['target_warnings'],
                        'target_findings': [item.to_dict() for item in state['target_findings']],
                        'decision_evidence': state['decision_evidence'],
                        'auto_decisions': state['auto_decisions'],
                        'evidence_summary': app_mod.evidence_summary(decisions, state['decision_evidence']),
                        'target_evidence': target_context.metadata if target_context else None,
                        'target_evidence_changed': state['target_evidence_changed'],
                        'invalidated_target_decisions': list(state['invalidated_target_decisions']),
                        'recommendations': [item.to_dict() for item in state['recommendations']]}

    @app.route('/api/migration/requirements', methods=['POST'])
    def migration_requirements():
        payload = request.get_json(silent=True) or request.form
        try:
            entry = _migration_source(payload)
            state = _build_migration_review_state(entry, payload)
            return jsonify(_migration_review_payload(entry, state))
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
            _require_complete_collection(entry)
            analysis = _clone_preview(entry)
            document, approval = _reviewed_design_document(payload, entry, strict=True)
            if approval:
                # Manual allocation revokes operation approval, not the engineer's mapping values.
                decisions = app_mod.load_decision_document(document, entry.source_digest)
                decisions = app_mod.PANMigrationDecisionSet(tuple(replace(row, approved_operation=None,
                    approval_context=None) for row in decisions.decisions))
                document = app_mod.build_decision_document(entry.source_digest, decisions, document.get('target_evidence'))
            role = payload.get('reference_role', (approval or {}).get('context', {}).get('reference_role'))
            target_context = _target_evidence(payload)
            role = app_mod.draft_context(entry.source_digest, target_context.metadata if target_context else None, role)['reference_role']
            destination = target_context if role != 'TEMPLATE' else None
            if role == 'TEMPLATE':
                reviewed_reference = target_context.metadata if target_context else None
                if payload.get('reviewed_target_evidence') != reviewed_reference:
                    raise app_mod.InterfaceMappingConfirmationError('Target evidence changed; refresh and review the mappings again.')
                decisions, _ = app_mod.reconcile_target_evidence(app_mod.load_decision_document(document, entry.source_digest), None)
                document = {**document, **app_mod.build_decision_document(entry.source_digest, decisions)}
                document.pop('target_evidence', None)
            state = confirm_interface_mappings(
                analysis.extracted.config, analysis.derived, entry.source_digest,
                previous_document=document, selections=payload.get('selections'),
                reviewed_target_evidence=None if role == 'TEMPLATE' else payload.get('reviewed_target_evidence'),
                target=destination.analysis if destination else None,
                target_device=destination.selected_device if destination else None,
                target_metadata=destination.metadata if destination else None,
                target_device_count=len(target_context.devices) if target_context else 0,
            )
            response = _migration_review_payload(entry, {'target_context': target_context, **state})
            response['decision_document']['draft_required'] = True
            return jsonify(response)
        except Exception as exc:
            if isinstance(exc, app_mod.InterfaceMappingConfirmationError):
                return jsonify({'success': False, 'error': 'Interface mapping confirmation failed.', 'errors': exc.errors}), 400
            if isinstance(exc, (ValueError, KeyError, TypeError)):
                return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400
            raise

    @app.route('/api/migration/decisions/approve', methods=['POST'])
    def approve_migration_decisions():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict) or not isinstance(payload.get('decision_keys'), list) or not payload['decision_keys']:
                raise ValueError('decision_keys must be a non-empty array')
            if any(not isinstance(key, str) for key in payload['decision_keys']) or len(set(payload['decision_keys'])) != len(payload['decision_keys']):
                raise ValueError('decision_keys must contain unique strings')
            entry = _migration_source(payload)
            previous = app_mod.load_decision_document(payload.get('decision_document'), entry.source_digest)
            analysis = _clone_preview(entry)
            target_context = _target_evidence(payload)
            previous, invalidated_target_decisions = app_mod.reconcile_target_evidence(
                previous,
                target_context.metadata if target_context else None,
            )
            target = target_context.analysis if target_context else None
            device = target_context.selected_device if target_context else None
            results = app_mod.auto_review_results(analysis.extracted.config, analysis.derived, previous, target, device)
            by_key = {item.key: item for item in previous.decisions}
            for key in payload['decision_keys']:
                result = results.get(key)
                if result is None or result.get('status') not in {'VERIFIED', 'DERIVED'} or not result.get('value'):
                    raise ValueError(f'Decision {key!r} is no longer VERIFIED or DERIVED')
            for key in payload['decision_keys']:
                uses_target = bool(results[key].get('uses_target_evidence'))
                if uses_target:
                    identity = app_mod.target_evidence_identity(target_context.metadata if target_context else None)
                    if identity is None or identity[1] is None:
                        raise ValueError('Target-backed approval requires a selected PAN-OS device')
                    target_digest, evidence_device = identity
                else:
                    target_digest, evidence_device = None, None
                by_key[key] = replace(
                    by_key[key],
                    value=results[key]['value'],
                    review_state=app_mod.PANDecisionReviewState.CONFIRMED,
                    evidence_source='ENGINEER',
                    evidence_type='APPROVED_AUTO_REVIEW',
                    evidence_value=results[key]['status'],
                    target_object=results[key]['value'],
                    evidence_target_digest=target_digest,
                    evidence_target_device=evidence_device,
                )
            decisions = app_mod.PANMigrationDecisionSet(tuple(sorted(by_key.values(), key=lambda item: item.key)))
            return jsonify({'success': True, 'approved_count': len(payload['decision_keys']),
                'decisions': decisions.to_dict(), 'decision_document': {**app_mod.build_decision_document(entry.source_digest, decisions,
                    target_context.metadata if target_context else None), 'draft_required': True},
                'invalidated_target_decisions': list(invalidated_target_decisions)})
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/automation/run', methods=['POST'])
    def run_migration_automation():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            enabled = payload.get('enabled_policies', [])
            if not isinstance(enabled, list) or any(not isinstance(item, str) for item in enabled):
                raise ValueError('enabled_policies must be an array of policy names')
            enabled = tuple(app_mod.AutomationPolicy(item) for item in enabled)
            if len(set(enabled)) != len(enabled):
                raise ValueError('enabled_policies must contain unique policy names')
            entry = _migration_source(payload)
            document = payload.get('decision_document')
            decisions = app_mod.load_decision_document(document, entry.source_digest)
            analysis = _clone_preview(entry)
            target_context = _target_evidence(payload)
            decisions, invalidated_target_decisions = app_mod.reconcile_target_evidence(
                decisions,
                target_context.metadata if target_context else None,
            )
            result = app_mod.run_automation_until_stable(
                analysis.extracted.config, analysis.derived, decisions,
                target_context.analysis if target_context else None,
                target_context.selected_device if target_context else None,
                target_evidence=target_context.metadata if target_context else None,
                enabled_policies=enabled,
            )
            return jsonify({'success': True, 'decisions': result.decisions.to_dict(),
                'decision_document': {**app_mod.build_decision_document(entry.source_digest, result.decisions,
                    target_context.metadata if target_context else None), 'draft_required': True},
                'audit': list(result.audit), 'iterations': result.iterations, 'stable': result.stable,
                'invalidated_target_decisions': list(invalidated_target_decisions)})
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/target-intent/import', methods=['POST'])
    def import_target_intent():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            document = payload.get('decision_document')
            previous = app_mod.load_decision_document(document, entry.source_digest) if document else None
            analysis = _clone_preview(entry)
            requirements = app_mod.build_mapping_requirements(analysis.extracted.config, analysis.derived)
            target_context = _target_evidence(payload)
            target_metadata = target_context.metadata if target_context else None
            decisions = app_mod.build_decision_set(analysis.extracted.config, analysis.derived, requirements, previous)
            decisions, invalidated_target_decisions = app_mod.reconcile_target_evidence(decisions, target_metadata)
            decisions = app_mod.apply_target_intent(analysis.extracted.config, decisions, payload.get('intent', payload.get('yaml', {})))
            target = target_context.analysis if target_context else None
            device = target_context.selected_device if target_context else None
            automation = app_mod.run_automation_until_stable(
                analysis.extracted.config, analysis.derived, decisions,
                target, device, target_evidence=target_metadata,
                enabled_policies=payload.get('enabled_policies', ()),
            )
            decisions = automation.decisions
            auto = app_mod.auto_review_results(analysis.extracted.config, analysis.derived, decisions, target, device)
            return jsonify({'success': True, 'decisions': decisions.to_dict(),
                'decision_document': {**app_mod.build_decision_document(entry.source_digest, decisions,
                    target_context.metadata if target_context else None), 'draft_required': True}, 'auto_decisions': auto,
                'target_intent': app_mod.export_target_intent(decisions), 'automation_audit': list(automation.audit),
                'automation_stable': automation.stable,
                'invalidated_target_decisions': list(invalidated_target_decisions)})
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/target-intent/export', methods=['POST'])
    def export_target_intent_document():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            entry = _migration_source(payload)
            decisions = app_mod.load_decision_document(payload.get('decision_document'), entry.source_digest)
            return jsonify({'success': True, 'yaml': app_mod.export_target_intent(decisions)})
        except (ValueError, KeyError, TypeError) as exc:
            return jsonify({'success': False, 'error': safe_validation_message(exc, 'Invalid migration request')}), 400

    @app.route('/api/migration/rules/apply', methods=['POST'])
    def apply_migration_rule():
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError('A JSON object is required')
            if payload.get('rule_type') == 'REPEATED_ZONE_ACTION':
                entry = _migration_source(payload)
                document = payload.get('decision_document')
                previous = app_mod.load_decision_document(document, entry.source_digest)
                analysis = _clone_preview(entry)
                decisions = app_mod.apply_repeated_zone_action(analysis.extracted.config, previous,
                    source_vdom=payload.get('source_vdom'), source_zone=payload.get('source_zone'),
                    value=payload.get('value'), apply_to=payload.get('apply_to'))
                return jsonify({'success': True, 'applied_count': len(payload['apply_to']),
                    'decision_document': {**app_mod.build_decision_document(entry.source_digest, decisions,
                        document.get('target_evidence')), 'draft_required': True}})
            try:
                raw_rule_type = payload.get('rule_type')
                rule_type = app_mod.MigrationRuleType.ZONE_TO_MEMBERS if raw_rule_type == 'APPLY_ZONE_TO_MEMBERS' else app_mod.MigrationRuleType(raw_rule_type)
            except ValueError as exc:
                raise ValueError('Unsupported migration rule') from exc
            entry = _migration_source(payload)
            document = payload.get('decision_document')
            previous = app_mod.load_decision_document(document, entry.source_digest)
            analysis = _clone_preview(entry)
            affected = app_mod.rule_affected_decision_keys(analysis.extracted.config, previous, rule_type,
                                                   payload.get('source_key'))
            apply_to = payload.get('apply_to')
            if not isinstance(apply_to, list) or not apply_to or any(not isinstance(key, str) for key in apply_to):
                raise ValueError('apply_to must be a non-empty array of decision keys')
            if len(set(apply_to)) != len(apply_to) or not set(apply_to) <= set(affected):
                raise ValueError('apply_to contains a decision outside the current server-validated rule scope')
            if rule_type == app_mod.MigrationRuleType.ZONE_TO_MEMBERS:
                decisions = app_mod.apply_zone_to_members(analysis.extracted.config, previous,
                    source_key=payload.get('source_key'), value=payload.get('value'), apply_to=apply_to)
                return jsonify({'success': True, 'applied_count': len(apply_to),
                    'decision_document': {**app_mod.build_decision_document(entry.source_digest, decisions,
                        document.get('target_evidence')), 'draft_required': True}})
            target_context = _target_evidence(payload)
            results = app_mod.classify_auto_decisions(analysis.extracted.config, analysis.derived, previous,
                target_context.analysis if target_context else None,
                target_context.selected_device if target_context else None)
            return jsonify({'success': True, 're_evaluated_count': len(apply_to),
                'auto_decisions': {key: results.get(key, {'status': 'MANUAL'}) for key in apply_to},
                'decision_document': {**app_mod.build_decision_document(entry.source_digest, previous,
                    target_context.metadata if target_context else document.get('target_evidence')), 'draft_required': True}})
        except (ValueError, KeyError, TypeError):
            _LOGGER.error('Invalid migration rule request')
            return jsonify({'success': False, 'error': 'Invalid migration rule request'}), 400
        except Exception:
            _LOGGER.error('Migration re-evaluation failed')
            return jsonify({'success': False, 'error': 'Migration re-evaluation failed'}), 500

    @app.route('/api/migration/mapping/import', methods=['POST'])
    def import_migration_mapping():
        app_mod = _app()
        try:
            import yaml
            mapping = yaml.safe_load(request.get_json(force=True).get('yaml', '')) or {}
            if not isinstance(mapping, dict):
                raise ValueError('Mapping YAML must contain an object')
            app_mod.PANMigrationOptions(**mapping)
            return jsonify({'success': True, 'mapping': mapping})
        except (ValueError, TypeError, yaml.YAMLError):
            _LOGGER.warning('Invalid migration mapping payload')
            return jsonify({'success': False, 'error': 'Invalid migration mapping payload'}), 400
        except Exception:
            _LOGGER.error('Migration mapping import failed')
            return jsonify({'success': False, 'error': 'Migration mapping import failed'}), 500

    @app.route('/api/migration/decisions/export', methods=['POST'])
    def export_migration_decisions():
        app_mod = _app()
        payload = request.get_json(silent=True) or {}
        entry = _migration_source(payload)
        try:
            serialized = payload.get('decision_document', payload.get('decisions'))
            if serialized is None:
                analysis = _clone_preview(entry)
                requirements = app_mod.build_mapping_requirements(analysis.extracted.config, analysis.derived)
                decision_set = app_mod.build_decision_set(analysis.extracted.config, analysis.derived, requirements)
            elif isinstance(serialized, dict) and 'format_version' in serialized:
                decision_set = app_mod.load_decision_document(serialized, entry.source_digest)
            else:
                decision_set = app_mod.PANMigrationDecisionSet.from_dict(
                    serialized if isinstance(serialized, dict) else {'decisions': serialized}
                )
            target_evidence = serialized.get('target_evidence') if isinstance(serialized, dict) else None
            document = app_mod.build_decision_document(entry.source_digest, decision_set, target_evidence)
            if isinstance(serialized, dict) and serialized.get('design_approval'):
                verify_envelope(serialized['design_approval'])
                document['design_approval'] = serialized['design_approval']
                document['draft_required'] = True
            return jsonify({'success': True, 'document': document})
        except (ValueError, KeyError, TypeError):
            _LOGGER.warning("Failed to export migration decisions due to invalid input.")
            return jsonify({'success': False, 'error': 'Invalid decision document payload.'}), 400

    @app.route('/api/migration/decisions/import', methods=['POST'])
    def import_migration_decisions():
        app_mod = _app()
        payload = request.get_json(silent=True) or {}
        entry = _migration_source(payload)
        try:
            decision_set = app_mod.load_decision_document(payload.get('document'), entry.source_digest)
            target_evidence = (payload.get('document') or {}).get('target_evidence') if isinstance(payload.get('document'), dict) else None
            document = app_mod.build_decision_document(entry.source_digest, decision_set, target_evidence)
            if payload['document'].get('design_approval'):
                verify_envelope(payload['document']['design_approval'])
                document['design_approval'] = payload['document']['design_approval']
                document['draft_required'] = True
            return jsonify({'success': True, 'decision_document': document,
                            'decisions': decision_set.to_dict(), 'mapping': app_mod.options_mapping(decision_set.to_options())})
        except (ValueError, KeyError, TypeError) as exc:
            _LOGGER.warning('Invalid migration decisions import request')
            message = ('Migration decisions belong to a different source configuration'
                       if isinstance(exc, ValueError) and str(exc) == _SAFE_DECISION_SOURCE_ERROR
                       else 'Invalid decision document')
            return jsonify({'success': False, 'error': message}), 400

    @app.route('/api/migrate', methods=['POST'])
    def migrate():
        """Plan the supported FortiGate to Palo Alto configuration."""
        app_mod = _app()
        payload = request.get_json(silent=True) or request.form
        source_vendor = payload.get('source_vendor', 'fortigate')
        target_vendor = payload.get('target_vendor', 'palo_alto')
        if not isinstance(source_vendor, str) or not isinstance(target_vendor, str):
            return jsonify({'success': False, 'error': 'source_vendor and target_vendor must be strings'}), 400
        if (source_vendor.casefold(), target_vendor.casefold()) != ('fortigate', 'palo_alto'):
            return jsonify({'success': False, 'error': 'Only fortigate -> palo_alto is supported'}), 400

        try:
            entry = _migration_source(payload)
            analysis = entry.analysis

            _require_complete_collection(entry)
            serialized, design_approval = _reviewed_design_document(payload, entry, strict=True)
            if design_approval is None:
                raise ValueError('Review and approve the deterministic draft before building an artifact')
            decision_set = app_mod.load_decision_document(serialized, entry.source_digest)

            target_context = _target_evidence({**payload, 'workflow_mode': payload.get('workflow_mode', design_approval['context']['workflow_mode'])})
            target_evidence_changed = app_mod.target_evidence_changed((serialized.get('target_evidence') if isinstance(serialized, dict) else None), (target_context.metadata if target_context else None))
            target = target_context.analysis if target_context else None
            target_device = target_context.selected_device if target_context else None
            if design_approval['context']['reference_role'] != 'DESTINATION':
                target, target_device = None, None
            if payload.get('automation_mode', 'REVIEW_ONLY') != 'REVIEW_ONLY':
                raise ValueError('Approved designs require REVIEW_ONLY planning')
            automation_mode = app_mod.PANAutomationMode.REVIEW_ONLY

            result = app_mod.run_migration_pipeline(
                analysis.extracted.config,
                analysis.derived,
                decisions=decision_set,
                options=app_mod.PANMigrationOptions(service_names=design_approval['context'].get('service_names', {}),
                    conversion_settings=design_approval['context'].get('conversion_settings', {})),
                target=target,
                target_device=target_device,
                target_evidence=target_context.metadata if target_context else None,
                automation_mode=automation_mode,
                source_digest=entry.source_digest,
                planner=migration_planner_registry.get(source_vendor, target_vendor),
                target_object_reuse_classifier=object_reuse_classifier,
                approved_item_keys=set(design_approval['configuration']),
                source_inventory=analysis.extracted.source_objects,
                workflow_mode=design_approval['context']['workflow_mode'],
            )
            app_mod.validate_approved_plan(result.plan, design_approval)
            target_evidence_changed = target_evidence_changed or bool(result.invalidated_target_decisions)
            decision_set = result.decisions
            mapping = app_mod.options_mapping(result.options)
            safe_target_evidence = target_context.metadata if target_context else None
            decision_document = app_mod.build_decision_document(entry.source_digest, decision_set, safe_target_evidence)
            decision_document['design_approval'] = design_approval
            decision_evidence = app_mod.decision_evidence(decision_set, result.target_findings)

            rendered = replace(result.rendered, report={
                **result.rendered.report,
                'source': {'vendor': 'fortigate', 'digest': entry.source_digest},
                'target_evidence': safe_target_evidence,
                'approved_design_digest': design_approval['draft_digest'],
                'workflow_mode': design_approval['context']['workflow_mode'],
                'destination_verified': bool(design_approval['context']['reference_role'] == 'DESTINATION'
                                             and target is not None and target_device),
                'review': {
                    'target_evidence_changed': target_evidence_changed,
                    'invalidated_target_decisions': list(result.invalidated_target_decisions),
                    'target_findings': [item.to_dict() for item in result.target_findings],
                    'target_plan_findings': [item.to_dict() for item in result.target_plan_findings],
                    'target_object_reuse': list(result.target_object_reuse),
                    'decision_evidence': decision_evidence,
                    'evidence_summary': app_mod.evidence_summary(decision_set, decision_evidence),
                    'support_guidance': [item.to_dict() for item in result.support_guidance],
                    'recommendations': [item.to_dict() for item in result.recommendations],
                    'automation_audit': list(result.automation_audit),
                },
            })
            plan_status = result.artifact_status
            workflow_mode = design_approval['context']['workflow_mode']
            if workflow_mode != 'OFFLINE_EXPORT' and not rendered.report['destination_verified']:
                plan_status = 'PARTIAL'
                rendered = replace(rendered, report={**rendered.report, 'plan_status': plan_status})
            try:
                app_mod.deployment_serial(rendered, decision_document, design_approval)
                deployment_eligibility = {'eligible': True, 'reason': None}
            except app_mod.ArtifactEligibilityError as exc:
                deployment_eligibility = {'eligible': False,
                    'reason': app_mod.ARTIFACT_ELIGIBILITY_MESSAGES.get(exc.reason_code,
                        'Artifact is not eligible; review approval and try again.')}
            rendered = replace(rendered, report={**rendered.report, 'deployment_eligibility': deployment_eligibility,
                'readiness': {'approval': {'current': True, 'expires_at': design_approval['expires_at']},
                    'export': {'status': 'NO_CHANGES' if plan_status == 'READY_NO_CHANGES' else plan_status,
                               'command_count': len(rendered.commands)},
                    'migration': {'complete': plan_status in {'READY', 'READY_NO_CHANGES'}},
                    'destination': {'verified': rendered.report['destination_verified'],
                        'collisions': 'ASSESSED' if rendered.report['destination_verified'] else 'UNVERIFIED',
                        'hardware_compatibility': 'UNVERIFIED', 'licensing': 'UNVERIFIED'},
                    'deployment': deployment_eligibility},
                'issues': [item.to_dict() for item in result.support_guidance]})
            artifact_id = uuid_factory().hex
            artifact = {
                'artifact_id': artifact_id, 'commands': list(rendered.commands),
                'command_count': len(rendered.commands), 'command_sha256': rendered.report['command_sha256'],
                'report': rendered.report, 'decision_document': decision_document, 'mapping': mapping,
            }

            counts = rendered.report['counts']
            render_counts = rendered.report['render_dispositions']
            mapping_codes = {
                'missing_vsys_mapping', 'missing_target_vsys',
                'missing_virtual_router', 'missing_route_interface',
                'missing_nat_zone', 'missing_nat_interface',
            }
            missing = [
                issue for issue in rendered.report['issue_summary']
                if issue['code'] in mapping_codes
                or 'missing target' in issue['message'].lower()
                or 'missing palo alto vsys mapping' in issue['message'].lower()
            ]
            issue_messages = {item['code']: item['message'] for item in rendered.report['issue_summary']}
            reasons = []
            for item in rendered.report['items']:
                if item['render_disposition'] != 'BLOCK' and item['command_renderable']:
                    continue
                for code in item['render_blockers']:
                    reasons.append({
                        'code': code,
                        'message': issue_messages.get(code, code.replace('_', ' ').capitalize()),
                        'source_vdom': item['source_vdom'],
                        'source_kind': item['source_kind'],
                        'source_name': item['source_name'],
                        'target_name': item['target_name'],
                    })
            reasons.extend({
                'code': finding.code,
                'message': finding.message,
                'source_vdom': finding.source_vdom,
                'source_kind': finding.source_kind,
                'source_name': finding.source_name,
                'target_name': finding.target_name,
            } for finding in result.target_plan_findings)
            reasons.extend({
                'code': f"MIGRATION_COVERAGE_{item['status']}",
                'message': item['reason'],
                'source_vdom': item['source_vdom'],
                'source_kind': item['source_kind'],
                'source_name': item['source_name'],
                'target_name': item.get('target_object_type'),
            } for item in result.coverage.get('unplanned', ()))
            blocking_reasons = list({
                (item['code'], item['source_vdom'], item['source_kind'], item['source_name'], item['target_name']): item
                for item in reasons
            }.values())
            render_summary = {
                'create': render_counts.get('CREATE', 0),
                'reuse': render_counts.get('REUSE', 0),
                'blocked': render_counts.get('BLOCK', 0),
                'satisfied': rendered.report['satisfied'],
                'command_renderable': rendered.report['command_renderable'],
            }
            if render_counts.get('CONFIGURE'):
                render_summary['configure'] = render_counts['CONFIGURE']
            response = {
                'success': True,
                'artifact_id': artifact_id,
                'plan_status': plan_status,
                'commands': list(rendered.commands),
                'command_count': len(rendered.commands),
                'command_sha256': artifact['command_sha256'],
                'artifact': artifact,
                'counts': {**counts, 'renderable': rendered.report['command_renderable']},
                'render_dispositions': render_counts,
                'render_summary': render_summary,
                'missing_mappings': missing,
                'unresolved_required_mappings': [item.to_dict() for item in result.unresolved_decisions],
                'blocking_reasons': blocking_reasons,
                'target_warnings': result.target_warnings,
                'target_findings': [item.to_dict() for item in result.target_findings],
                'target_plan_findings': [item.to_dict() for item in result.target_plan_findings],
                'target_object_reuse': list(result.target_object_reuse),
                'decision_evidence': decision_evidence,
                'evidence_summary': app_mod.evidence_summary(decision_set, decision_evidence),
                'support_guidance': [item.to_dict() for item in result.support_guidance],
                'recommendations': [item.to_dict() for item in result.recommendations],
                'coverage': result.coverage,
                'automation_audit': list(result.automation_audit),
                'target_evidence': safe_target_evidence,
                'target_evidence_changed': target_evidence_changed,
                'invalidated_target_decisions': list(result.invalidated_target_decisions),
                'decisions': decision_set.to_dict(),
                'design_session': result.design_session.to_dict() if result.design_session else None,
                'decision_document': decision_document,
                'report': rendered.report,
                'validation': {'issue_summary': rendered.report['issue_summary']},
            }
            if payload.get('compact_response') is True:
                # The signed artifact contains the complete evidence; keep only the React summaries beside it.
                response = {key: response[key] for key in (
                    'success', 'artifact_id', 'plan_status', 'command_count', 'command_sha256',
                    'artifact', 'counts', 'render_summary', 'blocking_reasons',
                )}
            return jsonify(response)
        except (ValueError, KeyError, TypeError) as exc:
            _LOGGER.warning('Migration request validation failed')
            message = safe_validation_message(exc, 'Invalid migration request')
            return jsonify({'success': False, 'error': message}), 400

    @app.route('/api/migration/bundle', methods=['POST'])
    def migration_bundle():
        payload = request.get_json(silent=True) or {}
        rendered = _request_artifact(payload)
        if rendered is None:
            return jsonify({'success': False, 'error': 'A current migration plan is required'}), 400
        if not rendered.commands and rendered.report.get('plan_status') != 'READY_NO_CHANGES':
            return jsonify({'success': False, 'error': 'No PAN-OS commands are currently renderable. Complete the required target mappings first.'}), 422
        entry = _migration_source(payload)
        _require_complete_collection(entry)
        if entry.source_digest != rendered.report['source']['digest']:
            raise ValueError('Bundle source does not match the signed artifact')
        analysis, source_name = entry.analysis, entry.source_name
        mapping = payload['artifact']['mapping']
        decision_document = payload['artifact']['decision_document']
        bundle = io.BytesIO()
        workbook = io.BytesIO()
        try:
            import yaml

            source_reporters.get('fortigate').export_excel(analysis, workbook, source_name=source_name)
            with zipfile.ZipFile(bundle, 'w', zipfile.ZIP_DEFLATED) as archive:
                archive.writestr('palo_alto_config.set', '\n'.join(rendered.commands))
                archive.writestr('migration_report.json', json.dumps(rendered.report, indent=2))
                archive.writestr('migration_decisions.json', json.dumps(decision_document, indent=2))
                archive.writestr('target_mapping.yaml', yaml.safe_dump(mapping, sort_keys=False))
                archive.writestr('source_inventory.xlsx', workbook.getvalue())
            bundle.seek(0)
            return send_file(bundle, mimetype='application/zip', as_attachment=True, download_name='migration_fortigate_to_palo_alto.zip')
        except Exception:
            _LOGGER.error('Migration bundle export failed')
            return jsonify({'success': False, 'error': 'Migration bundle export failed'}), 500

    @app.route('/api/migration/command-preview', methods=['POST'])
    def migration_command_preview():
        payload = request.get_json(silent=True) or {}
        rendered = _request_artifact(payload)
        if rendered is None:
            return jsonify({'success': False, 'error': 'A current migration plan is required'}), 400
        if not rendered.commands and rendered.report.get('plan_status') != 'READY_NO_CHANGES':
            return jsonify({'success': False, 'error': 'No PAN-OS commands are currently renderable. Complete the required target mappings first.'}), 422
        decision_document = payload['artifact']['decision_document']
        decisions = decision_document['decisions']
        return jsonify({
            'success': True,
            'commands': list(rendered.commands),
            'command_text': '\n'.join(rendered.commands),
            'command_count': len(rendered.commands),
            'command_sha256': rendered.report['command_sha256'],
            'no_changes_required': not rendered.commands,
            'review_summary': {
                'pending': sum(item['review_state'] == 'PENDING' and item['mode'] not in {'AUTO', 'UNSUPPORTED'} for item in decisions),
                'manual': rendered.report['counts'].get('MANUAL_REVIEW', 0),
                'unsupported': rendered.report['counts'].get('UNSUPPORTED', 0),
            },
        })

    @app.route('/api/migration/download', methods=['POST'])
    def migration_download():
        payload = request.get_json(silent=True) or {}
        rendered = _request_artifact(payload)
        if rendered is None:
            return jsonify({'success': False, 'error': 'A current migration plan is required'}), 400
        if not rendered.commands and rendered.report.get('plan_status') != 'READY_NO_CHANGES':
            return jsonify({'success': False, 'error': 'No PAN-OS commands are currently renderable. Complete the required target mappings first.'}), 422
        return send_file(
            io.BytesIO('\n'.join(rendered.commands).encode('utf-8')),
            mimetype='text/plain', as_attachment=True, download_name='palo_alto_config.set',
        )
