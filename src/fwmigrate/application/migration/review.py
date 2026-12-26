"""Transport-independent migration review state, interface confirmation, and rule application."""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any, Callable

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.migration.approval import MigrationApprovalService
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.application.migration.design import clone_analysis, require_complete_collection


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


@lru_cache(maxsize=1)
def _pa_fingerprint() -> Any:
    import fwmigrate.vendors.palo_alto.config_fingerprint as mod

    return mod


@dataclass(frozen=True)
class TargetEvidenceContext:
    """Validated target PAN-OS evidence bound to a FortiGate-to-PAN-OS review."""

    analysis: Any
    source_digest: str
    devices: tuple[str, ...]
    selected_device: str | None
    baseline_sha256: str

    @property
    def metadata(self) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        fp_mod = _pa_fingerprint()
        return {
            "vendor": "palo_alto",
            "config_digest": self.source_digest,
            "device": self.selected_device,
            "serial": app_mod.target_serial(self.analysis, self.selected_device),
            "baseline_sha256": self.baseline_sha256,
            "baseline_format": fp_mod.BASELINE_FORMAT,
        }


class MigrationReviewService:
    """Coordinates review state construction without HTTP/Flask dependencies."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def build_target_context(
        self,
        target_entry: AnalysisResult | None,
        *,
        workflow_mode: str | None = None,
        target_device: str | None = None,
        source_text: str | None = None,
    ) -> TargetEvidenceContext | None:
        app_mod = _fg_pa_app()
        if app_mod.draft_context("", workflow_mode=workflow_mode)["workflow_mode"] == "OFFLINE_EXPORT":
            return None
        if target_entry is None:
            return None
        analysis = clone_analysis(target_entry)
        devices = app_mod.target_devices(analysis)
        selected = target_device or (devices[0] if len(devices) == 1 else None)
        if selected and selected not in devices:
            raise ValidationError("Selected target device is not in the uploaded PAN-OS configuration")
        if source_text is None:
            source_text = (target_entry.evidence or {}).get("source_text", "")
        return TargetEvidenceContext(
            analysis,
            target_entry.source_digest,
            tuple(devices),
            selected,
            _pa_fingerprint().destination_fingerprint(source_text),
        )

    def build_fortigate_to_palo_alto_review(
        self,
        entry: AnalysisResult,
        *,
        previous_document: dict[str, Any] | None = None,
        target_context: TargetEvidenceContext | None = None,
        reference_role: str | None = None,
        apply_deterministic: bool = False,
        include_configuration: bool = False,
        include_presentation: bool = True,
        planning_scope: str = 'full',
    ) -> dict[str, Any]:
        require_complete_collection(entry)
        # The compact offline design only reads source models and produces
        # pair-owned immutable plan records. Legacy editing paths retain a copy.
        analysis = entry.analysis if not include_presentation and target_context is None and previous_document is None else clone_analysis(entry)
        target_metadata = target_context.metadata if target_context else None
        use_target = target_context is not None and reference_role != "TEMPLATE"
        state = _fg_pa_app().build_review_state(
            analysis.extracted.config,
            analysis.derived,
            entry.source_digest,
            previous_document=previous_document,
            target=target_context.analysis if use_target else None,
            target_device=target_context.selected_device if use_target else None,
            target_metadata=target_metadata if use_target else None,
            target_device_count=len(target_context.devices) if target_context else 0,
            apply_deterministic=apply_deterministic,
            include_configuration=include_configuration,
            include_presentation=include_presentation,
            planning_scope=planning_scope,
        )
        return {"analysis": analysis, "target_context": target_context, **state}

    def build_review_payload(self, entry: AnalysisResult, state: dict[str, Any]) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        target_context = state["target_context"]
        target = target_context.analysis if target_context else None
        decisions = state["decisions"]
        return {
            "success": True,
            "source_digest": entry.source_digest,
            "requirements": state["requirements"],
            "decisions": decisions.to_dict(),
            "design_session": state["design_session"].to_dict(),
            "decision_document": {
                **app_mod.build_decision_document(
                    entry.source_digest,
                    decisions,
                    target_context.metadata if target_context else None,
                ),
                "draft_required": True,
            },
            "target_devices": list(target_context.devices) if target_context else [],
            "target_device": state["target_device"],
            "target_device_metadata": app_mod.target_device_metadata(target) if target else [],
            "decision_context": state["review_context"],
            "decision_candidates": state["decision_candidates"],
            **state["review_workflow"],
            "target_warnings": state["target_warnings"],
            "target_findings": [item.to_dict() for item in state["target_findings"]],
            "decision_evidence": state["decision_evidence"],
            "auto_decisions": state["auto_decisions"],
            "evidence_summary": app_mod.evidence_summary(decisions, state["decision_evidence"]),
            "target_evidence": target_context.metadata if target_context else None,
            "target_evidence_changed": state["target_evidence_changed"],
            "invalidated_target_decisions": list(state["invalidated_target_decisions"]),
            "recommendations": [item.to_dict() for item in state["recommendations"]],
        }

    def confirm_fortigate_to_palo_alto_interfaces(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], TargetEvidenceContext | None],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
        confirm_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        require_complete_collection(entry)
        analysis = clone_analysis(entry)
        approval_service = MigrationApprovalService()
        document, approval = approval_service.validate_reviewed_design_document(
            payload,
            entry,
            target_context_loader=target_context_loader,
            strict=True,
            envelope_verifier=envelope_verifier,
        )
        if approval:
            # Manual allocation revokes operation approval, not the engineer's mapping values.
            decisions = app_mod.load_decision_document(document, entry.source_digest)
            decisions = app_mod.PANMigrationDecisionSet(
                tuple(replace(row, approved_operation=None, approval_context=None) for row in decisions.decisions)
            )
            document = app_mod.build_decision_document(entry.source_digest, decisions, document.get("target_evidence"))
        role = payload.get("reference_role", (approval or {}).get("context", {}).get("reference_role"))
        target_context = target_context_loader(payload)
        role = app_mod.draft_context(
            entry.source_digest,
            target_context.metadata if target_context else None,
            role,
        )["reference_role"]
        destination = target_context if role != "TEMPLATE" else None
        if role == "TEMPLATE":
            reviewed_reference = target_context.metadata if target_context else None
            if payload.get("reviewed_target_evidence") != reviewed_reference:
                raise app_mod.InterfaceMappingConfirmationError(
                    "Target evidence changed; refresh and review the mappings again."
                )
            decisions, _ = app_mod.reconcile_target_evidence(
                app_mod.load_decision_document(document, entry.source_digest),
                None,
            )
            document = {**document, **app_mod.build_decision_document(entry.source_digest, decisions)}
            document.pop("target_evidence", None)
        confirm = confirm_fn or app_mod.confirm_interface_mappings
        state = confirm(
            analysis.extracted.config,
            analysis.derived,
            entry.source_digest,
            previous_document=document,
            selections=payload.get("selections"),
            reviewed_target_evidence=None if role == "TEMPLATE" else payload.get("reviewed_target_evidence"),
            target=destination.analysis if destination else None,
            target_device=destination.selected_device if destination else None,
            target_metadata=destination.metadata if destination else None,
            target_device_count=len(target_context.devices) if target_context else 0,
        )
        response = self.build_review_payload(entry, {"target_context": target_context, **state})
        response["decision_document"]["draft_required"] = True
        return response

    def apply_migration_rule(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], TargetEvidenceContext | None],
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        if payload.get("rule_type") == "REPEATED_ZONE_ACTION":
            document = payload.get("decision_document")
            previous = app_mod.load_decision_document(document, entry.source_digest)
            analysis = clone_analysis(entry)
            decisions = app_mod.apply_repeated_zone_action(
                analysis.extracted.config,
                previous,
                source_vdom=payload.get("source_vdom"),
                source_zone=payload.get("source_zone"),
                value=payload.get("value"),
                apply_to=payload.get("apply_to"),
            )
            return {
                "success": True,
                "applied_count": len(payload["apply_to"]),
                "decision_document": {
                    **app_mod.build_decision_document(
                        entry.source_digest,
                        decisions,
                        document.get("target_evidence"),
                    ),
                    "draft_required": True,
                },
            }
        try:
            raw_rule_type = payload.get("rule_type")
            rule_type = (
                app_mod.MigrationRuleType.ZONE_TO_MEMBERS
                if raw_rule_type == "APPLY_ZONE_TO_MEMBERS"
                else app_mod.MigrationRuleType(raw_rule_type)
            )
        except ValueError as exc:
            raise ValueError("Unsupported migration rule") from exc

        document = payload.get("decision_document")
        previous = app_mod.load_decision_document(document, entry.source_digest)
        analysis = clone_analysis(entry)
        affected = app_mod.rule_affected_decision_keys(
            analysis.extracted.config,
            previous,
            rule_type,
            payload.get("source_key"),
        )
        apply_to = payload.get("apply_to")
        if not isinstance(apply_to, list) or not apply_to or any(not isinstance(key, str) for key in apply_to):
            raise ValueError("apply_to must be a non-empty array of decision keys")
        if len(set(apply_to)) != len(apply_to) or not set(apply_to) <= set(affected):
            raise ValueError("apply_to contains a decision outside the current server-validated rule scope")
        if rule_type == app_mod.MigrationRuleType.ZONE_TO_MEMBERS:
            decisions = app_mod.apply_zone_to_members(
                analysis.extracted.config,
                previous,
                source_key=payload.get("source_key"),
                value=payload.get("value"),
                apply_to=apply_to,
            )
            return {
                "success": True,
                "applied_count": len(apply_to),
                "decision_document": {
                    **app_mod.build_decision_document(
                        entry.source_digest,
                        decisions,
                        document.get("target_evidence"),
                    ),
                    "draft_required": True,
                },
            }
        target_context = target_context_loader(payload)
        results = app_mod.classify_auto_decisions(
            analysis.extracted.config,
            analysis.derived,
            previous,
            target_context.analysis if target_context else None,
            target_context.selected_device if target_context else None,
        )
        return {
            "success": True,
            "re_evaluated_count": len(apply_to),
            "auto_decisions": {key: results.get(key, {"status": "MANUAL"}) for key in apply_to},
            "decision_document": {
                **app_mod.build_decision_document(
                    entry.source_digest,
                    previous,
                    target_context.metadata if target_context else document.get("target_evidence"),
                ),
                "draft_required": True,
            },
        }
