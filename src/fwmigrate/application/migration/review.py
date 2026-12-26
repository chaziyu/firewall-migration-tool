"""Transport-independent migration review state."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.migration.design import clone_analysis, require_complete_collection


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


@dataclass(frozen=True)
class TargetEvidenceContext:
    """Validated target PAN-OS evidence bound to a FortiGate-to-PAN-OS review."""

    analysis: Any
    source_digest: str
    devices: tuple[str, ...]
    selected_device: str | None

    @property
    def metadata(self) -> dict[str, Any]:
        return {
            "vendor": "palo_alto",
            "config_digest": self.source_digest,
            "device": self.selected_device,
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
        return TargetEvidenceContext(
            analysis,
            target_entry.source_digest,
            tuple(devices),
            selected,
        )

    def build_fortigate_to_palo_alto_review(
        self,
        entry: AnalysisResult,
        *,
        previous_document: dict[str, Any] | None = None,
        target_context: TargetEvidenceContext | None = None,
        reference_role: str | None = None,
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
            "evidence_summary": app_mod.evidence_summary(decisions, state["decision_evidence"]),
            "target_evidence": target_context.metadata if target_context else None,
            "target_evidence_changed": state["target_evidence_changed"],
            "invalidated_target_decisions": list(state["invalidated_target_decisions"]),
        }
