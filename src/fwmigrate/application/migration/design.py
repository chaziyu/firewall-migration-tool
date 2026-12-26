"""Transport-independent migration design and pair workflow dispatch."""

from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
import logging
from time import perf_counter
from typing import Any, Callable

from fwmigrate.application.contracts import AnalysisResult, MigrationRequest
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import NotFoundError, ValidationError
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import FORMAT


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


def clone_analysis(entry: AnalysisResult) -> Any:
    """Give pair-specific transforms their own mutable view of cached analysis."""
    return deepcopy(entry.analysis)


_COMPLETE_PART_STATUSES = frozenset({"SUCCESS", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "EMPTY"})


def require_complete_collection(entry: AnalysisResult) -> None:
    """Ensure live-collected sources are complete before migration planning or export."""
    collection_status = getattr(entry, "collection_status", None)
    evidence = getattr(entry, "evidence", None)
    is_snapshot = isinstance(evidence, dict) and (
        evidence.get("format") == FORMAT
        or "collection_method" in evidence
        or "parts" in evidence
        or "status" in evidence
    )
    if collection_status is not None:
        normalized_status = getattr(collection_status, "value", collection_status)
        if normalized_status != CollectionStatus.SUCCESS.value:
            raise ValidationError("Migration requires a complete live collection; this source is PARTIAL or FAILED.")
        if not isinstance(evidence, dict):
            raise ValidationError("Migration requires complete collection evidence metadata.")
    if is_snapshot:
        if collection_status is None:
            raise ValidationError("Migration requires a complete live collection; collection status is missing.")
        if evidence.get("status") != CollectionStatus.SUCCESS.value:
            raise ValidationError("Migration requires a complete live collection; this source is PARTIAL or FAILED.")
        parts = evidence.get("parts")
        if not isinstance(parts, (list, tuple)):
            raise ValidationError("Migration requires a complete live collection; collection parts metadata is missing.")
        if any(
            not isinstance(part, dict)
            or not part.get("complete")
            or part.get("status") not in _COMPLETE_PART_STATUSES
            for part in parts
        ):
            raise ValidationError("Migration requires a complete live collection; one or more collection parts are incomplete.")


class MigrationDesignService:
    """Coordinates directional migration pair discovery, planning, and deterministic draft preparation."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def list_pairs(self) -> list[dict[str, Any]]:
        if self.deps.migration_workflows is None:
            return []
        return [workflow.public_metadata() for workflow in self.deps.migration_workflows.list()]

    def get_workflow(self, source_vendor: str, target_vendor: str) -> Any:
        if self.deps.migration_workflows is None:
            raise NotFoundError("Migration pair is not implemented")
        try:
            return self.deps.migration_workflows.get(source_vendor, target_vendor)
        except KeyError as exc:
            raise NotFoundError("Migration pair is not implemented") from exc

    def plan_migration(self, request: MigrationRequest) -> Any:
        if self.deps.migration_planners is None:
            raise NotFoundError("Migration planner registry is not configured")
        require_complete_collection(request.source)
        planner = self.deps.migration_planners.get(request.source_vendor, request.target_vendor)
        return planner.plan(clone_analysis(request.source), **request.options)

    def prepare_offline_design(self, entry: AnalysisResult, options: dict[str, Any]) -> dict[str, Any]:
        """Build the source-only draft directly from the cached source analysis."""
        require_complete_collection(entry)
        app_mod = _fg_pa_app()
        analysis = entry.analysis
        config, derived = analysis.extracted.config, analysis.derived
        settings = app_mod.draft_context(
            entry.source_digest, workflow_mode="OFFLINE_EXPORT",
            conversion_settings=options.get("conversion_settings"),
        ).get("conversion_settings", {})
        started = perf_counter()
        requirements = app_mod.build_mapping_requirements(
            config, derived, include_configuration=True,
            planning_scope=settings.get("planning_scope", "full"),
        )
        decisions = app_mod.build_decision_set(config, derived, requirements)
        draft = app_mod.build_deterministic_draft(
            config, derived, decisions, source_digest=entry.source_digest,
            workflow_mode="OFFLINE_EXPORT", conversion_settings=settings,
            overrides=options.get("draft_overrides"),
            service_names=options.get("service_name_overrides"),
            requirements=requirements, source_inventory=analysis.extracted.source_objects,
        )
        body = draft.to_dict()
        logging.getLogger(__name__).debug("PAN offline preparation %.1f ms",
                                        (perf_counter() - started) * 1000)
        return {"state": {"decisions": decisions, "target_context": None, "_draft_body": body},
                "draft": draft}

    def build_deterministic_state(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
        include_presentation: bool = True,
    ) -> tuple[dict[str, Any], Any, dict[str, Any] | None]:
        from fwmigrate.application.migration.approval import MigrationApprovalService
        from fwmigrate.application.migration.review import MigrationReviewService

        approval_service = MigrationApprovalService()
        review_service = MigrationReviewService(self.deps)
        document, approval = approval_service.validate_reviewed_design_document(
            payload,
            entry,
            target_context_loader=target_context_loader,
            envelope_verifier=envelope_verifier,
        )
        bound = (approval or {}).get("context", {})
        effective_payload = {
            **payload,
            "decision_document": document,
            "_deterministic_draft": True,
            "reference_role": payload.get("reference_role", bound.get("reference_role")),
            "workflow_mode": payload.get("workflow_mode", bound.get("workflow_mode")),
        }
        target_context = target_context_loader(effective_payload)
        settings = _fg_pa_app().draft_context(entry.source_digest, conversion_settings=payload.get('conversion_settings', bound.get('conversion_settings'))).get('conversion_settings', {})
        planning_scope = settings.get('planning_scope', 'full')
        if planning_scope != 'full' and (target_context is not None or effective_payload.get('workflow_mode') != 'OFFLINE_EXPORT'):
            raise ValueError('Early selective planning requires offline export')
        started = perf_counter()
        state = review_service.build_fortigate_to_palo_alto_review(
            entry,
            previous_document=effective_payload.get("decision_document"),
            target_context=target_context,
            reference_role=effective_payload.get("reference_role"),
            include_configuration=True,
            include_presentation=include_presentation,
            planning_scope=planning_scope,
        )
        reviewed = perf_counter()
        draft = _fg_pa_app().build_deterministic_draft(
            state["analysis"].extracted.config,
            state["analysis"].derived,
            state["decisions"],
            source_digest=entry.source_digest,
            target=target_context.analysis if target_context else None,
            target_device=target_context.selected_device if target_context else None,
            reference=target_context.metadata if target_context else None,
            reference_role=effective_payload.get("reference_role"),
            overrides=payload.get("draft_overrides", bound.get("overrides")),
            service_names=payload.get("service_name_overrides", bound.get("service_names")),
            conversion_settings=payload.get("conversion_settings", bound.get("conversion_settings")),
            workflow_mode=effective_payload.get("workflow_mode"),
            requirements=state["requirements"],
            source_inventory=state["analysis"].extracted.source_objects,
        )
        logging.getLogger(__name__).debug("PAN migration requirements/review %.1f ms; deterministic draft %.1f ms",
                                        (reviewed - started) * 1000, (perf_counter() - reviewed) * 1000)
        return state, draft, approval

    def prepare_fortigate_to_palo_alto_design(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        from fwmigrate.application.migration.review import MigrationReviewService

        state, draft, approval = self.build_deterministic_state(
            payload,
            entry,
            target_context_loader=target_context_loader,
            envelope_verifier=envelope_verifier,
        )
        response = MigrationReviewService(self.deps).build_review_payload(entry, state)
        response["draft"] = draft.to_dict()
        response["approval_readiness"] = {
            "current": bool(approval),
            "expires_at": approval.get("expires_at") if approval else None,
        }
        response["decision_document"]["draft_required"] = True
        if approval:
            response["decision_document"]["design_approval"] = approval
        return response
