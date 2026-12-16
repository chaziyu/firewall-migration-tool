"""Transport-independent migration artifact verification and approval checks."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
import time
from typing import Any, Callable

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.migration.artifact_integrity import (
    verify_artifact_payload,
    verify_envelope,
)


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


class MigrationApprovalService:
    """Verifies workspace envelopes, migration artifacts, design approvals, and decision approvals."""

    def verify_workspace_envelope(self, value: Any) -> dict[str, Any]:
        return verify_envelope(value)

    def verify_rendered_artifact(
        self,
        artifact: Any,
        *,
        expected_source_digest: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        rendered = verify_artifact_payload(artifact)
        document = artifact.get("decision_document")
        if not isinstance(document, dict):
            raise ValidationError("Artifact decision document is required")
        if expected_source_digest is not None and document.get("source_digest") != expected_source_digest:
            raise ValidationError("Migration artifact belongs to a different source configuration")
        return rendered, document

    def verify_pair_export_artifact(
        self,
        app_mod: Any,
        envelope: Any,
        *,
        expected_source_digest: str,
        mismatch_message: str = "Migration artifact belongs to a different source",
    ) -> dict[str, Any]:
        artifact = app_mod.verify_export_artifact(verify_envelope(envelope))
        if artifact.get("source_digest") != expected_source_digest:
            raise ValidationError(mismatch_message)
        return artifact

    @staticmethod
    def decision_approval_snapshot(decisions: Any) -> dict[str, dict[str, Any]]:
        fields = (
            "value",
            "review_state",
            "approved_operation",
            "approval_context",
            "evidence_source",
            "evidence_type",
            "evidence_value",
            "target_object",
            "evidence_target_digest",
            "evidence_target_device",
        )
        result: dict[str, dict[str, Any]] = {}
        for row in decisions.decisions:
            data = row.to_dict()
            result[row.key] = {field: data[field] for field in fields}
        return result

    def validate_reviewed_design_document(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
        strict: bool = False,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> tuple[Any, dict[str, Any] | None]:
        app_mod = _fg_pa_app()
        document = payload.get("decision_document")
        if not isinstance(document, dict):
            return document, None
        decisions = app_mod.load_decision_document(document, entry.source_digest)
        approval = document.get("design_approval")
        if approval is None:
            if any(row.approved_operation for row in decisions.decisions):
                raise ValueError("Draft operations require a signed engineer approval")
            return document, None
        envelope_verifier(approval)
        if approval.get("envelope_type") != "pan_design_approval":
            raise ValueError("A signed design approval is required")
        bound = approval["context"]
        target_context = target_context_loader(
            {**payload, "workflow_mode": payload.get("workflow_mode", bound.get("workflow_mode"))}
        )
        context = app_mod.draft_context(
            entry.source_digest,
            target_context.metadata if target_context else None,
            payload.get("reference_role", bound["reference_role"]),
            target_context.selected_device if target_context else None,
            payload.get("target_intent", bound["intent"]),
            payload.get("workflow_mode", bound.get("workflow_mode")),
            payload.get("conversion_settings", bound.get("conversion_settings")),
        )
        context["overrides"] = payload.get("draft_overrides", bound.get("overrides", {}))
        if "service_names" in bound or "service_name_overrides" in payload:
            context["service_names"] = payload.get("service_name_overrides", bound.get("service_names", {}))
        current = self.decision_approval_snapshot(decisions)
        stale = not app_mod.approval_is_current(approval) or context != bound or current != approval.get("decisions")
        if stale:
            if strict:
                raise ValueError("Approved design is stale or modified; prepare and review it again")
            decisions = app_mod.PANMigrationDecisionSet(
                tuple(
                    replace(
                        row,
                        value=None,
                        review_state=app_mod.PANDecisionReviewState.PENDING,
                        approved_operation=None,
                        approval_context=None,
                        evidence_source=None,
                        evidence_type=None,
                        evidence_value=None,
                        target_object=None,
                    )
                    if row.approved_operation or row.approval_context
                    else row
                    for row in decisions.decisions
                )
            )
            return app_mod.build_decision_document(entry.source_digest, decisions), None
        return document, approval

    def approve_design(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        deterministic_state_builder: Callable[[dict[str, Any], AnalysisResult], tuple[dict[str, Any], Any, dict[str, Any] | None]],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        signed = envelope_verifier(payload.get("draft"))
        if signed.get("envelope_type") != "pan_migration_draft":
            raise ValueError("A signed deterministic draft is required")
        state, draft, previous_approval = deterministic_state_builder(payload, entry)
        body = draft.to_dict()
        if signed.get("digest") != body["digest"] or payload.get("draft_digest") != body["digest"]:
            raise ValueError("Draft is stale; prepare and review the current configuration")
        selected = payload.get("selected_groups")
        confirmed = app_mod.approve_draft(
            state["decisions"],
            draft,
            selected,
            approved_groups=tuple("item:" + key for key in (previous_approval or {}).get("configuration", {})),
        )
        selected_set = set(selected)
        approved_rows = dict((previous_approval or {}).get("configuration", {}))
        approved_rows.update({row["item_key"]: row for row in body["configuration"] if row["group_key"] in selected_set})
        # Bind the exact approved operations, values, scope, evidence and dependency context.
        approval = {
            "envelope_type": "pan_design_approval",
            "context": body["context"],
            "draft_digest": body["digest"],
            "configuration": approved_rows,
            "expires_at": time.time() + app_mod.DESIGN_APPROVAL_TTL_SECONDS,
            "decisions": self.decision_approval_snapshot(confirmed),
        }
        document = app_mod.build_decision_document(
            entry.source_digest,
            confirmed,
            state["target_context"].metadata
            if state["target_context"] and body["context"]["reference_role"] == "DESTINATION"
            else None,
        )
        document["design_approval"] = approval
        document["draft_required"] = True
        return {
            "success": True,
            "approved_count": len(selected_set),
            "decision_document": document,
            "decisions": confirmed.to_dict(),
        }

    def approve_decisions(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
        cloned_analysis: Any,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        previous = app_mod.load_decision_document(payload.get("decision_document"), entry.source_digest)
        target_context = target_context_loader(payload)
        previous, invalidated_target_decisions = app_mod.reconcile_target_evidence(
            previous,
            target_context.metadata if target_context else None,
        )
        target = target_context.analysis if target_context else None
        device = target_context.selected_device if target_context else None
        results = app_mod.auto_review_results(
            cloned_analysis.extracted.config,
            cloned_analysis.derived,
            previous,
            target,
            device,
        )
        by_key = {item.key: item for item in previous.decisions}
        for key in payload["decision_keys"]:
            result = results.get(key)
            if result is None or result.get("status") not in {"VERIFIED", "DERIVED"} or not result.get("value"):
                raise ValueError(f"Decision {key!r} is no longer VERIFIED or DERIVED")
        for key in payload["decision_keys"]:
            uses_target = bool(results[key].get("uses_target_evidence"))
            if uses_target:
                identity = app_mod.target_evidence_identity(target_context.metadata if target_context else None)
                if identity is None or identity[1] is None:
                    raise ValueError("Target-backed approval requires a selected PAN-OS device")
                target_digest, evidence_device = identity
            else:
                target_digest, evidence_device = None, None
            by_key[key] = replace(
                by_key[key],
                value=results[key]["value"],
                review_state=app_mod.PANDecisionReviewState.CONFIRMED,
                evidence_source="ENGINEER",
                evidence_type="APPROVED_AUTO_REVIEW",
                evidence_value=results[key]["status"],
                target_object=results[key]["value"],
                evidence_target_digest=target_digest,
                evidence_target_device=evidence_device,
            )
        decisions = app_mod.PANMigrationDecisionSet(tuple(sorted(by_key.values(), key=lambda item: item.key)))
        return {
            "success": True,
            "approved_count": len(payload["decision_keys"]),
            "decisions": decisions.to_dict(),
            "decision_document": {
                **app_mod.build_decision_document(
                    entry.source_digest,
                    decisions,
                    target_context.metadata if target_context else None,
                ),
                "draft_required": True,
            },
            "invalidated_target_decisions": list(invalidated_target_decisions),
        }

    def export_decisions(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        cloned_analysis: Any,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        serialized = payload.get("decision_document", payload.get("decisions"))
        if serialized is None:
            requirements = app_mod.build_mapping_requirements(
                cloned_analysis.extracted.config,
                cloned_analysis.derived,
            )
            decision_set = app_mod.build_decision_set(
                cloned_analysis.extracted.config,
                cloned_analysis.derived,
                requirements,
            )
        elif isinstance(serialized, dict) and "format_version" in serialized:
            decision_set = app_mod.load_decision_document(serialized, entry.source_digest)
        else:
            decision_set = app_mod.PANMigrationDecisionSet.from_dict(
                serialized if isinstance(serialized, dict) else {"decisions": serialized}
            )
        target_evidence = serialized.get("target_evidence") if isinstance(serialized, dict) else None
        document = app_mod.build_decision_document(entry.source_digest, decision_set, target_evidence)
        if isinstance(serialized, dict) and serialized.get("design_approval"):
            envelope_verifier(serialized["design_approval"])
            document["design_approval"] = serialized["design_approval"]
            document["draft_required"] = True
        return {"success": True, "document": document}

    def import_decisions(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        raw_doc = payload.get("document")
        decision_set = app_mod.load_decision_document(raw_doc, entry.source_digest)
        target_evidence = raw_doc.get("target_evidence") if isinstance(raw_doc, dict) else None
        document = app_mod.build_decision_document(entry.source_digest, decision_set, target_evidence)
        if raw_doc.get("design_approval"):
            envelope_verifier(raw_doc["design_approval"])
            document["design_approval"] = raw_doc["design_approval"]
            document["draft_required"] = True
        return {
            "success": True,
            "decision_document": document,
            "decisions": decision_set.to_dict(),
            "mapping": app_mod.options_mapping(decision_set.to_options()),
        }
