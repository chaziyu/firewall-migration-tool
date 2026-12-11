"""Migration orchestration shared by the HTTP and desktop transports."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from io import BytesIO
from importlib import import_module
from inspect import signature
from threading import Lock
import time
from typing import Any, Callable
from uuid import uuid4

from fwmigrate.conversion.builtin import (
    register_builtin_migration_planners,
    register_builtin_migration_workflows,
)
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting import source_reporters

from .source import RequestSource, require_complete_collection

_PAIR_REGISTRY_LOCK = Lock()
_PAIR_REGISTRY_READY = False
_LEGACY_PIPELINE_PAIRS = {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"}
_DECISION_EXPORT_REVIEW_OPTIONS = {
    "checkpoint_to_fortigate",
    "checkpoint_to_palo_alto",
    "palo_alto_to_cisco_asa",
    "palo_alto_to_fortigate",
    "palo_alto_to_juniper_srx",
}
_COMMAND_EXPORT_NAMES = {
    "checkpoint_to_fortigate": "fortigate_config.conf",
    "checkpoint_to_palo_alto": "palo_alto_config.set",
    "fortigate_to_cisco_asa": "asa_config.cfg",
    "fortigate_to_juniper_srx": "juniper_config.set",
    "palo_alto_to_cisco_asa": "asa_config.cfg",
    "palo_alto_to_fortigate": "fortigate_config.conf",
    "palo_alto_to_juniper_srx": "juniper_config.set",
    "fortigate_to_palo_alto": "palo_alto_config.set",
}


class MigrationApplicationService:
    """Coordinate pair-specific review logic without depending on Flask."""

    def __init__(
        self,
        review_builder: Callable[..., dict[str, Any]] | None = None,
        *,
        reporter_registry=source_reporters,
    ) -> None:
        self._review_builder = review_builder
        self._reporters = reporter_registry

    def build_review_state(
        self,
        source: RequestSource,
        options: dict[str, Any],
        *,
        target_context=None,
        apply_deterministic: bool = False,
    ) -> dict[str, Any]:
        if self._review_builder is None:
            raise RuntimeError("The FortiGate to Palo Alto review builder was not configured.")
        require_complete_collection(source)
        analysis = source.analysis
        target_metadata = target_context.metadata if target_context else None
        state = self._review_builder(
            analysis.extracted.config,
            analysis.derived,
            source.source_digest,
            previous_document=options.get("decision_document"),
            target=target_context.analysis if target_context and options.get("reference_role") != "TEMPLATE" else None,
            target_device=target_context.selected_device if target_context and options.get("reference_role") != "TEMPLATE" else None,
            target_metadata=target_metadata if options.get("reference_role") != "TEMPLATE" else None,
            target_device_count=len(target_context.devices) if target_context else 0,
            apply_deterministic=apply_deterministic,
            include_configuration=options.get("_deterministic_draft", False),
        )
        return {"analysis": analysis, "target_context": target_context, **state}

    @staticmethod
    def _pair_application(pair_id: str):
        global _PAIR_REGISTRY_READY
        if not isinstance(pair_id, str) or pair_id.count("_to_") != 1:
            raise ValueError("A supported directional migration pair is required.")
        source_vendor, target_vendor = pair_id.split("_to_")
        if not source_vendor.isidentifier() or not target_vendor.isidentifier():
            raise ValueError("A supported directional migration pair is required.")
        if not _PAIR_REGISTRY_READY:
            with _PAIR_REGISTRY_LOCK:
                if not _PAIR_REGISTRY_READY:
                    register_builtin_migration_planners()
                    register_builtin_migration_workflows()
                    _PAIR_REGISTRY_READY = True
        workflow = migration_workflows.get(source_vendor, target_vendor)
        if workflow.pair_id != pair_id:
            raise ValueError("A supported directional migration pair is required.")
        return import_module(f"fwmigrate.conversion.{pair_id}.application")

    @staticmethod
    def _target_arguments(target_context: Any) -> dict[str, Any]:
        if target_context is None:
            return {}
        return {
            "target": getattr(target_context, "analysis", target_context),
            "target_source_text": getattr(target_context, "source_text", None),
            "target_metadata": getattr(target_context, "metadata", None),
            "target_digest": getattr(target_context, "digest", None),
        }

    @staticmethod
    def _call_supported(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        parameters = signature(function).parameters
        if any(parameter.kind.name == "VAR_KEYWORD" for parameter in parameters.values()):
            return function(*args, **kwargs)
        return function(*args, **{key: value for key, value in kwargs.items() if key in parameters})

    def prepare_pair(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any] | None = None,
        *,
        target_context: Any = None,
    ) -> Any:
        """Build the pair-owned review without an HTTP or Flask request context."""
        workflow = self._pair_application(pair_id)
        pair_source = pair_id.split("_to_", 1)[0]
        if source.source_vendor != pair_source:
            raise ValueError("Source vendor does not match the requested migration pair.")
        if options is not None and not isinstance(options, dict):
            raise ValueError("Migration options must be an object.")
        require_complete_collection(source)
        review_builder = getattr(workflow, "build_review", None)
        if callable(review_builder):
            review = self._call_supported(
                review_builder,
                source.analysis,
                options or {},
                source.source_digest,
                **self._target_arguments(target_context),
            )
            if isinstance(review, dict):
                review = dict(review)
                source_scopes = getattr(workflow, "source_scopes", None)
                if callable(source_scopes):
                    scope_source = (
                        source.analysis.config
                        if pair_id == "palo_alto_to_checkpoint"
                        else source.analysis
                    )
                    review.setdefault("source_scopes", self._call_supported(source_scopes, scope_source))
                source_vdoms = getattr(workflow, "source_vdoms", None)
                if callable(source_vdoms):
                    review.setdefault(
                        "source_vdoms",
                        self._call_supported(source_vdoms, source.analysis.extracted.config),
                    )
                review.setdefault("source_digest", source.source_digest)
                review.setdefault("success", True)
            return review
        if pair_id == "fortigate_to_palo_alto":
            state = MigrationApplicationService(getattr(workflow, "build_review_state")).build_review_state(
                source,
                {**(options or {}), "_deterministic_draft": True},
                target_context=target_context,
                apply_deterministic=bool((options or {}).get("apply_deterministic")),
            )
            target = target_context.analysis if target_context else None
            draft = workflow.build_deterministic_draft(
                state["analysis"].extracted.config,
                state["analysis"].derived,
                state["decisions"],
                source_digest=source.source_digest,
                target=target,
                target_device=target_context.selected_device if target_context else None,
                reference=target_context.metadata if target_context else None,
                reference_role=(options or {}).get("reference_role"),
                intent=(options or {}).get("target_intent"),
                overrides=(options or {}).get("draft_overrides"),
                service_names=(options or {}).get("service_names"),
                workflow_mode=(options or {}).get("workflow_mode"),
                conversion_settings=(options or {}).get("conversion_settings"),
                requirements=state["requirements"],
                source_inventory=state["analysis"].extracted.source_objects,
            )
            approval = ((options or {}).get("decision_document") or {}).get("design_approval")
            result = self._palo_alto_review_payload(source, state)
            result["draft"] = draft.to_dict()
            result["approval_readiness"] = {
                "current": bool(isinstance(approval, dict) and workflow.approval_is_current(approval)),
                "expires_at": approval.get("expires_at") if isinstance(approval, dict) else None,
            }
            result["decision_document"]["draft_required"] = True
            return result
        raise ValueError("This migration pair does not expose a review builder.")

    def propose_pair(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any],
        *,
        target_context: Any = None,
    ) -> dict[str, Any]:
        """Create pair-owned new-target proposals without transport context."""
        if pair_id != "fortigate_to_juniper_srx":
            raise ValueError("This migration pair does not expose new-target proposals.")
        if source.source_vendor != "fortigate":
            raise ValueError("Source vendor does not match the requested migration pair.")
        if not isinstance(options, dict):
            raise ValueError("Migration options must be an object.")
        if target_context is not None:
            raise ValueError("New-device proposals cannot assume an existing target is empty.")
        require_complete_collection(source)
        workflow = self._pair_application(pair_id)
        proposed = workflow.propose_new_target(
            source.analysis.extracted.config, source.analysis.derived, options,
        )
        return {
            "success": True,
            "options": workflow.options_mapping(proposed),
            "hardware_verified": False,
            "approval_required": True,
        }

    @staticmethod
    def _palo_alto_review_payload(source: RequestSource, state: dict[str, Any]) -> dict[str, Any]:
        app = MigrationApplicationService._pair_application("fortigate_to_palo_alto")
        target_context = state["target_context"]
        target = target_context.analysis if target_context else None
        decisions = state["decisions"]
        document = app.build_decision_document(
            source.source_digest,
            decisions,
            target_context.metadata if target_context else None,
        )
        return {
            "success": True,
            "source_digest": source.source_digest,
            "requirements": state["requirements"],
            "decisions": decisions.to_dict(),
            "design_session": state["design_session"].to_dict(),
            "decision_document": {**document, "draft_required": True},
            "target_devices": list(target_context.devices) if target_context else [],
            "target_device": state["target_device"],
            "target_device_metadata": app.target_device_metadata(target) if target else [],
            "decision_context": state["review_context"],
            "decision_candidates": state["decision_candidates"],
            **state["review_workflow"],
            "target_warnings": state["target_warnings"],
            "target_findings": [item.to_dict() for item in state["target_findings"]],
            "decision_evidence": state["decision_evidence"],
            "auto_decisions": state["auto_decisions"],
            "evidence_summary": app.evidence_summary(decisions, state["decision_evidence"]),
            "target_evidence": target_context.metadata if target_context else None,
            "target_evidence_changed": state["target_evidence_changed"],
            "invalidated_target_decisions": list(state["invalidated_target_decisions"]),
            "recommendations": [item.to_dict() for item in state["recommendations"]],
        }

    def approve_pair(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any] | None,
        draft: dict[str, Any],
        selected_items: list[str],
        *,
        target_context: Any = None,
    ) -> Any:
        workflow = self._pair_application(pair_id)
        if pair_id == "fortigate_to_palo_alto":
            if source.source_vendor != "fortigate" or not isinstance(draft, dict):
                raise ValueError("A current FortiGate to Palo Alto draft is required.")
            require_complete_collection(source)
            review = self.prepare_pair(pair_id, source, options, target_context=target_context)
            current_draft = review["draft"]
            if (draft.get("digest") != current_draft.get("digest")
                    or (options or {}).get("draft_digest", current_draft.get("digest")) != current_draft.get("digest")):
                raise ValueError("Draft is stale; prepare and review the current configuration")
            selected = selected_items
            if (not isinstance(selected, list) or not selected
                    or any(not isinstance(item, str) for item in selected)
                    or len(set(selected)) != len(selected)):
                raise ValueError("Selected draft groups are invalid")
            decision_set = workflow.load_decision_document(review["decision_document"], source.source_digest)
            analysis = source.analysis
            current_draft_model = workflow.build_deterministic_draft(
                analysis.extracted.config,
                analysis.derived,
                decision_set,
                source_digest=source.source_digest,
                target=target_context.analysis if target_context else None,
                target_device=target_context.selected_device if target_context else None,
                reference=target_context.metadata if target_context else None,
                reference_role=(options or {}).get("reference_role"),
                intent=(options or {}).get("target_intent"),
                overrides=(options or {}).get("draft_overrides"),
                service_names=(options or {}).get("service_names"),
                workflow_mode=(options or {}).get("workflow_mode"),
                conversion_settings=(options or {}).get("conversion_settings"),
                requirements=review["requirements"],
                source_inventory=analysis.extracted.source_objects,
            )
            confirmed = workflow.approve_draft(decision_set, current_draft_model, selected)
            fields = (
                "value", "review_state", "approved_operation", "approval_context", "evidence_source",
                "evidence_type", "evidence_value", "target_object", "evidence_target_digest",
                "evidence_target_device",
            )
            decision_snapshot = {
                row.key: {field: row.to_dict().get(field) for field in fields}
                for row in confirmed.decisions
            }
            approved_rows = {
                row["item_key"]: row
                for row in current_draft.get("configuration", ())
                if row.get("group_key") in set(selected)
            }
            approval = {
                "envelope_type": "pan_design_approval",
                "context": current_draft["context"],
                "draft_digest": current_draft["digest"],
                "configuration": approved_rows,
                "expires_at": time.time() + workflow.DESIGN_APPROVAL_TTL_SECONDS,
                "decisions": decision_snapshot,
            }
            target_metadata = target_context.metadata if target_context else None
            document = workflow.build_decision_document(source.source_digest, confirmed, target_metadata)
            document["design_approval"] = approval
            document["draft_required"] = True
            return {
                "success": True,
                "approved_count": len(selected),
                "decision_document": document,
                "decisions": confirmed.to_dict(),
            }
        approve = getattr(workflow, "approve_design", None)
        if not callable(approve):
            raise ValueError("This migration pair does not expose a separate approval step.")
        review = self.prepare_pair(pair_id, source, options, target_context=target_context)
        return approve(review, draft, selected_items)

    def build_pair_artifact(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any] | None,
        approval: dict[str, Any],
        *,
        target_context: Any = None,
    ) -> Any:
        workflow = self._pair_application(pair_id)
        if pair_id == "fortigate_to_palo_alto":
            if source.source_vendor != "fortigate":
                raise ValueError("Source vendor does not match the requested migration pair.")
            require_complete_collection(source)
            return self._build_palo_alto_artifact(
                workflow, source, options or {}, approval, target_context=target_context,
            )
        build = getattr(workflow, "build_artifact", None)
        if not callable(build):
            raise ValueError("This migration pair does not expose an approved artifact builder.")
        if source.source_vendor != pair_id.split("_to_", 1)[0]:
            raise ValueError("Source vendor does not match the requested migration pair.")
        require_complete_collection(source)
        return self._call_supported(
            build,
            source.analysis,
            options or {},
            source.source_digest,
            approval,
            **self._target_arguments(target_context),
        )

    def _build_palo_alto_artifact(
        self,
        app: Any,
        source: RequestSource,
        options: dict[str, Any],
        approval_payload: dict[str, Any],
        *,
        target_context: Any = None,
    ) -> dict[str, Any]:
        """Build the FortiGate to PAN-OS artifact with HTTP-equivalent approval checks."""
        document = options.get("decision_document")
        if document is None and isinstance(approval_payload.get("format_version"), int):
            document = approval_payload
        if not isinstance(document, dict):
            raise ValueError("A current approved migration decision document is required")
        design_approval = document.get("design_approval")
        if (not isinstance(design_approval, dict)
                or design_approval.get("envelope_type") != "pan_design_approval"):
            raise ValueError("A current approved migration design is required")
        if not app.approval_is_current(design_approval):
            raise ValueError("Approved migration design has expired")
        decisions = app.load_decision_document(document, source.source_digest)
        fields = (
            "value", "review_state", "approved_operation", "approval_context", "evidence_source",
            "evidence_type", "evidence_value", "target_object", "evidence_target_digest",
            "evidence_target_device",
        )
        decision_snapshot = {
            row.key: {field: row.to_dict().get(field) for field in fields}
            for row in decisions.decisions
        }
        if decision_snapshot != design_approval.get("decisions"):
            raise ValueError("Approved decisions differ from the current migration document")

        bound = design_approval.get("context")
        if not isinstance(bound, dict) or bound.get("source_digest") != source.source_digest:
            raise ValueError("Migration approval belongs to another source configuration")
        target_metadata = target_context.metadata if target_context else None
        target_device = target_context.selected_device if target_context else None
        context = app.draft_context(
            source.source_digest,
            target_metadata,
            options.get("reference_role", bound.get("reference_role")),
            target_device,
            options.get("target_intent", bound.get("intent")),
            options.get("workflow_mode", bound.get("workflow_mode")),
            options.get("conversion_settings", bound.get("conversion_settings")),
        )
        context["overrides"] = options.get("draft_overrides", bound.get("overrides", {}))
        if "service_names" in bound or "service_name_overrides" in options:
            context["service_names"] = options.get("service_name_overrides", bound.get("service_names", {}))
        if context != bound:
            raise ValueError("Approved migration design is stale; prepare and approve it again")

        target = target_context.analysis if target_context else None
        if bound.get("reference_role") != "DESTINATION":
            target = None
            target_device = None
        if options.get("automation_mode", "REVIEW_ONLY") != "REVIEW_ONLY":
            raise ValueError("Approved designs require REVIEW_ONLY planning")
        result = app.run_migration_pipeline(
            source.analysis.extracted.config,
            source.analysis.derived,
            decisions=decisions,
            options=app.PANMigrationOptions(
                service_names=bound.get("service_names", {}),
                conversion_settings=bound.get("conversion_settings", {}),
            ),
            target=target,
            target_device=target_device,
            target_evidence=target_metadata,
            automation_mode=app.PANAutomationMode.REVIEW_ONLY,
            source_digest=source.source_digest,
            approved_item_keys=set(design_approval.get("configuration", {})),
            source_inventory=source.analysis.extracted.source_objects,
            workflow_mode=bound.get("workflow_mode", "DESTINATION_AWARE"),
        )
        app.validate_approved_plan(result.plan, design_approval)
        target_evidence_changed = app.target_evidence_changed(
            document.get("target_evidence"), target_metadata,
        ) or bool(result.invalidated_target_decisions)
        decision_set = result.decisions
        mapping = app.options_mapping(result.options)
        decision_document = app.build_decision_document(source.source_digest, decision_set, target_metadata)
        decision_document["design_approval"] = design_approval
        decision_evidence = app.decision_evidence(decision_set, result.target_findings)
        destination_verified = bool(
            bound.get("reference_role") == "DESTINATION" and target is not None and target_device
        )
        rendered = replace(result.rendered, report={
            **result.rendered.report,
            "source": {"vendor": "fortigate", "digest": source.source_digest},
            "target_evidence": target_metadata,
            "approved_design_digest": design_approval["draft_digest"],
            "workflow_mode": bound.get("workflow_mode", "DESTINATION_AWARE"),
            "destination_verified": destination_verified,
            "review": {
                "target_evidence_changed": target_evidence_changed,
                "invalidated_target_decisions": list(result.invalidated_target_decisions),
                "target_findings": [item.to_dict() for item in result.target_findings],
                "target_plan_findings": [item.to_dict() for item in result.target_plan_findings],
                "target_object_reuse": list(result.target_object_reuse),
                "decision_evidence": decision_evidence,
                "evidence_summary": app.evidence_summary(decision_set, decision_evidence),
                "support_guidance": [item.to_dict() for item in result.support_guidance],
                "recommendations": [item.to_dict() for item in result.recommendations],
                "automation_audit": list(result.automation_audit),
            },
        })
        plan_status = result.artifact_status
        workflow_mode = bound.get("workflow_mode", "DESTINATION_AWARE")
        if workflow_mode != "OFFLINE_EXPORT" and not destination_verified:
            plan_status = "PARTIAL"
            rendered = replace(rendered, report={**rendered.report, "plan_status": plan_status})
        try:
            app.deployment_serial(rendered, decision_document, design_approval)
            deployment = {"eligible": True, "reason": None}
        except app.ArtifactEligibilityError as exc:
            deployment = {"eligible": False, "reason": app.ARTIFACT_ELIGIBILITY_MESSAGES.get(
                exc.reason_code, "Artifact is not eligible; review approval and try again.",
            )}
        rendered = replace(rendered, report={
            **rendered.report,
            "deployment_eligibility": deployment,
            "readiness": {
                "approval": {"current": True, "expires_at": design_approval.get("expires_at")},
                "export": {"status": "NO_CHANGES" if plan_status == "READY_NO_CHANGES" else plan_status,
                           "command_count": len(rendered.commands)},
                "migration": {"complete": plan_status in {"READY", "READY_NO_CHANGES"}},
                "destination": {"verified": destination_verified,
                                "collisions": "ASSESSED" if destination_verified else "UNVERIFIED",
                                "hardware_compatibility": "UNVERIFIED", "licensing": "UNVERIFIED"},
                "deployment": deployment,
            },
            "issues": [item.to_dict() for item in result.support_guidance],
        })
        artifact_id = uuid4().hex
        artifact = {
            "artifact_id": artifact_id,
            "commands": list(rendered.commands),
            "command_count": len(rendered.commands),
            "command_sha256": rendered.report["command_sha256"],
            "report": rendered.report,
            "decision_document": decision_document,
            "mapping": mapping,
        }
        render_counts = rendered.report["render_dispositions"]
        issue_messages = {item["code"]: item["message"] for item in rendered.report["issue_summary"]}
        reasons = []
        for item in rendered.report["items"]:
            if item["render_disposition"] != "BLOCK" and item["command_renderable"]:
                continue
            for code in item["render_blockers"]:
                reasons.append({
                    "code": code, "message": issue_messages.get(code, code.replace("_", " ").capitalize()),
                    "source_vdom": item["source_vdom"], "source_kind": item["source_kind"],
                    "source_name": item["source_name"], "target_name": item["target_name"],
                })
        reasons.extend({
            "code": finding.code, "message": finding.message, "source_vdom": finding.source_vdom,
            "source_kind": finding.source_kind, "source_name": finding.source_name,
            "target_name": finding.target_name,
        } for finding in result.target_plan_findings)
        reasons.extend({
            "code": f"MIGRATION_COVERAGE_{item['status']}", "message": item["reason"],
            "source_vdom": item["source_vdom"], "source_kind": item["source_kind"],
            "source_name": item["source_name"], "target_name": item.get("target_object_type"),
        } for item in result.coverage.get("unplanned", ()))
        blocking = list({(
            row["code"], row["source_vdom"], row["source_kind"], row["source_name"], row["target_name"]
        ): row for row in reasons}.values())
        render_summary = {
            "create": render_counts.get("CREATE", 0),
            "reuse": render_counts.get("REUSE", 0),
            "blocked": render_counts.get("BLOCK", 0),
            "satisfied": rendered.report["satisfied"],
            "command_renderable": rendered.report["command_renderable"],
        }
        if render_counts.get("CONFIGURE"):
            render_summary["configure"] = render_counts["CONFIGURE"]
        missing_codes = {
            "missing_vsys_mapping", "missing_target_vsys", "missing_virtual_router",
            "missing_route_interface", "missing_nat_zone", "missing_nat_interface",
        }
        missing = [item for item in rendered.report["issue_summary"] if item["code"] in missing_codes
                   or "missing target" in item["message"].lower()
                   or "missing palo alto vsys mapping" in item["message"].lower()]
        response = {
            "success": True, "artifact_id": artifact_id, "plan_status": plan_status,
            "commands": list(rendered.commands), "command_count": len(rendered.commands),
            "command_sha256": artifact["command_sha256"], "artifact": artifact,
            "counts": {**rendered.report["counts"], "renderable": rendered.report["command_renderable"]},
            "render_dispositions": render_counts, "render_summary": render_summary,
            "missing_mappings": missing,
            "unresolved_required_mappings": [item.to_dict() for item in result.unresolved_decisions],
            "blocking_reasons": blocking, "target_warnings": result.target_warnings,
            "target_findings": [item.to_dict() for item in result.target_findings],
            "target_plan_findings": [item.to_dict() for item in result.target_plan_findings],
            "target_object_reuse": list(result.target_object_reuse),
            "decision_evidence": decision_evidence,
            "evidence_summary": app.evidence_summary(decision_set, decision_evidence),
            "support_guidance": [item.to_dict() for item in result.support_guidance],
            "recommendations": [item.to_dict() for item in result.recommendations],
            "coverage": result.coverage, "automation_audit": list(result.automation_audit),
            "target_evidence": target_metadata, "target_evidence_changed": target_evidence_changed,
            "invalidated_target_decisions": list(result.invalidated_target_decisions),
            "decisions": decision_set.to_dict(),
            "design_session": result.design_session.to_dict() if result.design_session else None,
            "decision_document": decision_document, "report": rendered.report,
            "validation": {"issue_summary": rendered.report["issue_summary"]},
        }
        if options.get("compact_response") is True:
            response = {key: response[key] for key in (
                "success", "artifact_id", "plan_status", "command_count", "command_sha256",
                "artifact", "counts", "render_summary", "blocking_reasons",
            )}
        return response

    def export_pair_decisions(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any],
        *,
        target_context: Any = None,
    ) -> Any:
        workflow = self._pair_application(pair_id)
        if pair_id == "fortigate_to_palo_alto":
            document = options.get("decision_document", options.get("decisions"))
            target_evidence = document.get("target_evidence") if isinstance(document, dict) else None
            if document is None:
                analysis = source.analysis
                requirements = workflow.build_mapping_requirements(
                    analysis.extracted.config, analysis.derived,
                )
                decisions = workflow.build_decision_set(
                    analysis.extracted.config, analysis.derived, requirements,
                )
            elif isinstance(document, dict) and "format_version" in document:
                decisions = workflow.load_decision_document(document, source.source_digest)
            else:
                decisions = workflow.PANMigrationDecisionSet.from_dict(
                    document if isinstance(document, dict) else {"decisions": document}
                )
            exported = workflow.build_decision_document(source.source_digest, decisions, target_evidence)
            if isinstance(document, dict) and document.get("design_approval"):
                exported["design_approval"] = document["design_approval"]
                exported["draft_required"] = True
            return exported
        export = getattr(workflow, "export_decisions", None)
        if not callable(export):
            raise ValueError("This migration pair does not expose a decision export.")
        if source.source_vendor != pair_id.split("_to_", 1)[0]:
            raise ValueError("Source vendor does not match the requested migration pair.")
        export_options = options
        if pair_id in _DECISION_EXPORT_REVIEW_OPTIONS:
            review = self.prepare_pair(pair_id, source, options, target_context=target_context)
            export_options = review.get("resolved_options", review.get("options", options))
            if hasattr(export_options, "to_dict") and callable(export_options.to_dict):
                export_options = export_options.to_dict()
        return export(source.source_digest, export_options)

    def import_pair_decisions(self, pair_id: str, source: RequestSource, document: Any) -> Any:
        workflow = self._pair_application(pair_id)
        if pair_id == "fortigate_to_palo_alto":
            decision_set = workflow.load_decision_document(document, source.source_digest)
            normalized = workflow.build_decision_document(
                source.source_digest,
                decision_set,
                document.get("target_evidence") if isinstance(document, dict) else None,
            )
            if isinstance(document, dict) and document.get("design_approval"):
                normalized["design_approval"] = document["design_approval"]
                normalized["draft_required"] = True
            return {
                "decision_document": normalized,
                "decisions": decision_set.to_dict(),
                "mapping": workflow.options_mapping(decision_set.to_options()),
            }
        import_decisions = getattr(workflow, "import_decisions", None)
        if not callable(import_decisions):
            raise ValueError("This migration pair does not expose a decision import.")
        if source.source_vendor != pair_id.split("_to_", 1)[0]:
            raise ValueError("Source vendor does not match the requested migration pair.")
        return import_decisions(document, source.source_digest)

    def palo_alto_action(
        self,
        action: str,
        source: RequestSource,
        payload: dict[str, Any],
        *,
        target_context: Any = None,
    ) -> dict[str, Any]:
        """Run a FortiGate to PAN-OS review operation without a Flask request."""
        if source.source_vendor != "fortigate" or not isinstance(payload, dict):
            raise ValueError("A FortiGate source and JSON request are required")
        require_complete_collection(source)
        app = self._pair_application("fortigate_to_palo_alto")
        analysis = source.analysis
        target = target_context.analysis if target_context else None
        target_metadata = target_context.metadata if target_context else None
        target_device = target_context.selected_device if target_context else None
        document = payload.get("decision_document")
        if document is None and isinstance(payload.get("options"), dict):
            document = payload["options"].get("decision_document")

        if action == "decisions.approve":
            keys = payload.get("decision_keys")
            if (not isinstance(keys, list) or not keys
                    or any(not isinstance(key, str) for key in keys) or len(set(keys)) != len(keys)):
                raise ValueError("decision_keys must be a non-empty array of unique strings")
            previous = app.load_decision_document(document, source.source_digest)
            previous, invalidated = app.reconcile_target_evidence(previous, target_metadata)
            results = app.auto_review_results(analysis.extracted.config, analysis.derived, previous, target, target_device)
            by_key = {item.key: item for item in previous.decisions}
            for key in keys:
                result = results.get(key)
                if result is None or result.get("status") not in {"VERIFIED", "DERIVED"} or not result.get("value"):
                    raise ValueError(f"Decision {key!r} is no longer VERIFIED or DERIVED")
            for key in keys:
                result = results[key]
                if result.get("uses_target_evidence"):
                    identity = app.target_evidence_identity(target_metadata)
                    if identity is None or identity[1] is None:
                        raise ValueError("Target-backed approval requires a selected PAN-OS device")
                    target_digest, evidence_device = identity
                else:
                    target_digest, evidence_device = None, None
                by_key[key] = replace(
                    by_key[key], value=result["value"], review_state=app.PANDecisionReviewState.CONFIRMED,
                    evidence_source="ENGINEER", evidence_type="APPROVED_AUTO_REVIEW",
                    evidence_value=result["status"], target_object=result["value"],
                    evidence_target_digest=target_digest, evidence_target_device=evidence_device,
                )
            decisions = app.PANMigrationDecisionSet(tuple(sorted(by_key.values(), key=lambda item: item.key)))
            return {
                "success": True, "approved_count": len(keys), "decisions": decisions.to_dict(),
                "decision_document": {**app.build_decision_document(source.source_digest, decisions, target_metadata),
                                      "draft_required": True},
                "invalidated_target_decisions": list(invalidated),
            }

        if action == "automation.run":
            enabled = payload.get("enabled_policies", [])
            if not isinstance(enabled, list) or any(not isinstance(item, str) for item in enabled):
                raise ValueError("enabled_policies must be an array of policy names")
            policies = tuple(app.AutomationPolicy(item) for item in enabled)
            if len(set(policies)) != len(policies):
                raise ValueError("enabled_policies must contain unique policy names")
            decisions = app.load_decision_document(document, source.source_digest)
            decisions, invalidated = app.reconcile_target_evidence(decisions, target_metadata)
            result = app.run_automation_until_stable(
                analysis.extracted.config, analysis.derived, decisions, target, target_device,
                target_evidence=target_metadata, enabled_policies=policies,
            )
            return {
                "success": True, "decisions": result.decisions.to_dict(),
                "decision_document": {**app.build_decision_document(source.source_digest, result.decisions, target_metadata),
                                      "draft_required": True},
                "audit": list(result.audit), "iterations": result.iterations, "stable": result.stable,
                "invalidated_target_decisions": list(invalidated),
            }

        if action == "target-intent.import":
            previous = app.load_decision_document(document, source.source_digest) if document else None
            requirements = app.build_mapping_requirements(analysis.extracted.config, analysis.derived)
            decisions = app.build_decision_set(analysis.extracted.config, analysis.derived, requirements, previous)
            decisions, invalidated = app.reconcile_target_evidence(decisions, target_metadata)
            decisions = app.apply_target_intent(
                analysis.extracted.config, decisions, payload.get("intent", payload.get("yaml", {})),
            )
            automation = app.run_automation_until_stable(
                analysis.extracted.config, analysis.derived, decisions, target, target_device,
                target_evidence=target_metadata,
                enabled_policies=payload.get("enabled_policies", ()),
            )
            decisions = automation.decisions
            auto = app.auto_review_results(analysis.extracted.config, analysis.derived, decisions, target, target_device)
            return {
                "success": True, "decisions": decisions.to_dict(),
                "decision_document": {**app.build_decision_document(source.source_digest, decisions, target_metadata),
                                      "draft_required": True},
                "auto_decisions": auto, "target_intent": app.export_target_intent(decisions),
                "automation_audit": list(automation.audit), "automation_stable": automation.stable,
                "invalidated_target_decisions": list(invalidated),
            }

        if action == "target-intent.export":
            decisions = app.load_decision_document(document, source.source_digest)
            return {"success": True, "yaml": app.export_target_intent(decisions)}

        if action == "rules.apply":
            rule_type = payload.get("rule_type")
            previous = app.load_decision_document(document, source.source_digest)
            if rule_type == "REPEATED_ZONE_ACTION":
                decisions = app.apply_repeated_zone_action(
                    analysis.extracted.config, previous,
                    source_vdom=payload.get("source_vdom"), source_zone=payload.get("source_zone"),
                    value=payload.get("value"), apply_to=payload.get("apply_to"),
                )
                return {
                    "success": True, "applied_count": len(payload.get("apply_to", ())),
                    "decision_document": {**app.build_decision_document(source.source_digest, decisions,
                        document.get("target_evidence")), "draft_required": True},
                }
            raw_type = "ZONE_TO_MEMBERS" if rule_type == "APPLY_ZONE_TO_MEMBERS" else rule_type
            rule_type = app.MigrationRuleType(raw_type)
            affected = app.rule_affected_decision_keys(
                analysis.extracted.config, previous, rule_type, payload.get("source_key"),
            )
            apply_to = payload.get("apply_to")
            if (not isinstance(apply_to, list) or not apply_to
                    or any(not isinstance(key, str) for key in apply_to)
                    or len(set(apply_to)) != len(apply_to) or not set(apply_to) <= set(affected)):
                raise ValueError("apply_to must select unique decision keys in the current server-validated scope")
            if rule_type == app.MigrationRuleType.ZONE_TO_MEMBERS:
                decisions = app.apply_zone_to_members(
                    analysis.extracted.config, previous, source_key=payload.get("source_key"),
                    value=payload.get("value"), apply_to=apply_to,
                )
                return {
                    "success": True, "applied_count": len(apply_to),
                    "decision_document": {**app.build_decision_document(source.source_digest, decisions,
                        document.get("target_evidence")), "draft_required": True},
                }
            results = app.classify_auto_decisions(
                analysis.extracted.config, analysis.derived, previous, target, target_device,
            )
            return {
                "success": True, "re_evaluated_count": len(apply_to),
                "auto_decisions": {key: results.get(key, {"status": "MANUAL"}) for key in apply_to},
                "decision_document": {**app.build_decision_document(source.source_digest, previous,
                    target_metadata or document.get("target_evidence")), "draft_required": True},
            }

        if action == "interfaces.confirm":
            selections = payload.get("selections")
            if not isinstance(selections, list):
                raise ValueError("Interface mapping selections are required")
            decisions = app.load_decision_document(document, source.source_digest)
            if any(row.approved_operation for row in decisions.decisions):
                decisions = app.PANMigrationDecisionSet(tuple(
                    replace(row, approved_operation=None, approval_context=None) for row in decisions.decisions
                ))
                document = app.build_decision_document(source.source_digest, decisions, target_metadata)
            role = payload.get("reference_role")
            role = app.draft_context(source.source_digest, target_metadata, role)["reference_role"]
            destination = target_context if role != "TEMPLATE" else None
            if role == "TEMPLATE" and payload.get("reviewed_target_evidence") != target_metadata:
                raise app.InterfaceMappingConfirmationError("Target evidence changed; refresh and review the mappings again.")
            state = app.confirm_interface_mappings(
                analysis.extracted.config, analysis.derived, source.source_digest,
                previous_document=document,
                selections=selections,
                reviewed_target_evidence=None if role == "TEMPLATE" else payload.get("reviewed_target_evidence"),
                target=destination.analysis if destination else None,
                target_device=destination.selected_device if destination else None,
                target_metadata=destination.metadata if destination else None,
                target_device_count=len(target_context.devices) if target_context else 0,
            )
            return self._palo_alto_review_payload(source, {"target_context": target_context, **state})

        raise ValueError("Unsupported FortiGate to Palo Alto application action")

    def verify_pair_artifact(self, pair_id: str, artifact: Any) -> Any:
        if pair_id == "fortigate_to_palo_alto":
            from fwmigrate.web_support.artifact_signing import verify_artifact

            rendered = verify_artifact(artifact)
            document = artifact.get("decision_document")
            if not isinstance(document, dict):
                raise ValueError("A migration decision document is required")
            app = self._pair_application(pair_id)
            approval = document.get("design_approval")
            app.validate_artifact_approval(rendered, document, approval)
            return {
                **artifact,
                "source_digest": rendered.report.get("source", {}).get("digest"),
                "command_text": "\n".join(rendered.commands),
            }
        workflow = self._pair_application(pair_id)
        verify = getattr(workflow, "verify_export_artifact", None)
        if not callable(verify):
            raise ValueError("This migration pair does not expose an export artifact verifier.")
        verified = verify(artifact)
        if pair_id == "palo_alto_to_fortigate":
            report = verified.get("report")
            commands = verified.get("commands")
            if (not isinstance(report, dict) or not isinstance(report.get("source_digest"), str)
                    or not isinstance(commands, list) or any(not isinstance(line, str) for line in commands)):
                raise ValueError("The verified FortiOS artifact is missing its source or commands")
            return {
                **verified,
                "source_digest": report["source_digest"],
                "command_text": "\n".join(commands),
            }
        return verified

    def preview_pair_artifact(self, pair_id: str, artifact: Any) -> dict[str, Any]:
        verified = self.verify_pair_artifact(pair_id, artifact)
        files = verified.get("files")
        if isinstance(files, dict):
            preview = {}
            for name, row in files.items():
                if not isinstance(name, str) or not isinstance(row, dict) or not isinstance(row.get("content"), str):
                    raise ValueError("The verified artifact contains an invalid preview file")
                content = row["content"]
                preview[name] = {
                    "text": content,
                    "sha256": row.get("sha256") or hashlib.sha256(content.encode("utf-8")).hexdigest(),
                    "byte_count": row.get("byte_count", len(content.encode("utf-8"))),
                }
            return {"files": preview, "report": verified.get("report", {})}
        text = verified.get("command_text")
        if isinstance(text, str):
            return {
                "text": text,
                "command_sha256": verified.get("command_sha256") or hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "report": verified.get("report", {}),
            }
        raise ValueError("This migration artifact does not expose a text preview")

    def command_preview_pair_artifact(self, pair_id: str, artifact: Any) -> dict[str, str]:
        verified = self.verify_pair_artifact(pair_id, artifact)
        text = verified.get("command_text")
        digest = verified.get("command_sha256")
        if not isinstance(text, str):
            raise ValueError("This migration artifact does not expose a command preview")
        actual_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest is not None and digest != actual_digest:
            raise ValueError("Migration command preview failed its integrity check")
        if pair_id == "fortigate_to_palo_alto":
            report = verified.get("report", {})
            decisions = (verified.get("decision_document") or {}).get("decisions", [])
            return {
                "commands": text.splitlines() if text else [],
                "command_text": text,
                "command_count": len(text.splitlines()) if text else 0,
                "command_sha256": actual_digest,
                "no_changes_required": not text,
                "review_summary": {
                    "pending": sum(item.get("review_state") == "PENDING"
                                    and item.get("mode") not in {"AUTO", "UNSUPPORTED"} for item in decisions),
                    "manual": report.get("counts", {}).get("MANUAL_REVIEW", 0),
                    "unsupported": report.get("counts", {}).get("UNSUPPORTED", 0),
                },
            }
        return {"text": text, "command_sha256": actual_digest}

    def preview_pair_commands(
        self,
        pair_id: str,
        source: RequestSource,
        options: dict[str, Any] | None = None,
        *,
        target_context: Any = None,
    ) -> dict[str, Any]:
        if pair_id not in _LEGACY_PIPELINE_PAIRS:
            raise ValueError("This migration pair requires an approved artifact for command preview")
        app = self._pair_application(pair_id)
        if source.source_vendor != pair_id.split("_to_", 1)[0]:
            raise ValueError("Source vendor does not match the requested migration pair")
        require_complete_collection(source)
        pipeline = getattr(app, "run_migration_pipeline", None)
        if not callable(pipeline):
            raise ValueError("This migration pair does not expose a command preview")
        result = self._call_supported(
            pipeline,
            source.analysis,
            options or {},
            **self._target_arguments(target_context),
        )
        return {
            "success": True,
            "candidate_text": result.candidate_text,
            "candidate_sha256": result.candidate_sha256,
            "deployable_text": result.deployable_text,
            "deployable_sha256": result.deployable_sha256,
            "deployment_ready": result.plan.deployment_ready,
        }

    def build_pair_export_files(
        self,
        pair_id: str,
        source: RequestSource,
        *,
        action: str,
        artifact: Any = None,
        options: dict[str, Any] | None = None,
        target_context: Any = None,
    ) -> dict[str, bytes]:
        """Build verified native export bytes for a pair download or bundle."""
        workflow = self._pair_application(pair_id)
        source_vendor = pair_id.split("_to_", 1)[0]
        if source.source_vendor != source_vendor:
            raise ValueError("Source vendor does not match the requested migration pair.")
        require_complete_collection(source)

        if action == "commands" and artifact is None and pair_id in _LEGACY_PIPELINE_PAIRS:
            result = self.preview_pair_commands(pair_id, source, options, target_context=target_context)
            deployable = result["deployable_text"]
            content = deployable if deployable is not None else result["candidate_text"]
            if not isinstance(content, str):
                raise ValueError("This migration pair did not produce a text export")
            extension = "set" if pair_id.endswith("_palo_alto") else "conf"
            prefix = "deployable" if deployable is not None else "candidate"
            return {f"{prefix}_config.{extension}": content.encode("utf-8")}

        if action == "bundle" and artifact is None and callable(getattr(workflow, "build_bundle_files", None)):
            run_pipeline = getattr(workflow, "run_migration_pipeline", None)
            if not callable(run_pipeline):
                raise ValueError("This migration pair does not expose an offline bundle builder.")
            result = self._call_supported(
                run_pipeline,
                source.analysis,
                options or {},
                **self._target_arguments(target_context),
            )
            files = workflow.build_bundle_files(result, source_digest=source.source_digest)
        else:
            verified = self.verify_pair_artifact(pair_id, artifact)
            verified_source_digest = verified.get("source_digest") or verified.get("report", {}).get("source", {}).get("digest")
            if verified_source_digest != source.source_digest:
                raise ValueError("Export source differs from the approved artifact")
            if (pair_id == "fortigate_to_palo_alto" and action in {"bundle", "commands"}
                    and not verified.get("command_text")
                    and verified.get("plan_status", verified.get("report", {}).get("plan_status")) != "READY_NO_CHANGES"):
                raise ValueError("No PAN-OS commands are currently renderable")
            if action == "commands" and isinstance(verified.get("command_text"), str):
                command_name = getattr(workflow, "COMMANDS_FILE", None)
                if pair_id in _COMMAND_EXPORT_NAMES:
                    command_name = _COMMAND_EXPORT_NAMES[pair_id]
                if not isinstance(command_name, str):
                    formats = migration_workflows.get(*pair_id.split("_to_", 1)).supported_formats
                    command_name = f"migration_{pair_id}.{formats[0] if formats else 'txt'}"
                files = {command_name: verified["command_text"].encode("utf-8")}
            else:
                source_files = verified.get("files")
                if action == "bundle":
                    files = {}
                    if isinstance(source_files, dict):
                        for name, row in source_files.items():
                            if (not isinstance(name, str) or not isinstance(row, dict)
                                    or not isinstance(row.get("content"), str)):
                                raise ValueError("The verified artifact contains an invalid export file")
                            files[name] = row["content"].encode("utf-8")
                    if isinstance(verified.get("command_text"), str):
                        command_name = getattr(workflow, "COMMANDS_FILE", None)
                        if pair_id in _COMMAND_EXPORT_NAMES:
                            command_name = _COMMAND_EXPORT_NAMES[pair_id]
                        if not isinstance(command_name, str):
                            formats = migration_workflows.get(*pair_id.split("_to_", 1)).supported_formats
                            command_name = f"migration_{pair_id}.{formats[0] if formats else 'txt'}"
                        files[command_name] = verified["command_text"].encode("utf-8")
                    if not files:
                        raise ValueError("The verified artifact contains no export files")
                else:
                    if not isinstance(source_files, dict):
                        raise ValueError("The verified artifact contains no export files")
                    constant_name = {
                        "commands": "COMMANDS_FILE",
                        "management-operations": "MANAGEMENT_FILE",
                        "management-commands": "COMMANDS_FILE",
                        "gaia-config": "GAIA_FILE",
                        "fmc-operations": "OPERATION_FILE",
                        "fmc-curl": "CURL_FILE",
                        "instructions": "INSTRUCTIONS_FILE",
                    }.get(action, action.upper().replace("-", "_") + "_FILE")
                    filename = getattr(workflow, constant_name, None)
                    if not isinstance(filename, str):
                        filename = {
                            "fmc-operations": "cisco_fmc_operations.json",
                            "bindings": "cisco_fmc_bindings.json",
                            "fmc-curl": "cisco_fmc_curl.sh",
                            "instructions": "ftd_application_instructions.txt",
                        }.get(action)
                    if not isinstance(filename, str) or filename not in source_files:
                        raise ValueError("This migration artifact does not contain the requested export file")
                    content = source_files[filename].get("content")
                    if not isinstance(content, str):
                        raise ValueError("The verified artifact contains an invalid export file")
                    files = {filename: content.encode("utf-8")}

        if action == "bundle":
            workbook = BytesIO()
            self._reporters.get(source_vendor).export_excel(
                source.analysis, workbook, source_name=source.source_name
            )
            files["source_inventory.xlsx"] = workbook.getvalue()
        if not files or any(not isinstance(name, str) or not name or "/" in name or "\\" in name for name in files):
            raise ValueError("Migration export contains an invalid file set")
        return files
