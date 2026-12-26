"""Transport-independent migration execution, automation, and target-intent workflows."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
import logging
from time import perf_counter
from typing import Any, Callable

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError
from fwmigrate.application.migration.approval import MigrationApprovalService
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.application.migration.design import clone_analysis, require_complete_collection
from fwmigrate.application.source.intake import compute_source_digest_bytes
from fwmigrate.collection.snapshot import sanitize_source


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


class MigrationExecutionService:
    """Coordinates pair-specific migration pipelines, automation, and target-intent operations."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def run_cli_pair(
        self,
        *,
        source_vendor: str,
        target_vendor: str,
        input_path: Any,
        output_path: Any,
        zone_map_path: Any = None,
        target_config_path: Any = None,
        output_format: str = "set",
        explicit_pan_options: bool = False,
    ) -> dict[str, Any]:
        pair = (source_vendor.casefold(), target_vendor.casefold())
        if pair not in {("fortigate", "palo_alto"), ("palo_alto", "fortigate")}:
            if self.deps.migration_workflows is None:
                raise NotFoundError("Migration pair is not implemented")
            try:
                workflow = self.deps.migration_workflows.get(source_vendor, target_vendor)
            except KeyError as exc:
                raise NotFoundError("Migration pair is not implemented") from exc
            if explicit_pan_options:
                raise ValidationError("--target-device, --target-intent and --automation-mode are PAN-OS-specific options")
            if not workflow.export_available or workflow.cli_application is None:
                raise ConflictError("Migration pair is registered but its CLI export is not available")
            if output_format not in workflow.supported_formats:
                raise ValidationError(
                    f"Use --format {' or '.join(workflow.supported_formats)} "
                    f"for {workflow.source_vendor} -> {workflow.target_vendor}"
                )
            workflow.cli_application(
                input_path=input_path,
                output_path=output_path,
                format=output_format,
                mapping_path=zone_map_path,
                target_config_path=target_config_path,
            )
            return {"mode": "workflow", "workflow": workflow}
        return {"mode": "legacy_pair", "pair": pair}

    def run_cli_palo_alto_to_fortigate(
        self,
        *,
        input_text: str,
        mapping: dict[str, Any],
        target_text: str | None = None,
        output_path: Any,
    ) -> Any:
        from fwmigrate.conversion.palo_alto_to_fortigate.application import (
            run_migration_pipeline as run_reverse_pipeline,
            write_files as write_reverse_files,
        )

        reverse_source = self.deps.source_reporters.get("palo_alto").analyze_source(
            sanitize_source("palo_alto", input_text)
        )
        reverse_target = None
        target_digest = None
        if target_text is not None:
            sanitized_target = sanitize_source("fortigate", target_text)
            reverse_target = self.deps.source_reporters.get("fortigate").analyze_source(sanitized_target)
            target_digest = compute_source_digest_bytes(sanitized_target.encode("utf-8"), "fortigate")
        _, rendered, _ = run_reverse_pipeline(
            reverse_source,
            mapping,
            target=reverse_target,
            target_digest=target_digest,
        )
        write_reverse_files(rendered, output_path)
        return rendered

    def run_cli_fortigate_to_palo_alto(
        self,
        *,
        input_text: str,
        mapping: dict[str, Any],
        target_text: str | None = None,
        target_device: str | None = None,
        target_intent: str | None = None,
        automation_mode: str = "VERIFIED_AND_DERIVED",
        output_path: Any,
        target_devices_fn: Callable[[Any], Any] | None = None,
        run_pipeline_fn: Callable[..., Any] | None = None,
    ) -> Any:
        from fwmigrate.conversion.fortigate_to_palo_alto import (
            PANAutomationMode,
            PANMigrationOptions,
            run_migration_pipeline,
        )
        from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
        from fwmigrate.conversion.fortigate_to_palo_alto.target.suggestions import target_devices

        resolve_devices = target_devices_fn or target_devices
        execute_pipeline = run_pipeline_fn or run_migration_pipeline

        source_text = sanitize_source("fortigate", input_text)
        analysis = self.deps.source_reporters.get("fortigate").analyze_source(source_text)

        target = None
        selected_device = None
        target_evidence = None
        if target_text is not None:
            sanitized_target = sanitize_source("palo_alto", target_text)
            target = self.deps.source_reporters.get("palo_alto").analyze_source(sanitized_target)
            target_digest = compute_source_digest_bytes(sanitized_target.encode("utf-8"), "palo_alto")
            devices = resolve_devices(target)
            selected_device = target_device or (devices[0] if len(devices) == 1 else None)
            if target_device and target_device not in devices:
                raise ValidationError("Selected target device is not present in the PAN-OS XML")
            if len(devices) > 1 and not selected_device:
                raise ValidationError(
                    "PAN-OS XML contains multiple devices; specify --target-device explicitly"
                )
            target_evidence = {
                "vendor": "palo_alto",
                "config_digest": target_digest,
                "device": selected_device,
            }
        elif target_device:
            raise ValidationError("--target-device requires --target-config")

        result = execute_pipeline(
            analysis.extracted.config,
            analysis.derived,
            options=PANMigrationOptions(**mapping),
            target=target,
            target_device=selected_device,
            target_evidence=target_evidence,
            target_intent=target_intent,
            automation_mode=PANAutomationMode(automation_mode.upper()),
            include_interface_zones=True,
            source_inventory=analysis.extracted.source_objects,
        )
        PANSetRenderer().write_files(result.rendered, output_path)
        return result

    def run_fortigate_to_palo_alto_automation(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        enabled = payload.get("enabled_policies", [])
        if not isinstance(enabled, list) or any(not isinstance(item, str) for item in enabled):
            raise ValueError("enabled_policies must be an array of policy names")
        enabled_tuple = tuple(app_mod.AutomationPolicy(item) for item in enabled)
        if len(set(enabled_tuple)) != len(enabled_tuple):
            raise ValueError("enabled_policies must contain unique policy names")
        document = payload.get("decision_document")
        decisions = app_mod.load_decision_document(document, entry.source_digest)
        analysis = clone_analysis(entry)
        target_context = target_context_loader(payload)
        decisions, invalidated_target_decisions = app_mod.reconcile_target_evidence(
            decisions,
            target_context.metadata if target_context else None,
        )
        result = app_mod.run_automation_until_stable(
            analysis.extracted.config,
            analysis.derived,
            decisions,
            target_context.analysis if target_context else None,
            target_context.selected_device if target_context else None,
            target_evidence=target_context.metadata if target_context else None,
            enabled_policies=enabled_tuple,
        )
        return {
            "success": True,
            "decisions": result.decisions.to_dict(),
            "decision_document": {
                **app_mod.build_decision_document(
                    entry.source_digest,
                    result.decisions,
                    target_context.metadata if target_context else None,
                ),
                "draft_required": True,
            },
            "audit": list(result.audit),
            "iterations": result.iterations,
            "stable": result.stable,
            "invalidated_target_decisions": list(invalidated_target_decisions),
        }

    def import_target_intent(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        document = payload.get("decision_document")
        previous = app_mod.load_decision_document(document, entry.source_digest) if document else None
        analysis = clone_analysis(entry)
        requirements = app_mod.build_mapping_requirements(analysis.extracted.config, analysis.derived)
        target_context = target_context_loader(payload)
        target_metadata = target_context.metadata if target_context else None
        decisions = app_mod.build_decision_set(analysis.extracted.config, analysis.derived, requirements, previous)
        decisions, invalidated_target_decisions = app_mod.reconcile_target_evidence(decisions, target_metadata)
        decisions = app_mod.apply_target_intent(
            analysis.extracted.config,
            decisions,
            payload.get("intent", payload.get("yaml", {})),
        )
        target = target_context.analysis if target_context else None
        device = target_context.selected_device if target_context else None
        automation = app_mod.run_automation_until_stable(
            analysis.extracted.config,
            analysis.derived,
            decisions,
            target,
            device,
            target_evidence=target_metadata,
            enabled_policies=payload.get("enabled_policies", ()),
        )
        decisions = automation.decisions
        auto = app_mod.auto_review_results(analysis.extracted.config, analysis.derived, decisions, target, device)
        return {
            "success": True,
            "decisions": decisions.to_dict(),
            "decision_document": {
                **app_mod.build_decision_document(
                    entry.source_digest,
                    decisions,
                    target_context.metadata if target_context else None,
                ),
                "draft_required": True,
            },
            "auto_decisions": auto,
            "target_intent": app_mod.export_target_intent(decisions),
            "automation_audit": list(automation.audit),
            "automation_stable": automation.stable,
            "invalidated_target_decisions": list(invalidated_target_decisions),
        }

    def export_target_intent(self, payload: dict[str, Any], entry: AnalysisResult) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        decisions = app_mod.load_decision_document(payload.get("decision_document"), entry.source_digest)
        return {"success": True, "yaml": app_mod.export_target_intent(decisions)}

    def import_mapping_yaml(self, yaml_text: str) -> dict[str, Any]:
        import yaml

        app_mod = _fg_pa_app()
        mapping = yaml.safe_load(yaml_text) or {}
        if not isinstance(mapping, dict):
            raise ValueError("Mapping YAML must contain an object")
        app_mod.PANMigrationOptions(**mapping)
        return {"success": True, "mapping": mapping}

    def execute_fortigate_to_palo_alto(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        source_vendor: str,
        target_vendor: str,
        target_context_loader: Callable[[dict[str, Any]], Any],
        uuid_factory: Callable[[], Any],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
        prepared_plan_loader: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        require_complete_collection(entry)
        analysis = entry.analysis
        approval_service = MigrationApprovalService()
        serialized, design_approval = approval_service.validate_reviewed_design_document(
            payload,
            entry,
            target_context_loader=target_context_loader,
            strict=True,
            envelope_verifier=envelope_verifier,
        )
        if design_approval is None:
            raise ValueError("Review and approve the deterministic draft before building an artifact")
        decision_set = app_mod.load_decision_document(serialized, entry.source_digest)

        target_context = target_context_loader(
            {**payload, "workflow_mode": payload.get("workflow_mode", design_approval["context"]["workflow_mode"])}
        )
        target_evidence_changed = app_mod.target_evidence_changed(
            serialized.get("target_evidence") if isinstance(serialized, dict) else None,
            target_context.metadata if target_context else None,
        )
        target = target_context.analysis if target_context else None
        target_device = target_context.selected_device if target_context else None
        if design_approval["context"]["reference_role"] != "DESTINATION":
            target, target_device = None, None
        if payload.get("automation_mode", "REVIEW_ONLY") != "REVIEW_ONLY":
            raise ValueError("Approved designs require REVIEW_ONLY planning")
        automation_mode = app_mod.PANAutomationMode.REVIEW_ONLY

        started = perf_counter()
        result = app_mod.run_migration_pipeline(
            analysis.extracted.config,
            analysis.derived,
            decisions=decision_set,
            options=app_mod.PANMigrationOptions(
                service_names=design_approval["context"].get("service_names", {}),
                conversion_settings=design_approval["context"].get("conversion_settings", {}),
            ),
            target=target,
            target_device=target_device,
            target_evidence=target_context.metadata if target_context else None,
            automation_mode=automation_mode,
            source_digest=entry.source_digest,
            planner=self.deps.migration_planners.get(source_vendor, target_vendor),
            target_object_reuse_classifier=self.deps.object_reuse_classifier,
            approved_item_keys=set(design_approval["configuration"]),
            source_inventory=analysis.extracted.source_objects,
            workflow_mode=design_approval["context"]["workflow_mode"],
            _prepared_plan=prepared_plan_loader(design_approval) if prepared_plan_loader else None,
        )
        planned = perf_counter()
        app_mod.validate_approved_plan(result.plan, design_approval)
        logging.getLogger(__name__).debug("PAN migration generation pipeline %.1f ms; approved-plan validation %.1f ms",
                                        (planned - started) * 1000, (perf_counter() - planned) * 1000)
        target_evidence_changed = target_evidence_changed or bool(result.invalidated_target_decisions)
        decision_set = result.decisions
        mapping = app_mod.options_mapping(result.options)
        safe_target_evidence = target_context.metadata if target_context else None
        decision_document = app_mod.build_decision_document(entry.source_digest, decision_set, safe_target_evidence)
        decision_document["design_approval"] = design_approval
        decision_evidence = app_mod.decision_evidence(decision_set, result.target_findings)

        rendered = replace(
            result.rendered,
            report={
                **result.rendered.report,
                "source": {"vendor": "fortigate", "digest": entry.source_digest},
                "target_evidence": safe_target_evidence,
                "approved_design_digest": design_approval["draft_digest"],
                "workflow_mode": design_approval["context"]["workflow_mode"],
                "destination_verified": bool(
                    design_approval["context"]["reference_role"] == "DESTINATION"
                    and target is not None
                    and target_device
                ),
                "review": {
                    "target_evidence_changed": target_evidence_changed,
                    "invalidated_target_decisions": list(result.invalidated_target_decisions),
                    "target_findings": [item.to_dict() for item in result.target_findings],
                    "target_plan_findings": [item.to_dict() for item in result.target_plan_findings],
                    "target_object_reuse": list(result.target_object_reuse),
                    "decision_evidence": decision_evidence,
                    "evidence_summary": app_mod.evidence_summary(decision_set, decision_evidence),
                    "support_guidance": [item.to_dict() for item in result.support_guidance],
                    "recommendations": [item.to_dict() for item in result.recommendations],
                    "automation_audit": list(result.automation_audit),
                },
            },
        )
        plan_status = result.artifact_status
        workflow_mode = design_approval["context"]["workflow_mode"]
        if workflow_mode != "OFFLINE_EXPORT" and not rendered.report["destination_verified"]:
            plan_status = "PARTIAL"
            rendered = replace(rendered, report={**rendered.report, "plan_status": plan_status})
        try:
            app_mod.deployment_serial(rendered, decision_document, design_approval)
            deployment_eligibility = {"eligible": True, "reason": None}
        except app_mod.ArtifactEligibilityError as exc:
            deployment_eligibility = {
                "eligible": False,
                "reason": app_mod.ARTIFACT_ELIGIBILITY_MESSAGES.get(
                    exc.reason_code,
                    "Artifact is not eligible; review approval and try again.",
                ),
            }
        rendered = replace(
            rendered,
            report={
                **rendered.report,
                "deployment_eligibility": deployment_eligibility,
                "readiness": {
                    "approval": {"current": True, "expires_at": design_approval["expires_at"]},
                    "export": {
                        "status": "NO_CHANGES" if plan_status == "READY_NO_CHANGES" else plan_status,
                        "command_count": len(rendered.commands),
                    },
                    "migration": {"complete": plan_status in {"READY", "READY_NO_CHANGES"}},
                    "destination": {
                        "verified": rendered.report["destination_verified"],
                        "collisions": "ASSESSED" if rendered.report["destination_verified"] else "UNVERIFIED",
                        "hardware_compatibility": "UNVERIFIED",
                        "licensing": "UNVERIFIED",
                    },
                    "deployment": deployment_eligibility,
                },
                "issues": [item.to_dict() for item in result.support_guidance],
            },
        )
        artifact_id = uuid_factory().hex
        artifact = {
            "artifact_id": artifact_id,
            "expires_at": design_approval.get("expires_at"),
            "commands": list(rendered.commands),
            "command_count": len(rendered.commands),
            "command_sha256": rendered.report["command_sha256"],
            "report": rendered.report,
            "decision_document": decision_document,
            "mapping": mapping,
        }

        counts = rendered.report["counts"]
        render_counts = rendered.report["render_dispositions"]
        mapping_codes = {
            "missing_vsys_mapping",
            "missing_target_vsys",
            "missing_virtual_router",
            "missing_route_interface",
            "missing_nat_zone",
            "missing_nat_interface",
        }
        missing = [
            issue
            for issue in rendered.report["issue_summary"]
            if issue["code"] in mapping_codes
            or "missing target" in issue["message"].lower()
            or "missing palo alto vsys mapping" in issue["message"].lower()
        ]
        issue_messages = {item["code"]: item["message"] for item in rendered.report["issue_summary"]}
        reasons = []
        for item in rendered.report["items"]:
            if item["render_disposition"] != "BLOCK" and item["command_renderable"]:
                continue
            for code in item["render_blockers"]:
                reasons.append(
                    {
                        "code": code,
                        "message": issue_messages.get(code, code.replace("_", " ").capitalize()),
                        "source_vdom": item["source_vdom"],
                        "source_kind": item["source_kind"],
                        "source_name": item["source_name"],
                        "target_name": item["target_name"],
                    }
                )
        reasons.extend(
            {
                "code": finding.code,
                "message": finding.message,
                "source_vdom": finding.source_vdom,
                "source_kind": finding.source_kind,
                "source_name": finding.source_name,
                "target_name": finding.target_name,
            }
            for finding in result.target_plan_findings
        )
        reasons.extend(
            {
                "code": f"MIGRATION_COVERAGE_{item['status']}",
                "message": item["reason"],
                "source_vdom": item["source_vdom"],
                "source_kind": item["source_kind"],
                "source_name": item["source_name"],
                "target_name": item.get("target_object_type"),
            }
            for item in result.coverage.get("unplanned", ())
        )
        blocking_reasons = list(
            {
                (item["code"], item["source_vdom"], item["source_kind"], item["source_name"], item["target_name"]): item
                for item in reasons
            }.values()
        )
        render_summary = {
            "create": render_counts.get("CREATE", 0),
            "reuse": render_counts.get("REUSE", 0),
            "blocked": render_counts.get("BLOCK", 0),
            "satisfied": rendered.report["satisfied"],
            "command_renderable": rendered.report["command_renderable"],
        }
        if render_counts.get("CONFIGURE"):
            render_summary["configure"] = render_counts["CONFIGURE"]
        response: dict[str, Any] = {
            "success": True,
            "artifact_id": artifact_id,
            "plan_status": plan_status,
            "commands": list(rendered.commands),
            "command_count": len(rendered.commands),
            "command_sha256": artifact["command_sha256"],
            "artifact": artifact,
            "counts": {**counts, "renderable": rendered.report["command_renderable"]},
            "render_dispositions": render_counts,
            "render_summary": render_summary,
            "missing_mappings": missing,
            "unresolved_required_mappings": [item.to_dict() for item in result.unresolved_decisions],
            "blocking_reasons": blocking_reasons,
            "target_warnings": result.target_warnings,
            "target_findings": [item.to_dict() for item in result.target_findings],
            "target_plan_findings": [item.to_dict() for item in result.target_plan_findings],
            "target_object_reuse": list(result.target_object_reuse),
            "decision_evidence": decision_evidence,
            "evidence_summary": app_mod.evidence_summary(decision_set, decision_evidence),
            "support_guidance": [item.to_dict() for item in result.support_guidance],
            "recommendations": [item.to_dict() for item in result.recommendations],
            "coverage": result.coverage,
            "automation_audit": list(result.automation_audit),
            "target_evidence": safe_target_evidence,
            "target_evidence_changed": target_evidence_changed,
            "invalidated_target_decisions": list(result.invalidated_target_decisions),
            "decisions": decision_set.to_dict(),
            "design_session": result.design_session.to_dict() if result.design_session else None,
            "decision_document": decision_document,
            "report": rendered.report,
            "validation": {"issue_summary": rendered.report["issue_summary"]},
        }
        if payload.get("compact_response") is True:
            # The signed artifact contains the complete evidence; keep only the React summaries beside it.
            response = {
                key: response[key]
                for key in (
                    "success",
                    "artifact_id",
                    "plan_status",
                    "command_count",
                    "command_sha256",
                    "artifact",
                    "counts",
                    "render_summary",
                    "blocking_reasons",
                )
            }
        return response
