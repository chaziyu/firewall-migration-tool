"""Transport-independent migration execution and target-intent workflows."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
import logging
from time import perf_counter
from typing import Any, Callable

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError
from fwmigrate.application.migration.approval import MigrationApprovalService
from fwmigrate.application.migration.design import require_complete_collection
from fwmigrate.application.source.intake import compute_source_digest_bytes
from fwmigrate.collection.snapshot import sanitize_source


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


class MigrationExecutionService:
    """Coordinates pair-specific migration pipelines and target-intent operations."""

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
    ) -> dict[str, Any]:
        pair = (source_vendor.casefold(), target_vendor.casefold())
        if pair not in {("fortigate", "palo_alto"), ("palo_alto", "fortigate")}:
            if self.deps.migration_workflows is None:
                raise NotFoundError("Migration pair is not implemented")
            try:
                workflow = self.deps.migration_workflows.get(source_vendor, target_vendor)
            except KeyError as exc:
                raise NotFoundError("Migration pair is not implemented") from exc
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
        output_path: Any,
        run_pipeline_fn: Callable[..., Any] | None = None,
    ) -> Any:
        from fwmigrate.conversion.fortigate_to_palo_alto import (
            PANMigrationOptions,
            run_migration_pipeline,
        )
        from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
        execute_pipeline = run_pipeline_fn or run_migration_pipeline

        source_text = sanitize_source("fortigate", input_text)
        analysis = self.deps.source_reporters.get("fortigate").analyze_source(source_text)

        result = execute_pipeline(
            analysis.extracted.config,
            analysis.derived,
            options=PANMigrationOptions(**mapping),
            workflow_mode="OFFLINE_EXPORT",
            include_interface_zones=True,
            source_inventory=analysis.extracted.source_objects,
        )
        PANSetRenderer().write_files(result.rendered, output_path)
        return result

    def generate_offline_design(self, entry, prepared, draft_digest, selected_groups, *, uuid_factory):
        """Approve and render a retained offline draft without a document round trip."""
        require_complete_collection(entry)
        state, draft = prepared["state"], prepared["draft"]
        body = state["_draft_body"]
        if (body["digest"] != draft_digest or draft.context["source_digest"] != entry.source_digest
                or draft.context["workflow_mode"] != "OFFLINE_EXPORT"
                or draft.context["reference_role"] is not None or state["target_context"] is not None):
            raise ValueError("Draft is stale; prepare and review the current configuration")
        confirmed, approval = MigrationApprovalService().approve_prepared_design(
            state, draft, body, selected_groups,
        )
        decision_set, design_approval = confirmed, approval
        app_mod = _fg_pa_app()
        analysis = entry.analysis
        started = perf_counter()
        result = app_mod.run_migration_pipeline(
            analysis.extracted.config,
            analysis.derived,
            decisions=decision_set,
            options=app_mod.PANMigrationOptions(
                service_names=design_approval["context"].get("service_names", {}),
                conversion_settings=design_approval["context"].get("conversion_settings", {}),
            ),
            source_digest=entry.source_digest,
            planner=self.deps.migration_planners.get("fortigate", "palo_alto"),
            approved_item_keys=set(design_approval["configuration"]),
            source_inventory=analysis.extracted.source_objects,
            workflow_mode=design_approval["context"]["workflow_mode"],
            _prepared_plan=draft,
            _trusted_prepared_decisions=True,
        )
        planned = perf_counter()
        app_mod.validate_approved_plan(result.plan, design_approval)
        logging.getLogger(__name__).debug("PAN migration generation pipeline %.1f ms; approved-plan validation %.1f ms",
                                        (planned - started) * 1000, (perf_counter() - planned) * 1000)
        decision_set = result.decisions
        mapping = app_mod.options_mapping(result.options)
        decision_document = app_mod.build_decision_document(entry.source_digest, decision_set)
        decision_document["design_approval"] = design_approval
        decision_evidence = app_mod.decision_evidence(decision_set, result.target_findings)

        rendered = replace(
            result.rendered,
            report={
                **result.rendered.report,
                "source": {"vendor": "fortigate", "digest": entry.source_digest},
                "target_evidence": None,
                "approved_design_digest": design_approval["draft_digest"],
                "workflow_mode": design_approval["context"]["workflow_mode"],
                "destination_verified": False,
                "review": {
                    "target_evidence_changed": False,
                    "invalidated_target_decisions": list(result.invalidated_target_decisions),
                    "target_findings": [item.to_dict() for item in result.target_findings],
                    "target_plan_findings": [item.to_dict() for item in result.target_plan_findings],
                    "target_object_reuse": list(result.target_object_reuse),
                    "decision_evidence": decision_evidence,
                    "evidence_summary": app_mod.evidence_summary(decision_set, decision_evidence),
                    "support_guidance": [item.to_dict() for item in result.support_guidance],
                },
            },
        )
        plan_status = result.artifact_status
        # Verify export integrity without implying live deployment is available.
        app_mod.validate_artifact_approval(rendered, decision_document, design_approval)
        deployment_eligibility = {"eligible": False, "reason": "Live deployment is unavailable; validate and apply the offline export manually."}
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
                    "migration": {
                        "complete": plan_status in {"READY", "READY_NO_CHANGES"} and result.coverage.get("complete", False),
                        "scope_complete": plan_status in {"READY", "READY_NO_CHANGES"},
                    },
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
            for item in result.coverage.get("unplanned", ()) if not item.get("scope_excluded")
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
            "command_count": len(rendered.commands),
            "command_sha256": artifact["command_sha256"],
            "artifact": artifact,
            "counts": {**counts, "renderable": rendered.report["command_renderable"]},
            "render_summary": render_summary,
            "blocking_reasons": blocking_reasons,
        }
        return response
