"""Full Migration Report, Validation Report, and Deployment Manifest Builders."""

from __future__ import annotations

from typing import Any

from ..models import ASAFGMigrationPlan
from .decisions import build_decisions_document


def build_validation_report(
    plan: ASAFGMigrationPlan,
    schema_errors: list[str],
    ref_errors: list[str],
    order_errors: list[str],
) -> dict[str, Any]:
    return {
        "schema_errors": schema_errors,
        "reference_errors": ref_errors,
        "ordering_errors": order_errors,
        "passed": not (schema_errors or ref_errors or order_errors),
        "deployment_ready": plan.deployment_ready,
        "deployment_blockers": list(plan.deployment_blockers),
    }


def build_migration_report(
    plan: ASAFGMigrationPlan,
    *,
    validation_report: dict[str, Any],
    coverage_report: dict[str, Any],
    candidate_sha256: str,
    deployable_sha256: str | None,
    candidate_count: int,
    deployable_count: int,
) -> dict[str, Any]:
    plan_status = "READY" if plan.deployment_ready else "PARTIAL"
    return {
        "source_vendor": plan.source_vendor,
        "target_vendor": plan.target_vendor,
        "target_version": plan.target_version,
        "target_vdom": plan.target_vdom,
        "vdom_mode": plan.vdom_mode,
        "plan_digest": plan.plan_digest,
        "plan_status": plan_status,
        "deployment_ready": plan.deployment_ready,
        "deployment_available": False,
        "export_is_complete_migration": plan.deployment_ready,
        "candidate_count": candidate_count,
        "candidate_sha256": candidate_sha256,
        "deployable_count": deployable_count,
        "deployable_sha256": deployable_sha256,
        "scope": plan.scope.to_dict() if plan.scope else None,
        "target_requirements": plan.target_requirements,
        "decisions": build_decisions_document(plan),
        "coverage": coverage_report,
        "validation": validation_report,
        "findings": list(plan.findings),
        "egress_proofs": list(plan.egress_proofs),
        "nat_precedence": list(plan.nat_precedence),
        "reconciliation_notes": list(plan.reconciliation_notes),
        "device_integration_status": "DEVICE_INTEGRATION_NOT_RUN",
    }


def build_deployment_manifest(
    plan: ASAFGMigrationPlan,
    *,
    candidate_sha256: str,
    deployable_sha256: str | None,
) -> dict[str, Any]:
    return {
        "pair": "cisco_asa_to_fortigate",
        "target_version": plan.target_version,
        "target_vdom": plan.target_vdom,
        "plan_digest": plan.plan_digest,
        "deployment_ready": plan.deployment_ready,
        "live_deployment_supported": False,
        "blockers": list(plan.deployment_blockers),
        "artifacts": {
            "candidate_config": {"filename": "candidate_config.conf", "sha256": candidate_sha256},
            "deployable_config": (
                {"filename": "deployable_config.conf", "sha256": deployable_sha256}
                if deployable_sha256 is not None
                else None
            ),
        },
        "safety_gates": [
            "target_capability_preflight",
            "target_snapshot_comparison",
            "dependency_closure",
            "semantic_block_fixed_point",
            "rule_ordering_verification",
            "secret_redaction_check",
            "operator_approval_required",
            "no_atomic_cli_guarantee_disclosed",
        ],
    }
