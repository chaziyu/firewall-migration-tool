"""Migration Decisions, Coverage, Validation Report, and Deployment Manifest for PAN-OS 11.1."""

from __future__ import annotations

from typing import Any

from ..models import ASAPAMigrationPlan, PlanningStatus, TargetAction, ValidationStatus


def build_decisions_document(plan: ASAPAMigrationPlan) -> dict[str, Any]:
    return {
        "source_vendor": plan.source_vendor,
        "target_vendor": plan.target_vendor,
        "target_version": plan.target_version,
        "plan_digest": plan.plan_digest,
        "total_decisions": len(plan.decisions),
        "unresolved_blockers": sum(1 for d in plan.decisions if d.severity == "blocker" and not d.resolved),
        "decisions": [d.to_dict() for d in plan.decisions],
    }


def build_coverage_report(plan: ASAPAMigrationPlan) -> dict[str, Any]:
    def _bucket() -> dict[str, int]:
        return {
            "total": 0, "supported": 0, "planned": 0, "reused": 0, "converted": 0,
            "manual_required": 0, "unsupported": 0, "blocked": 0,
            "dependency_blocked": 0, "semantic_blocked": 0, "unverified": 0,
        }

    cats = {n: _bucket() for n in ("Objects", "Services", "Groups", "Schedules", "Interfaces", "Routes", "Policies", "NAT", "VPN")}
    fmap = {
        "address": "Objects", "service": "Services", "address_group": "Groups", "service_group": "Groups",
        "schedule": "Schedules", "interface": "Interfaces", "zone": "Interfaces", "static_route": "Routes",
        "security_rule": "Policies", "nat_rule": "NAT", "vpn": "VPN",
    }
    for it in plan.items:
        b = cats.setdefault(fmap.get(it.family, "Other"), _bucket())
        b["total"] += 1
        if it.planning_status is PlanningStatus.SUPPORTED:
            b["supported"] += 1
            if it.target_action is TargetAction.REUSE:
                b["reused"] += 1
            elif it.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}:
                b["planned"] += 1
                if it.validation_status is ValidationStatus.VERIFIED:
                    b["converted"] += 1
        elif it.planning_status is PlanningStatus.MANUAL_REQUIRED:
            b["manual_required"] += 1
        else:
            b["unsupported"] += 1
        if it.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT}:
            b["blocked"] += 1
        elif it.validation_status is ValidationStatus.DEPENDENCY_BLOCKED:
            b["dependency_blocked"] += 1
        elif it.validation_status is ValidationStatus.SEMANTIC_BLOCKED:
            b["semantic_blocked"] += 1
        elif it.validation_status is ValidationStatus.UNVERIFIED:
            b["unverified"] += 1

    return {
        "categories": cats,
        "semantic_validation": {
            "total_items": len(plan.items),
            "verified_items": sum(1 for i in plan.items if i.validation_status is ValidationStatus.VERIFIED),
            "blocked_items": sum(1 for i in plan.items if i.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT, ValidationStatus.DEPENDENCY_BLOCKED, ValidationStatus.SEMANTIC_BLOCKED}),
            "unverified_items": sum(1 for i in plan.items if i.validation_status is ValidationStatus.UNVERIFIED),
        },
        "deployment_readiness": {
            "deployment_ready": plan.deployment_ready,
            "blocker_count": len(plan.deployment_blockers),
            "blockers": list(plan.deployment_blockers),
            "device_integration_status": "DEVICE_INTEGRATION_NOT_RUN",
        },
    }


def build_migration_report(
    plan: ASAPAMigrationPlan,
    *,
    validation_report: dict[str, Any],
    coverage_report: dict[str, Any],
    candidate_sha256: str,
    deployable_sha256: str | None,
    candidate_count: int,
    deployable_count: int,
) -> dict[str, Any]:
    return {
        "source_vendor": plan.source_vendor,
        "target_vendor": plan.target_vendor,
        "target_version": plan.target_version,
        "target_vsys": plan.target_vsys,
        "virtual_router": plan.virtual_router,
        "plan_digest": plan.plan_digest,
        "plan_status": "READY" if plan.deployment_ready else "PARTIAL",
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
        "translation_index": list(plan.translation_index),
        "reconciliation_notes": list(plan.reconciliation_notes),
        "device_integration_status": "DEVICE_INTEGRATION_NOT_RUN",
    }
