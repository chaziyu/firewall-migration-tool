"""Per-category coverage report builder (never a single misleading success rate)."""

from __future__ import annotations

from typing import Any

from ..models import ASAFGMigrationPlan, PlanningStatus, TargetAction, ValidationStatus


def _empty_bucket() -> dict[str, int]:
    return {
        "total": 0,
        "supported": 0,
        "planned": 0,
        "reused": 0,
        "converted": 0,
        "manual_required": 0,
        "unsupported": 0,
        "blocked": 0,
        "dependency_blocked": 0,
        "semantic_blocked": 0,
        "unverified": 0,
    }


def _category_for(family: str) -> str:
    return {
        "address": "Objects",
        "address6": "Objects",
        "service": "Services",
        "addrgrp": "Groups",
        "addrgrp6": "Groups",
        "service_group": "Groups",
        "schedule": "Schedules",
        "interface": "Interfaces",
        "zone": "Interfaces",
        "static_route": "Routes",
        "policy": "Policies",
        "nat": "NAT",
        "central_snat": "NAT",
        "vip": "NAT",
        "ippool": "NAT",
        "vpn": "VPN",
    }.get(family, "Other")


def build_coverage_report(plan: ASAFGMigrationPlan) -> dict[str, Any]:
    categories: dict[str, dict[str, int]] = {
        name: _empty_bucket()
        for name in ("Objects", "Services", "Groups", "Schedules", "Interfaces", "Routes", "Policies", "NAT", "VPN")
    }
    for item in plan.items:
        cat = _category_for(item.family)
        bucket = categories.setdefault(cat, _empty_bucket())
        bucket["total"] += 1
        if item.planning_status is PlanningStatus.SUPPORTED:
            bucket["supported"] += 1
            if item.target_action is TargetAction.REUSE:
                bucket["reused"] += 1
            elif item.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}:
                bucket["planned"] += 1
                if item.validation_status is ValidationStatus.VERIFIED:
                    bucket["converted"] += 1
        elif item.planning_status is PlanningStatus.MANUAL_REQUIRED:
            bucket["manual_required"] += 1
        elif item.planning_status in {PlanningStatus.UNSUPPORTED, PlanningStatus.AMBIGUOUS}:
            bucket["unsupported"] += 1

        if item.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT}:
            bucket["blocked"] += 1
        elif item.validation_status is ValidationStatus.DEPENDENCY_BLOCKED:
            bucket["dependency_blocked"] += 1
        elif item.validation_status is ValidationStatus.SEMANTIC_BLOCKED:
            bucket["semantic_blocked"] += 1
        elif item.validation_status is ValidationStatus.UNVERIFIED:
            bucket["unverified"] += 1

    return {
        "categories": categories,
        "semantic_validation": {
            "total_items": len(plan.items),
            "verified_items": sum(1 for i in plan.items if i.validation_status is ValidationStatus.VERIFIED),
            "blocked_items": sum(
                1
                for i in plan.items
                if i.validation_status
                in {
                    ValidationStatus.BLOCKED,
                    ValidationStatus.CONFLICT,
                    ValidationStatus.DEPENDENCY_BLOCKED,
                    ValidationStatus.SEMANTIC_BLOCKED,
                }
            ),
            "unverified_items": sum(1 for i in plan.items if i.validation_status is ValidationStatus.UNVERIFIED),
        },
        "deployment_readiness": {
            "deployment_ready": plan.deployment_ready,
            "blocker_count": len(plan.deployment_blockers),
            "blockers": list(plan.deployment_blockers),
            "device_integration_status": "DEVICE_INTEGRATION_NOT_RUN",
        },
    }
