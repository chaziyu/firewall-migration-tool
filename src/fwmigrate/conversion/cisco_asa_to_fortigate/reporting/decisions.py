"""Migration Decisions export formatter."""

from __future__ import annotations

from typing import Any

from ..models import ASAFGMigrationPlan


def build_decisions_document(plan: ASAFGMigrationPlan) -> dict[str, Any]:
    return {
        "source_vendor": plan.source_vendor,
        "target_vendor": plan.target_vendor,
        "target_version": plan.target_version,
        "plan_digest": plan.plan_digest,
        "total_decisions": len(plan.decisions),
        "unresolved_blockers": sum(1 for d in plan.decisions if d.severity == "blocker" and not d.resolved),
        "decisions": [d.to_dict() for d in plan.decisions],
    }
