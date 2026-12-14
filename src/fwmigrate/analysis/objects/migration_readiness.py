"""Planner-evidence-only migration readiness labels."""

from enum import Enum


class MigrationReadiness(str, Enum):
    SUPPORTED = "supported"
    TRANSFORMATION_REQUIRED = "transformation_required"
    MANUAL_REVIEW = "manual_review"
    UNSUPPORTED = "unsupported"
    UNVERIFIED = "unverified"


def migration_readiness(object_id: str, planner_evidence: dict[str, dict] | None) -> dict[str, str | None]:
    evidence = (planner_evidence or {}).get(object_id)
    if not evidence or evidence.get("status") not in {item.value for item in MigrationReadiness if item is not MigrationReadiness.UNVERIFIED}:
        return {"object_id": object_id, "migration_readiness": MigrationReadiness.UNVERIFIED.value, "evidence": None}
    return {"object_id": object_id, "migration_readiness": evidence["status"], "evidence": evidence.get("reference")}
