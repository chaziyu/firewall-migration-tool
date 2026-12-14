"""Transport-independent migration design and pair workflow dispatch."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from fwmigrate.application.contracts import AnalysisResult, MigrationRequest
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import NotFoundError, ValidationError
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import FORMAT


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
    """Coordinates directional migration pair discovery and planning."""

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
