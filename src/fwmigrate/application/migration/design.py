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


def require_complete_collection(entry: AnalysisResult) -> None:
    """Ensure live-collected sources are complete before migration planning or export."""
    if getattr(entry, "collection_status", None) is not None and entry.collection_status != CollectionStatus.SUCCESS:
        raise ValidationError("Migration requires a complete live collection; this source is PARTIAL or FAILED.")
    evidence = getattr(entry, "evidence", None)
    if isinstance(evidence, dict) and evidence.get("format") == FORMAT and any(
        not part.get("complete") or part.get("status") not in {"SUCCESS", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "EMPTY"}
        for part in evidence.get("parts", ())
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
