"""Collection completeness and manifest evaluation for Cisco FMC."""

from ....contracts import CollectionError, CollectionStatus
from .scope import scope_for_part_name


def part_status(complete, items):
    """Return the collection part status string for a fetched resource family."""
    if complete and items:
        return "SUCCESS"
    if complete:
        return "EMPTY"
    if items:
        return "PARTIAL"
    return "FAILED"


def evaluate_collection(parts):
    """Evaluate overall CollectionStatus, build resource manifest, and list incomplete warnings."""
    usable = any(part.count for part in parts)
    failed = any(not part.complete for part in parts)
    status = CollectionStatus.PARTIAL if failed and usable else CollectionStatus.FAILED if failed else CollectionStatus.SUCCESS
    if status == CollectionStatus.FAILED:
        raise CollectionError("FMC returned no usable configuration and some resources failed.")
    manifest = [
        {
            "resource": part.name,
            "scope": scope_for_part_name(part.name),
            "status": part.status,
            "count": part.count,
            "reason_code": part.failure_reason,
        }
        for part in parts
    ]
    warnings = tuple(f"{part.name}: collection incomplete" for part in parts if not part.complete)
    return status, manifest, warnings
