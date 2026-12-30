"""FortiGate Internet Service name resolution."""

from __future__ import annotations

from ...model.common.scope import source_scope
from .index import ReferenceIndex
from .models import ReferenceKind


def resolve_internet_service_name(
    index: ReferenceIndex, *, vdom: str, name: str,
) -> tuple[str, object | None]:
    status, target = index.lookup(
        ReferenceKind.INTERNET_SERVICE_NAME,
        scope=source_scope("vdom", vdom),
        name=name,
    )
    if status == "Ambiguous":
        return status, None
    if target is None:
        return "Unavailable", None
    if target.internet_service_id is None:
        return "Invalid ID", target
    return "Resolved", target
