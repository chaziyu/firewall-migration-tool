"""FortiGate broken reference collection."""

from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from ...model.config import FortiGateConfig
from .index import ReferenceIndex
from .models import BrokenReference

if TYPE_CHECKING:
    from ..dependencies import RelationshipContext


def collect_broken_references(
    config: FortiGateConfig,
    *,
    index: ReferenceIndex | None = None,
    on_reference: Callable[[str, str], None] | None = None,
    context: RelationshipContext | None = None,
) -> list[BrokenReference]:
    """
    Check migration-relevant direct references.

    This reports problems only; it never modifies source data.
    """

    if context is None:
        from ..dependencies import build_relationship_context

        context = build_relationship_context(config, references=index)
    if index is not None and context.references is not index:
        raise ValueError("Reference context and index must share the same ReferenceIndex")
    issues: list[BrokenReference] = []
    for occurrence in context.occurrences:
        if on_reference is not None and occurrence.callback_enabled:
            on_reference(occurrence.source_vdom, occurrence.reference)
        resolution = context.resolve_occurrence(occurrence)
        if resolution.status.value == "Resolved":
            continue
        if not occurrence.report_broken_reference:
            continue
        issues.append(
            BrokenReference(
                source_kind=occurrence.source_kind,
                source_vdom=occurrence.source_vdom,
                source_name=occurrence.source_name,
                source_field=occurrence.source_field,
                reference=occurrence.reference,
                expected_kinds=occurrence.allowed_kinds,
                resolution_status=resolution.status.value,
            )
        )
    return issues
