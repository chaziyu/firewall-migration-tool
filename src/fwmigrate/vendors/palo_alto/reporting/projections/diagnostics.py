"""Diagnostic projections (findings, unresolved references, source inventory)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_finding_evidence
from ..common.identity import report_scope_id


def project_findings(context) -> Iterable[dict[str, Any]]:
    for issue in context.validation.issues:
        yield format_finding_evidence(issue)


def project_unresolved_references(context) -> Iterable[dict[str, Any]]:
    for item in context.relationships.reference_resolutions:
        if item.status not in {"UNRESOLVED", "AMBIGUOUS"}:
            continue
        yield {
            "status": item.status,
            "owner_family": item.owner_family,
            "owner_name": item.owner_name,
            "owner_field": item.owner_field,
            "reference_name": item.reference_name,
            "expected_family": item.expected_family,
            "reason": item.resolution_reason,
            "classification": getattr(item, "classification", ""),
        }


def project_source_inventory(context) -> Iterable[dict[str, Any]]:
    for record in context.config.source_inventory:
        yield {
            "kind": record.kind,
            "name": record.name,
            "scope": report_scope_id(record),
            "source_path": record.source_path,
            "source_order": record.source_order,
        }


__all__ = [
    "project_findings",
    "project_source_inventory",
    "project_unresolved_references",
]
