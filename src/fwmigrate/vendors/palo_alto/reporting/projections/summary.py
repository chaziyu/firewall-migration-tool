"""Canonical summary projection shared by Web and Excel renderers."""

from __future__ import annotations

from typing import Any

from ..common.metadata import extract_report_metadata


def project_summary(context) -> dict[str, Any]:
    """Produce a single consistent summary dict from PANReportContext."""
    metadata = extract_report_metadata(context)
    return {
        **metadata,
        "counts": dict(context.derived.counts),
        "validation_errors": len(context.validation.errors),
        "validation_warnings": len(context.validation.warnings),
        "validation_infos": len(context.validation.infos),
        "unresolved_references": len(context.derived.unresolved_references),
    }


__all__ = ["project_summary"]
