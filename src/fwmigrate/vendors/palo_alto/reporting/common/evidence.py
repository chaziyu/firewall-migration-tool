"""Shared evidence and validation review helpers for reporting."""

from __future__ import annotations

from typing import Any


def format_review_reasons(context, item: Any) -> list[str]:
    """Return deduplicated validation review reasons for a PAN-OS source object."""
    return list(dict.fromkeys(context.review_reasons(item)))


def format_finding_evidence(issue: Any) -> dict[str, Any]:
    """Project a PANOSValidationIssue into a format-neutral evidence dictionary."""
    return {
        "code": getattr(issue, "code", ""),
        "severity": issue.severity,
        "category": getattr(issue, "category", "configuration"),
        "domain": issue.domain,
        "field": issue.field,
        "scope": issue.scope_identity,
        "source_name": issue.source_name,
        "source_path": issue.source_path,
        "message": issue.message,
        "evidence": getattr(issue, "evidence", ""),
    }


__all__ = ["format_finding_evidence", "format_review_reasons"]
