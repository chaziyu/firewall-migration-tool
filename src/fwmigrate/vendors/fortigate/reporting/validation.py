"""Neutral FortiGate validation finding projections."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from ..validation.index import ValidationIssueIndex
from ..validation.models import ValidationResult


def project_validation_rows(
    validation: ValidationResult,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Project validation issues into standard six-field rows and severity counts."""
    severity_counts: dict[str, int] = defaultdict(int)
    rows: list[dict[str, Any]] = []
    for issue in validation.issues:
        severity = getattr(issue.severity, "value", str(issue.severity))
        severity_counts[severity] += 1
        rows.append(
            {
                "severity": severity,
                "domain": issue.domain,
                "vdom": issue.vdom,
                "object_name": issue.object_name,
                "field": issue.field,
                "message": issue.message,
            }
        )
    return rows, dict(severity_counts)


def issue_messages(
    issue_index: ValidationIssueIndex,
    *,
    vdom: str,
    names: Iterable[object],
    domains: Iterable[str] = (),
) -> list[str]:
    return [issue.message for issue in issue_index.issues_for(vdom, names, domains)]
