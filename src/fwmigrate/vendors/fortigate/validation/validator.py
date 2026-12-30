from __future__ import annotations

from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from .models import ValidationFinding, ValidationIssue, ValidationResult, ValidationSeverity
from .context import ValidationContext
from .registry import run_rules


def validate_config(config: FortiGateConfig, *, derived: DerivedViews | None = None,
                    source_metadata: object | None = None) -> ValidationResult:
    """Validate source and derived evidence without modifying either."""
    context = ValidationContext.prepare(config, derived=derived, source_metadata=source_metadata)
    return _build_validation_result(run_rules(context))


def _build_validation_result(findings: list[ValidationFinding]) -> ValidationResult:
    retained = []
    seen = set()
    for finding in findings:
        evidence = finding.evidence
        # Only deduplicate proven occurrences. Unidentified emissions remain distinct.
        if evidence.source_identity is not None and evidence.source_occurrence is not None:
            key = (finding.code, evidence.source_identity, evidence.source_occurrence,
                   finding.issue.field, evidence.upstream_code, evidence.resolution, finding.issue.message)
            if key in seen:
                continue
            seen.add(key)
        retained.append(finding)
    result = ValidationResult(issues=_deduplicate_issues([finding.issue for finding in retained]))
    result._findings = tuple(retained)
    return result


def _deduplicate_issues(
    issues: list[ValidationIssue],
) -> list[ValidationIssue]:
    """
    Remove duplicate diagnostics while preserving deterministic order.

    Some failures can be discovered through more than one derived path.
    """

    result: list[ValidationIssue] = []

    seen: set[
        tuple[
            ValidationSeverity,
            str,
            str,
            str | None,
            str | None,
            str,
        ]
    ] = set()

    for issue in issues:
        key = (
            issue.severity,
            issue.domain,
            issue.vdom,
            issue.object_name,
            issue.field,
            issue.message,
        )

        if key in seen:
            continue

        seen.add(key)
        result.append(issue)

    return result
