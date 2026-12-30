from __future__ import annotations

from fwmigrate.vendors.fortigate.validation.index import ValidationIssueIndex
from fwmigrate.vendors.fortigate.validation.models import (
    ValidationIssue,
    ValidationResult,
    ValidationSeverity,
)


def _sample_result() -> ValidationResult:
    return ValidationResult(issues=[
        ValidationIssue(ValidationSeverity.WARNING, "address", "root", "dup", "subnet", "m1"),
        ValidationIssue(ValidationSeverity.ERROR, "service", "root", "dup", "port", "m2"),
        ValidationIssue(ValidationSeverity.INFO, "address", "other", "dup", "subnet", "m3"),
        ValidationIssue(ValidationSeverity.WARNING, "nat", "root", "pol1", "nat", "m4"),
        ValidationIssue(ValidationSeverity.WARNING, "address", "root", "obj2", "subnet", "m5"),
        ValidationIssue(ValidationSeverity.ERROR, "system", "root", None, "host", "m6"),
    ])


def test_index_exact_scope_domain_and_deterministic_order():
    result = _sample_result()
    index = ValidationIssueIndex(result)

    # Exact VDOM isolation for duplicate display names
    assert [i.message for i in index.issues_for("root", ["dup"])] == ["m1", "m2"]
    assert [i.message for i in index.issues_for("other", ["dup"])] == ["m3"]
    assert [i.message for i in index.issues_for("missing", ["dup"])] == []

    # Single-domain fast path
    assert [i.message for i in index.issues_for("root", ["dup"], ["address"])] == ["m1"]
    assert [i.message for i in index.issues_for("root", ["dup"], ["service"])] == ["m2"]
    assert [i.message for i in index.issues_for("root", ["dup"], ["nat"])] == []

    # Multi-name, multi-domain preserves original issue order
    assert [i.message for i in index.issues_for("root", ["obj2", "dup"], ["service", "address"])] == [
        "m1", "m2", "m5",
    ]
    assert [i.message for i in index.issues_for("root", ["pol1", "dup"])] == ["m1", "m2", "m4"]

    # Empty names returns VDOM issues in original order (with optional domain filter)
    assert [i.message for i in index.issues_for("root", [])] == ["m1", "m2", "m4", "m5", "m6"]
    assert [i.message for i in index.issues_for("root", [], ["address", "nat"])] == ["m1", "m4", "m5"]

    # Empty/None name filtering
    assert [i.message for i in index.issues_for("root", [None, ""])] == ["m1", "m2", "m4", "m5", "m6"]


def test_result_counts_track_mutable_issues_without_stale_cache():
    result = _sample_result()
    assert result.has_errors is True
    assert result.error_count == 2
    assert result.warning_count == 3

    result.issues.append(ValidationIssue(ValidationSeverity.ERROR, "nat", "root", "p2", "nat", "m7"))
    assert result.error_count == 3

    result.issues.clear()
    assert result.has_errors is False
    assert result.error_count == 0
    assert result.warning_count == 0

