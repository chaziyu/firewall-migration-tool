from __future__ import annotations

from fwmigrate.vendors.fortigate.validation.index import ValidationIssueIndex
from fwmigrate.vendors.fortigate.validation.models import (
    ValidationFinding, FindingCode,
    ValidationResult,
    ValidationSeverity,
)


def _sample_result() -> ValidationResult:
    return ValidationResult(findings=tuple([
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.WARNING, "address", "root", "dup", "subnet", "m1"),
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.ERROR, "service", "root", "dup", "port", "m2"),
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.INFO, "address", "other", "dup", "subnet", "m3"),
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.WARNING, "nat", "root", "pol1", "nat", "m4"),
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.WARNING, "address", "root", "obj2", "subnet", "m5"),
        ValidationFinding(FindingCode.SOURCE_MALFORMED, ValidationSeverity.ERROR, "system", "root", None, "host", "m6"),
    ]))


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


def test_result_counts_follow_immutable_findings():
    from dataclasses import replace

    result = _sample_result()
    assert result.has_errors is True
    assert result.error_count == 2
    assert result.warning_count == 3
    updated = replace(result, findings=(*result.findings, ValidationFinding(
        FindingCode.NAT, ValidationSeverity.ERROR, "nat", "root", "p2", "nat", "m7"
    )))
    assert updated.error_count == 3
    assert result.error_count == 2
    assert not replace(result, findings=()).has_errors
