from collections import Counter

import pytest

from fwmigrate.extraction.diagnostics import (
    DiagnosticStatus, ExtractionEvidence, aggregate_diagnostics, classify_extraction, section_coverage_rows,
    inventory_coverage_rows, inventory_diagnostic_rows,
)
from fwmigrate.source_reporting.diagnostics import append_reference_findings
from fwmigrate.vendors.cisco_ftd.diagnostics import fmc_coverage_rows, fmc_inventory_count, fmc_inventory_rows
from fwmigrate.vendors.cisco_ftd.model.source import CiscoFTDConfig
from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage, write_diagnostic_inventory


@pytest.mark.parametrize(("evidence", "expected"), [
    (ExtractionEvidence(), "UNAVAILABLE"),
    (ExtractionEvidence(proven_empty=True), "EMPTY"),
    (ExtractionEvidence(excluded=True, observed=True), "EXCLUDED"),
    (ExtractionEvidence(observed=True, mapped=True), "EXTRACTED"),
    (ExtractionEvidence(observed=True, mapped=True, retained_extra=True), "EXTRACTED_WITH_EXTRA"),
    (ExtractionEvidence(observed=True, mapped=True, meaningful_gap=True), "PARTIAL"),
    (ExtractionEvidence(observed=True, retained_source=True), "SOURCE_ONLY"),
    (ExtractionEvidence(observed=True), "UNSUPPORTED"),
])
def test_atomic_status(evidence, expected):
    assert classify_extraction(evidence).value == expected


def test_aggregate_keeps_unavailable_and_excluded_distinct():
    assert aggregate_diagnostics({}) == DiagnosticStatus.UNAVAILABLE
    assert aggregate_diagnostics({"EXCLUDED": 3}) == DiagnosticStatus.EXCLUDED
    assert aggregate_diagnostics({"UNAVAILABLE": 2}) == DiagnosticStatus.UNAVAILABLE
    assert aggregate_diagnostics({"EXTRACTED": 1, "SOURCE_ONLY": 1}) == DiagnosticStatus.PARTIAL
    assert aggregate_diagnostics({"EXTRACTED": 1, "EXTRACTED_WITH_EXTRA": 1}) == DiagnosticStatus.EXTRACTED_WITH_EXTRA


def test_unknown_counts_do_not_prove_empty_and_zero_does_not_prove_mapping():
    rows = list(section_coverage_rows([
        {"path": "unknown", "status": "UNKNOWN", "object_count_source": None},
        {"path": "empty", "status": "UNKNOWN", "object_count_source": 0, "supported_empty": True},
        {"path": "zero", "status": "EXTRACTED", "object_count_source": 4, "object_count_extracted": 0},
    ]))
    assert [row["status"] for row in rows] == ["UNAVAILABLE", "EMPTY", "UNSUPPORTED"]
    assert rows[0]["source_records"] is None


def test_section_outcome_can_describe_mapping_without_a_typed_count():
    rows = list(section_coverage_rows([
        {"path": "network", "status": "PARTIAL", "object_count_source": 2},
        {"path": "hostname", "status": "EXTRACTED", "object_count_source": 1},
    ]))
    assert [row["status"] for row in rows] == ["PARTIAL", "EXTRACTED"]
    assert all(row["typed_objects"] is None for row in rows)


def test_fmc_field_buckets_and_safe_inventory_are_separate():
    config = CiscoFTDConfig(source_plane="fmc-backup", source_metadata={
        "lina_acl_rows": [{"name": "acl", "line": 42, "source_plane": "fmc-backup-lina", "source_context": "rev:1",
                           "password": "secret-value", "raw_line": "password secret-value"}],
    })
    config.set_field_accounting([
        {"name": "Rule.enabled", "status": "Extracted", "count": 2, "source_plane": "vms", "target": None},
        {"name": "Rule.enabled", "status": "Unverified", "count": 1, "source_plane": "vms", "target": None},
        {"name": "CloudCategory.state", "status": "Validation only", "count": 4, "source_plane": "vms", "target": None},
    ])
    coverage = list(fmc_coverage_rows(config))
    assert [(r["source_path"], r["status"], r["occurrences"]) for r in coverage] == [
        ("CloudCategory.state", "UNAVAILABLE", 4),
        ("Rule.enabled", "EXTRACTED", 2),
        ("Rule.enabled", "UNAVAILABLE", 1),
    ]
    assert coverage[0]["verification"] == "Eligibility check"
    assert "Validation only" in coverage[0]["reason"]
    assert coverage[1]["status_counts"] == {"EXTRACTED": 2}
    assert coverage[1]["path_rollup_status"] == "PARTIAL"
    assert fmc_inventory_count(config, []) == 1
    inventory = list(fmc_inventory_rows(config, []))
    assert inventory[0]["source_type"] == "ACL statement"
    assert inventory[0]["source_record_id"] == "fmc-backup-lina/rev:1/acl-statement/line=42"
    assert "secret-value" not in str(inventory)


def test_fmc_mixed_path_buckets_match_leaf_distributions_and_are_order_independent():
    entries = [
        {"name": "NetworkObject.ip", "status": "Extracted", "count": 7744, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.ip", "status": "Not configured", "count": 16, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.ip", "status": "Partial", "count": 1, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.refUuids", "status": "Not configured", "count": 7745, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.refUuids", "status": "Partial", "count": 16, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.fqdnId", "status": "Partial", "count": 4685, "source_plane": "fmc-backup", "target": None},
        {"name": "NetworkObject.fqdnId", "status": "Unavailable", "count": 3076, "source_plane": "fmc-backup", "target": None},
        {"name": "ServiceObject.protocol", "status": "Extracted", "count": 73, "source_plane": "fmc-backup", "target": None},
        {"name": "ServiceObject.protocol", "status": "Unavailable", "count": 1, "source_plane": "fmc-backup", "target": None},
    ]
    forward_config = CiscoFTDConfig(source_plane="fmc-backup")
    forward_config.set_field_accounting(entries)
    reverse_config = CiscoFTDConfig(source_plane="fmc-backup")
    reverse_config.set_field_accounting(list(reversed(entries)))
    forward = list(fmc_coverage_rows(forward_config))
    reverse = list(fmc_coverage_rows(reverse_config))
    assert forward == reverse
    by_path = {}
    for row in forward:
        assert row["status_counts"] == {row["status"]: row["occurrences"]}
        by_path.setdefault(row["source_path"], Counter())[row["status"]] += row["occurrences"]
    assert by_path["NetworkObject.ip"] == Counter(EXTRACTED=7744, EMPTY=16, PARTIAL=1)
    assert by_path["NetworkObject.refUuids"] == Counter(EMPTY=7745, PARTIAL=16)
    assert by_path["NetworkObject.fqdnId"] == Counter(PARTIAL=4685, UNAVAILABLE=3076)
    assert by_path["ServiceObject.protocol"] == Counter(EXTRACTED=73, UNAVAILABLE=1)


def test_reference_findings_link_only_explicit_origins():
    sections = {"validation": [{"reference_id": "one", "message": "existing", "severity": "warning"}]}
    append_reference_findings(sections, [{"reference_id": "one", "status": "MISSING"},
                                         {"reference_id": "two", "status": "OUT_OF_SCOPE"}])
    assert len(sections["validation"]) == 2
    assert sections["validation"][0]["severity"] == "warning"
    assert sections["validation"][1]["severity"] == "info"


def test_inventory_and_workbook_use_the_same_record_statuses():
    from io import BytesIO
    from openpyxl import Workbook, load_workbook

    rows = list(inventory_diagnostic_rows([
        {"source_path": "objects", "name": "one", "status": "EXTRACTED"},
        {"source_path": "objects", "name": "two", "status": "SOURCE_ONLY"},
    ]))
    coverage = list(inventory_coverage_rows(rows))
    assert coverage[0]["status"] == "PARTIAL"
    assert coverage[0]["status_counts"] == {"EXTRACTED": 1, "SOURCE_ONLY": 1}
    workbook = Workbook(write_only=True)
    write_diagnostic_coverage(workbook, coverage)
    write_diagnostic_inventory(workbook, rows)
    output = BytesIO()
    workbook.save(output)
    output.seek(0)
    restored = load_workbook(output, read_only=True)
    inventory = list(restored["Diagnostic Inventory"].values)
    assert [row[2] for row in inventory[3:]] == [row["diagnostic_status"] for row in rows]
    assert list(restored["Diagnostic Coverage"].values)[3][1] == coverage[0]["status"]
