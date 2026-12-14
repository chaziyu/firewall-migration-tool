import csv
import json

from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.resolver import JuniperReferenceResolver

from scripts.audits.audit_juniper_coverage import audit_source, write_audit


def test_coverage_audit_accounts_typed_source_only_and_unresolved_without_values(tmp_path):
    source = "\n".join((
        "set security address-book global address web 192.0.2.5/32",
        "set security policies from-zone trust to-zone untrust policy p1 match source-address missing-host",
        "set security policies from-zone trust to-zone untrust policy p1 then permit",
        "set security flow tcp-session no-syn-check",
    ))

    rows, summary = audit_source(source, source_version="25.2R1", platform="SRX345",
                                collection_completeness="partial")

    assert summary["source_version"] == "25.2R1"
    assert summary["platform"] == "SRX345"
    assert summary["collection_completeness"] == "partial"
    assert summary["original_command_count"] == len(source.splitlines())
    assert summary["unresolved_reference_count"] >= 1
    assert "TYPED" in summary["classification_counts"]
    assert "SOURCE_ONLY" in summary["classification_counts"]
    assert all("192.0.2.5" not in str(row) and "missing-host" not in str(row) for row in rows)

    csv_path, json_path = tmp_path / "coverage.csv", tmp_path / "summary.json"
    write_audit(rows, summary, csv_path, json_path)
    assert len(list(csv.DictReader(csv_path.open(encoding="utf-8")))) == len(rows)
    assert json.loads(json_path.read_text(encoding="utf-8")) == summary


def test_juniper_audit_does_not_mutate_extracted_source_or_claim_raw_extra_coverage():
    source = "set system host-name audit-srx\nset security flow tcp-session no-syn-check\n"
    before = extract_juniper_source(source)
    _, summary = audit_source(source)
    after = extract_juniper_source(source)

    assert before.config.model_dump(mode="json") == after.config.model_dump(mode="json")
    assert summary["classification_counts"]["TYPED_WITH_RAW_EXTRA"] == 0
    assert "requires reliable field-to-command evidence" in summary["coverage_classification_note"]


def test_unknown_legacy_and_dynamic_application_names_remain_unresolved():
    analysis = extract_juniper_source("\n".join((
        "set security policies from-zone trust to-zone untrust policy p match application junos-rdp",
        "set security policies from-zone trust to-zone untrust policy p match application junos:HTTPS",
    )))
    resolver = JuniperReferenceResolver(analysis.config.get_context())

    assert resolver.resolve_application("junos-rdp") == (False, False, None)
    assert resolver.resolve_application("junos:HTTPS") == (False, False, None)
    assert resolver.is_unverified_application("junos-rdp")
    assert resolver.is_unverified_application("junos:HTTPS")
    assert any(item.result == "UNRESOLVED" and item.reference in {"junos-rdp", "junos:HTTPS"}
               for item in analysis.derived.dependencies)
    _, summary = audit_source("set system host-name srx\n")
    assert summary["application_catalog"]["complete"] is False
    assert "junos-rdp" in summary["application_catalog"]["unverified_examples"]
