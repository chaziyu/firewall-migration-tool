from pathlib import Path

from fwmigrate.source_reporting.juniper_config_diff import diff_juniper_configs
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source


FIXTURES = Path(__file__).parents[2] / "fixtures" / "juniper_srx"


def test_hierarchical_and_display_set_config_diff_is_empty_for_equivalent_fixture():
    display_set = extract_juniper_source((FIXTURES / "coverage_smoke.set").read_text(encoding="utf-8"))
    hierarchical = extract_juniper_source((FIXTURES / "coverage_smoke.conf").read_text(encoding="utf-8"))

    result = diff_juniper_configs(display_set, hierarchical)

    assert result["has_diff"] is False
    assert result["summary"]["total"] == 0


def test_config_diff_includes_unmodeled_inventory_statements_and_redacts_secrets():
    before = extract_juniper_source("set security flow tcp-session no-syn-check\n")
    after = extract_juniper_source(
        "set security flow tcp-session no-syn-check\n"
        "set security ike policy fixture pre-shared-key ascii-text \"catalog-secret-value\"\n"
        "set applications application custom-app unmodeled-leaf preserved-value\n"
    )

    result = diff_juniper_configs(before, after)
    rows = [row for domain in result["domains"] for row in domain["rows"]]
    added_source = [row for row in rows if row["item"].startswith("source.source_statement")]
    rendered = str(added_source)

    assert added_source
    assert "unmodeled-leaf" in rendered
    assert "SOURCE_ONLY" in rendered or "PARTIAL" in rendered
    assert "catalog-secret-value" not in str(result)
    assert "[REDACTED]" in str(result)
    assert "incomplete collection evidence" in result["warning"]
