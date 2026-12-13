from fwmigrate.source_reporting.object_analysis.duplicates import find_potential_duplicates
from fwmigrate.source_reporting.object_analysis.migration_readiness import migration_readiness
from fwmigrate.source_reporting.object_analysis.overlaps import find_address_overlaps
from fwmigrate.source_reporting.object_analysis.usage import object_usage


def _row(name, object_id, value, kind="ip_subnet", scope="root"):
    return {"name": name, "object_id": object_id, "normalized_value": value,
            "address_kind": kind, "scope_id": scope, "source_section": "firewall address"}


def test_duplicates_and_overlaps_distinguish_scopes_and_static_spaces():
    rows = [
        _row("NETWORK", "one", "192.0.2.0/24"),
        _row("HOST", "two", "192.0.2.10/32", "ip_host"),
        _row("NETWORK", "three", "192.0.2.0/24", scope="branch"),
        _row("HOST_RANGE", "four", "192.0.2.10-192.0.2.10", "ip_range"),
    ]
    duplicates = find_potential_duplicates(rows)
    assert any(item["duplicate_kind"] == "equivalent_address_set" for item in duplicates)
    page = find_address_overlaps(rows, limit=5)
    assert [(item["left_object_id"], item["right_object_id"], item["relation"]) for item in page["results"]] == [
        ("one", "four", "contains"), ("one", "two", "contains"), ("four", "two", "equal"),
    ]


def test_overlap_pagination_and_analysis_uncertainty_are_explicit():
    rows = [_row(str(i), str(i), f"10.0.0.{i}/32", "ip_host") for i in range(4)]
    assert find_address_overlaps(rows, limit=1)["has_more"] is False
    overlaps = [_row(str(i), str(i), "10.0.0.0/8") for i in range(5)]
    assert find_address_overlaps(overlaps, limit=2)["has_more"] is True
    refs = [{"target_object_id": "one", "resolution_status": "unresolved"}]
    assert object_usage("one", refs, coverage_complete=True)["usage_status"] == "unverified"
    assert object_usage("two", [], coverage_complete=False)["usage_status"] == "unverified"
    assert migration_readiness("one", None)["migration_readiness"] == "unverified"
    assert migration_readiness("one", {"one": {"status": "supported", "reference": "planner"}})["migration_readiness"] == "supported"
