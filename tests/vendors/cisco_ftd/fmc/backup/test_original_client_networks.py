from io import BytesIO
import json
from types import SimpleNamespace
from uuid import UUID

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def uid(n):
    return str(UUID(int=n))


def test_original_client_networks_keep_separate_partial_evidence():
    config = map_deployment([
        ("objects", uid(1), "FirewallRule", {
            "name": "Rule", "action": "ALLOW",
            "orig_client_networks": {"objects": [uid(2), "bad"], "literals": ["192.0.2.1", "secret"],
                                     "geo_objects": [uid(3)], "geo_literals": ["unverified"]},
        }),
        ("policies", uid(4), "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [uid(1)]}]}),
    ], "1", "2")
    rule = config.access_control_policies[0].rules[0]
    original = rule.raw_extra["native_rule_settings"]["original_client_networks"]
    assert original["object_ids"] == [uid(2)]
    assert original["ip_literals"] == ["192.0.2.1"]
    assert original["geo_object_ids"] == [uid(3)]
    assert original["unverified_entries"] == 3
    assert rule.source_networks is None
    coverage = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert coverage["FirewallRule.orig_client_networks"] == "Partial"
    output = BytesIO()
    export_ftd_excel(SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                                     validation=SimpleNamespace(issues=[])), output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["Access Control Rule Evidence"].iter_rows(values_only=True))
        header = rows[2]
        settings = json.loads(rows[3][header.index("Additional Settings")])
        assert settings["native_rule_settings"]["original_client_networks"]["ip_literals"] == ["192.0.2.1"]
    finally:
        book.close()


def test_empty_selectors_are_distinct_from_missing_and_null():
    config = map_deployment([
        ("objects", uid(1), "FirewallRule", {
            "name": "Rule", "orig_client_networks": {
                "objects": [], "literals": [], "geo_objects": [], "geo_literals": [],
            }, "sourceNetworks": {"objects": [], "literals": [], "geo_objects": [], "geo_literals": []},
            "destNetworks": None, "apps": [],
        }),
        ("policies", uid(4), "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [uid(1)]}]}),
    ], "1", "2")
    rows = config.source_metadata["field_accounting"]
    coverage = {row["name"]: row["status"] for row in rows}
    assert coverage["FirewallRule.orig_client_networks"] == "Not configured"
    assert coverage["FirewallRule.sourceNetworks"] == "Not configured"
    assert coverage["FirewallRule.destNetworks"] == "Unavailable"
    assert coverage["FirewallRule.sourceZones"] == "Unavailable"
    assert coverage["FirewallRule.apps"] == "Not configured"


def test_original_client_object_references_resolve_without_merging_selectors():
    config = map_deployment([
        ("objects", uid(2), "NetworkObject", {"name": "Host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", uid(1), "FirewallRule", {"name": "Assigned", "orig_client_networks": {"objects": [uid(2)]}}),
        ("objects", uid(3), "FirewallRule", {"name": "Unassigned", "orig_client_networks": {"objects": [uid(2)]}}),
        ("policies", uid(4), "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [uid(1)]}]}),
    ], "1", "2")
    derived = build_ftd_derived_views(config)
    refs = [row for row in derived.resolved_references if row["field"].endswith("original_client_networks")]
    assert len(refs) == 2
    assert all(row["target_id"] == uid(2) for row in refs)
    assert config.access_control_policies[0].rules[0].source_networks is None


def test_filter_only_application_lists_are_reported_as_partial():
    config = map_deployment([
        ("objects", uid(1), "FirewallRule", {"name": "Rule", "apps": [{
            "type": "filter", "value": "Filter", "tags": [{"tagId": 7, "tagType": "tag"}],
            "types": [], "risks": [], "productivities": [], "filter": "",
        }]}),
        ("policies", uid(4), "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [uid(1)]}]}),
    ], "1", "2")
    rule = config.access_control_policies[0].rules[0]
    assert rule.application_filters[0].value == "Filter"
    assert rule.inline_application_filters[0].value["tags"] == [{"id": 7, "type": "tag"}]
    coverage = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert coverage["FirewallRule.apps"] == "Partial"
