from io import BytesIO
import json
from types import SimpleNamespace
from uuid import UUID

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage import FieldCoverage
from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import _safe_list
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import _rule, map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.native_status import native_status
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.vpn_settings import project_vpn_setting
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import _inspection_settings
from fwmigrate.vendors.cisco_ftd.fmc.backup.url_values import archived_unverified_host_pattern, archived_url_literal
from fwmigrate.vendors.cisco_ftd.web_report.backup_evidence import _backup_detail_rows


def uid(number):
    return str(UUID(int=number))


def test_url_patterns_preserve_source_and_reject_sensitive_or_unsupported_forms():
    assert archived_url_literal("*.example.com/path") == "*.example.com/path"
    assert archived_url_literal("https://*.example.com") == "https://*.example.com"
    for value in ("https://user:password@example.com", "*.example.com?token=secret",
                  "foo*.example.com", "*.example.com\nother", None):
        assert archived_url_literal(value) is None
    rule = _rule({"source_plane": "fmc-backup"}, {"urls": {"literals": ["*.example.com", "*.example.net"]}},
                 SimpleNamespace(source_id="p", name="P"), "section", 1)
    assert rule.urls["literals"] == ["*.example.com", "*.example.net"]
    assert rule.raw_extra["backup_selector_semantics_verified"] is False
    assert _safe_list("URLObject", {"url": ["*.example.com"]})["entries"] == ["*.example.com"]


def test_nonstandard_host_patterns_remain_unverified_source_evidence():
    assert archived_unverified_host_pattern(".example.test") == ".example.test"
    assert archived_unverified_host_pattern("host_name.example") == "host_name.example"
    for value in ("https://user:password@example.test", ".example.test?token=secret",
                  "bad..example", ".example.test/path", " .example.test", "example.test"):
        assert archived_unverified_host_pattern(value) is None
    config = map_deployment([
        ("objects", uid(1), "URLObject", {"name": "Leaf", "isGroup": False,
                                         "refUuids": [], "url": [".example.test", "host_name.example"]}),
        ("objects", uid(2), "URLObject", {"name": "Group", "isGroup": True,
                                         "refUuids": [uid(1)], "url": []}),
    ], "1", "2")
    leaf, group = config.native_resources
    assert leaf.raw_extra["entries"] == []
    assert leaf.raw_extra["unverified_host_patterns"] == [
        {"position": 1, "value": ".example.test"}, {"position": 2, "value": "host_name.example"}]
    assert leaf.raw_extra["entries_complete"] is False
    derived = build_ftd_derived_views(config)
    assert derived.url_group_graph[id(group)]["status"] == "PARTIAL"
    row, *_ = _backup_detail_rows(config, "url_objects", derived)
    assert row["unverified_host_patterns"] == leaf.raw_extra["unverified_host_patterns"]
    coverage = {item["name"]: item["status"] for item in config.source_metadata["field_accounting"]}
    assert coverage["URLObject.url"] == "Partial"
    output = BytesIO()
    export_ftd_excel(SimpleNamespace(config=config, derived=derived,
                                     validation=SimpleNamespace(issues=[])), output)
    output.seek(0)
    workbook = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(workbook["Native Sources"].iter_rows(values_only=True))
        evidence = next(json.loads(row[5]) for row in rows if uid(1) in row)
        assert evidence["unverified_host_patterns"] == leaf.raw_extra["unverified_host_patterns"]
    finally:
        workbook.close()


def test_url_graph_resolves_nested_groups_cycles_missing_and_scopes():
    def obj(n, group, refs=(), domain=100):
        return ("objects", None, "URLObject", {"uuid": uid(n), "name": f"Object {n}",
                "domainUuid": uid(domain), "isGroup": group, "refUuids": [uid(x) for x in refs],
                "url": [] if group else ["*.example.com"]})

    config = map_deployment([obj(1, True, (2,)), obj(2, True, (3,)), obj(3, True, (2,)),
                             obj(4, True, (99,)), obj(5, True, (6,)), obj(6, False),
                             obj(7, True, (6,), domain=101)], "1", "2")
    graph = build_ftd_derived_views(config).url_group_graph
    status = {item.source_id: graph[id(item)]["status"] for item in config.native_resources}
    assert [status[uid(n)] for n in range(1, 8)] == [
        "REACHES_CYCLE", "CYCLE", "CYCLE", "PARTIAL", "OBSERVED_LINKS_RESOLVED", "LEAF", "PARTIAL"]


def test_empty_group_and_list_coverage_and_native_status():
    coverage = FieldCoverage()
    coverage.observe("NetworkObject", {"isGroup": True, "ip": [], "refUuids": [uid(1)]}, True,
                     emitted={"isGroup": True, "ip": None, "refUuids": [uid(1)]})
    assert coverage.counts["NetworkObject.ip"]["Not configured"] == 1
    assert _safe_list("IPListObject", {"ipStr": ""})["source_state"] == "EMPTY"
    assert _safe_list("IPListObject", {"ipStr": None})["source_state"] == "NULL"
    assert _safe_list("IPListObject", {})["source_state"] == "ABSENT"
    config = map_deployment([("objects", None, "IPListObject",
                              {"uuid": uid(1), "name": "List", "ipStr": ""})], "1", "2")
    assert native_status(config.native_resources[0]) == "native-empty-source"


def test_vpn_settings_only_promote_with_unique_parent():
    config = map_deployment([], "1", "2")
    fields = {"name": "Settings", "source_id": "20", "source_plane": "fmc-backup-vms",
              "source_context": "archive:1/revision:2", "source_attributes": {"native_type": "IPSecProposalBase"},
              "raw_extra": {"life-time-seconds": "3600", "rri": "true", "bindings": {
                  "transform-sets2": [{"id": "30", "kind": "TransformSet2", "status": "Resolved"}]}}}
    assert not project_vpn_setting(config, "IPSecProposalBase", fields, parent=None, s2s=True, ra=False)
    assert project_vpn_setting(config, "IPSecProposalBase", fields, parent={"source_id": "10", "name": "VPN"},
                               s2s=True, ra=False)
    item, = config.s2s_ipsec_settings
    assert item.lifetime_seconds == 3600 and item.enable_rri is True
    assert item.ipsec_proposals[0].source_id == "30"
    assert item.source_attributes["parent_topology_id"] == "10"
    assert not config.native_resources


def test_inspection_settings_preserve_native_codes_without_inventing_policies():
    assert _inspection_settings("FilesMalwareSettings", {
        "file-type": "1", "max-capture-size": "100", "min-capture-size": "unknown",
    }) == {"file_type": "1", "max_capture_size": 100}
    assert _inspection_settings("SSLPolicySettings", {"ssl-policy": "42"}) == {"ssl_policy_id": "42"}
    assert _inspection_settings("SSLPolicySettings", {"ssl-policy": "not-an-id"}) == {}


def test_duplicate_url_ids_remain_ambiguous():
    def obj(n, group, refs=()):
        return ("objects", None, "URLObject", {"uuid": uid(n), "name": "Example",
                "isGroup": group, "refUuids": [uid(x) for x in refs],
                "url": [] if group else ["example.com"]})

    config = map_deployment([obj(1, True, (2,)), obj(2, False), obj(2, False)], "1", "2")
    graph = build_ftd_derived_views(config).url_group_graph
    assert graph[id(config.native_resources[0])]["members"][0]["status"] == "AMBIGUOUS"
    assert graph[id(config.native_resources[0])]["status"] == "PARTIAL"


def test_url_graph_is_in_preview_and_does_not_mutate_source():
    config = map_deployment([("objects", None, "URLObject", {
        "uuid": uid(1), "name": "Example", "isGroup": False,
        "refUuids": [], "url": ["*.example.com"],
    })], "1", "2")
    derived = build_ftd_derived_views(config)
    row, = _backup_detail_rows(config, "url_objects", derived)
    assert row["details"]["url_group_resolution"]["status"] == "LEAF"
    assert "url_group_resolution" not in config.native_resources[0].raw_extra


def test_list_field_coverage_distinguishes_projected_and_unverified_values():
    config = map_deployment([
        ("objects", None, "URLObject", {"uuid": uid(1), "isGroup": False, "refUuids": [],
                                        "url": ["*.example.test"], "entryCount": 1}),
        ("objects", None, "DNSListObject", {"uuid": uid(2), "entryStr": "", "listType": 2}),
        ("objects", None, "SHAListObject", {"uuid": uid(3), "entryStr": "excluded", "entryCount": 1}),
    ], "1", "2")
    rows = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert rows["URLObject.url"] == "Partial"
    assert rows["URLObject.isGroup"] == "Extracted"
    assert rows["URLObject.refUuids"] == "Not configured"
    assert rows["URLObject.entryCount"] == "Extracted"
    assert rows["DNSListObject.entryStr"] == "Not configured"
    assert rows["DNSListObject.listType"] == "Extracted"
    assert rows["SHAListObject.entryStr"] == "Unverified"


def test_list_metadata_preserves_native_codes_without_checksum_or_priority_inference():
    config = map_deployment([
        ("objects", uid(1), "IPListObject", {
            "name": "List", "ipStr": "", "listType": "2", "priority": "false",
            "systemObject": "true", "md5Sum": "excluded",
        }),
    ], "1", "2")
    item, = config.native_resources
    assert item.source_attributes["listType"] == "2"
    assert item.source_attributes["priority"] == "false"
    assert item.source_attributes["systemObject"] == "true"
    assert "md5Sum" not in item.source_attributes
    coverage = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert all(coverage["IPListObject." + field] == "Extracted"
               for field in ("listType", "priority", "systemObject"))


def test_geolocation_master_list_preserves_only_bounded_typed_evidence():
    config = map_deployment([
        ("objects", uid(1), "GeolocationConfiguration", {
            "name": "Empty", "master_list": {"geo_literals": [], "geo_objects": []},
        }),
        ("objects", uid(2), "GeolocationConfiguration", {
            "name": "Partial", "master_list": {"geo_literals": ["US", "secret"],
                                              "geo_objects": [uid(3), "invalid"]},
        }),
    ], "1", "2")
    empty, partial = config.native_resources
    assert empty.raw_extra["geo_literals_count"] == 0
    assert partial.raw_extra["geo_literals"] == ["US"]
    assert partial.raw_extra["geo_objects"] == [uid(3)]
    assert partial.raw_extra["geo_literals_unverified_count"] == 1
    assert partial.raw_extra["geo_objects_unverified_count"] == 1
    assert "secret" not in json.dumps(partial.raw_extra)
    rows = config.source_metadata["field_accounting"]
    statuses = {row["status"]: row["count"] for row in rows if row["name"] == "GeolocationConfiguration.master_list"}
    assert statuses == {"Not configured": 1, "Partial": 1}
