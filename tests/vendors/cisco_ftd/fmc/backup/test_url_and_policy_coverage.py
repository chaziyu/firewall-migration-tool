from types import SimpleNamespace
from uuid import UUID

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage import FieldCoverage
from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import _safe_list
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import _rule, map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.native_status import native_status
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot_vpn_settings import project_vpn_setting
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import _inspection_settings
from fwmigrate.vendors.cisco_ftd.fmc.backup.url_values import archived_url_literal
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
