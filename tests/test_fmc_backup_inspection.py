import csv
from io import BytesIO, StringIO
from types import SimpleNamespace

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import _reconcile_interfaces
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDInterface
from fwmigrate.vendors.cisco_ftd.reference_reporting import reference_findings
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview

A = "12345678-1234-4123-8123-123456789abc"
B = "87654321-4321-4432-8432-abcdef123456"
C = "11111111-1111-4111-8111-111111111111"
D = "22222222-2222-4222-8222-222222222222"


def test_policy_conditions_and_inspection_are_explicit():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"name": "host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", B, "FirewallRule", {"name": "rule", "action": "MONITOR", "disabled": "false",
            "sourceNetworks": {"objects": [A], "literals": ["198.51.100.0/24"], "geo_objects": []},
            "services": {"objects": []}, "ipsPolicy": C, "varset": D,
            "logging": {"beginning": "true", "end": "false"}}),
        ("policies", C, "Snort3IntrusionPolicy", {"name": "ips", "mode": 1}),
        ("objects", D, "VariableSet", {"name": "vars", "variables": {"safe": "value"}}),
        ("policies", "policy", "FirewallPolicy", {"name": "policy", "ruleSets": [{"rules": [B, B]}],
            "defaultRule": {"action": "BLOCK"}}),
    ], "1", "2")
    policy = config.access_control_policies[0]
    rule = policy.rules[0]
    assert [r.position for r in policy.rules] == [1, 2]
    assert rule.action == "MONITOR" and rule.enabled and rule.log_begin and not rule.log_end
    assert len(rule.source_networks) == 2 and rule.destination_ports is None
    assert rule.intrusion_policy.source_id == C and rule.variable_set.source_id == D
    assert policy.default_action.value == "BLOCK"
    assert config.intrusion_policies[0].snort_version == "3"
    assert config.variable_sets[0].source_attributes["variable_count"] == 1
    assert not build_ftd_derived_views(config).unresolved_references


def test_unresolved_preview_csv_and_excel_share_findings():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"name": "group", "isGroup": True, "refUuids": [B]}),
    ], "1", "2")
    derived = build_ftd_derived_views(config)
    result = SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[]))
    expected = list(reference_findings(derived.unresolved_references))
    assert expected[0]["resolution_label"] == "Missing from source"
    assert "incomplete" in expected[0]["resolution_reason"]
    preview = build_ftd_preview(result, detail_section="unresolved_references")["rows"]
    assert preview == expected
    csv_file = StringIO()
    writer = csv.DictWriter(csv_file, fieldnames=["source_id", "reference", "resolution_status"], extrasaction="ignore")
    writer.writeheader()
    writer.writerows(preview)
    assert list(csv.DictReader(StringIO(csv_file.getvalue())))[0]["reference"] == B
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["Unresolved References"].iter_rows(min_row=4, values_only=True))
        assert len(rows) == 1 and rows[0][2] == A and rows[0][4] == B
    finally:
        book.close()


def test_backup_inspection_links_and_sensitive_url_literals():
    config = map_deployment([
        ("objects", A, "URLObject", {"name": "group", "isGroup": True, "refUuids": [B]}),
        ("objects", B, "URLObject", {"name": "url", "url": "https://example.test/path"}),
        ("policies", C, "PrefilterPolicy", {"name": "prefilter", "ruleSets": [{"rules": [D]}]}),
        ("objects", D, "PrefilterRule", {"name": "rule", "sourceZones": []}),
    ], "1", "2")
    derived = build_ftd_derived_views(config)
    assert not derived.unresolved_references
    assert {row["field"] for row in derived.resolved_references} >= {"members", "rule_sets"}
    result = SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[]))
    rows = build_ftd_preview(result, detail_section="inspection_policies")["rows"]
    assert rows[0]["details"]["rules"][0]["position"] == 1
    config = map_deployment([
        ("objects", A, "FirewallRule", {"name": "rule", "urls": {
            "literals": ["https://example.test/path", "https://example.test/?token=secret"]}}),
        ("policies", B, "FirewallPolicy", {"name": "policy", "ruleSets": [{"rules": [A]}]}),
    ], "1", "2")
    rule = config.access_control_policies[0].rules[0]
    assert rule.urls["literals"] == ["https://example.test/path"]
    assert "urls" in rule.raw_extra["backup_unverified_condition_fields"]


def test_archived_ha_evidence_is_available_in_preview_and_native_sources():
    config = map_deployment([("objects", A, "NGFWHA", {
        "name": "test-ha", "primary_device": B, "secondary_devices": [C],
    })], "1", "2")
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    rows = build_ftd_preview(result, detail_section="archived_ha_evidence")["rows"]
    assert rows[0]["primary_uuid"] == B and rows[0]["secondary_uuids"] == [C]
    assert rows[0]["state"] == "ARCHIVED_UNVERIFIED"
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["Native Sources"].iter_rows(min_row=4, values_only=True))
        assert any(row[0] == "archived_ha_evidence" and row[2] == A for row in rows)
    finally:
        book.close()


def test_ambiguous_interface_candidates_keep_both_source_locations():
    config = map_deployment([
        ("objects", A, "NGFWInterface", {"name": "outside", "physicalInterface": "Ethernet0/0"}),
        ("objects", B, "NGFWInterface", {"name": "outside", "physicalInterface": "Ethernet0/0"}),
    ], "1", "2")
    interface = CiscoFTDInterface(name="Ethernet0/0", nameif="outside", ip="192.0.2.1",
                                  mask="255.255.255.0", source_attributes={"source_line_number": 12})
    assert _reconcile_interfaces(config, [interface]) == [interface]
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    rows = build_ftd_preview(result, detail_section="archived_interface_evidence")["rows"]
    assert rows[0]["native_candidate_ids"] == [A, B]
    assert rows[0]["source_line_number"] == 12 and not rows[0]["deduplicated"]
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        assert any(row[0] == "Archived Interface Reconciliation"
                   for row in book["CLI Source Evidence"].iter_rows(min_row=4, values_only=True))
    finally:
        book.close()


def test_deferred_native_settings_and_associations_keep_provenance():
    from fwmigrate.vendors.cisco_ftd.web_report import BACKUP_DETAIL_SECTIONS

    config = map_deployment([
        ("policies", A, "FirewallPolicy", {
            "name": "access", "advanced": {"prefilterPolicy": B, "identityPolicy": C},
            "securityIntelligence": {"dnsPolicy": D, "networkBlacklist": {"list": [{"uuid": B, "action": "block"}]}},
            "logging": {"severity": "info", "syslogServer": B, "usePlatformSettingSyslog": 0}}),
        ("policies", B, "PrefilterPolicy", {"name": "pre"}),
        ("policies", C, "IdentityPolicy", {"name": "identity"}),
        ("policies", D, "DNSPolicy", {"name": "dns"}),
        ("policies", None, "NGFWPolicy", {"name": "device", "timezone": "UTC", "isSnort3Enabled": 0}),
        ("objects", None, "AlertConfig", {"name": "alert", "enabled": 1, "syslog": {"port": 514}}),
        ("objects", None, "IdentityRealm", {"name": "realm", "ldapPassword": "never-show",
                                          "directory_configurations": [{"secret": "never-show"}]}),
    ], "1", "2")
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config), validation=SimpleNamespace(issues=[]))
    preview = build_ftd_preview(result, defer_details=True)
    counts = preview["summary"]["backup_section_counts"]
    assert "dns_policies" not in preview["sections"]
    assert counts["dns_policies"] == counts["realms"] == counts["access_control_logging_settings"] == 1
    assert counts["system_settings"] == 2
    eager = build_ftd_preview(result)["sections"]
    for key in BACKUP_DETAIL_SECTIONS:
        rows = build_ftd_preview(result, detail_section=key)["rows"]
        assert len(rows) == counts[key]
        assert rows == eager.get(key, [])
        assert "never-show" not in str(rows)
    assert eager["access_control_policies"][0]["prefilter_policy"] == B
    assert eager["access_control_policies"][0]["dns_policy"] == D
    assert eager["security_intelligence_policies"][0]["details"]["settings"]["networkBlacklist"]["list"][0]["uuid"] == B
    assert eager["access_control_logging_settings"][0]["details"]["settings"]["usePlatformSettingSyslog"] is False
    assert eager["realms"][0]["details"]["source_attributes"]["directory_count"] == 1
    assert {row["status"] for row in eager["fmc_coverage"]} == {"PARTIAL", "UNAVAILABLE"}
