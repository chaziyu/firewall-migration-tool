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


def test_unassigned_firewall_rules_remain_separate_from_policy_rules():
    config = map_deployment([
        ("objects", B, "NetworkObject", {"name": "host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", A, "FirewallRule", {"name": "standalone", "id": 7, "action": "BLOCK",
            "disabled": False, "sourceNetworks": {"objects": [B]}, "http_hdr_val": "forbidden"}),
        ("objects", C, "FirewallRule", {"name": "duplicate", "action": "ALLOW"}),
        ("objects", C, "FirewallRule", {"name": "duplicate", "action": "BLOCK"}),
        ("policies", D, "FirewallPolicy", {"name": "policy", "ruleSets": [{"rules": [C]}]}),
    ], "1", "2")
    assert config.access_control_policies[0].rules == []
    resource, = config.native_resources
    rule = resource.raw_extra["rule"]
    assert rule["source_id"] == A and rule["action"] == "BLOCK" and rule["enabled"] is True
    assert "policy_id" not in rule and "position" not in rule
    assert rule["source_networks"][0]["source_id"] == B
    assert "forbidden" not in config.model_dump_json()
    counts = config.source_metadata["record_accounting"]["FirewallRule"]
    assert counts["mapped"] == 1 and counts["rejected"] == 2
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    assert any(row["owner_id"] == A and row["reference_id"] == B
               and row["field"] == "standalone_rule.source_networks"
               for row in result.derived.resolved_references)
    rows = build_ftd_preview(result, detail_section="archived_acl_evidence")["rows"]
    assert len(rows) == 1 and rows[0]["status"] == "UNASSIGNED" and rows[0]["rule_id"] == A
    import json

    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        row = next(row for row in book["Native Sources"].iter_rows(min_row=4, values_only=True)
                   if row[0] == "native_resources" and row[2] == A)
        saved = json.loads(row[5])
        assert saved["assignment_status"] == "UNASSIGNED"
        assert saved["rule"]["source_networks"][0]["source_id"] == B
    finally:
        book.close()


def test_interface_and_zone_field_coverage_tracks_projected_values():
    config = map_deployment([
        ("objects", A, "NGFWInterface", {"name": "outside", "deviceUuid": B,
            "securityZoneUuid": C, "interfaceType": "physical", "physicalInterface": "Ethernet0/0",
            "interfaceGroupUuidList": [], "mtu": 1500, "literal": "unverified"}),
        ("objects", C, "SecurityZone", {"name": "outside", "interfaceGroup": False,
            "interfaces": [{"sensor_uuid": B, "interfaces": [{"interface_uuid": A}]}]}),
        ("policies", D, "VariableSet", {"name": "variables", "is_default": False,
            "sourcefire_provided": True, "variables": {}}),
    ], "1", "2")
    statuses = {(row["name"], row["status"]) for row in config.source_metadata["field_accounting"]}
    assert ("NGFWInterface.deviceUuid", "Extracted") in statuses
    assert ("NGFWInterface.securityZoneUuid", "Extracted") in statuses
    assert ("NGFWInterface.interfaceGroupUuidList", "Not configured") in statuses
    assert ("NGFWInterface.literal", "Unverified") in statuses
    assert ("SecurityZone.interfaces", "Partial") in statuses
    assert ("SecurityZone.interfaceGroup", "Validation only") in statuses
    assert ("VariableSet.is_default", "Extracted") in statuses
    assert ("VariableSet.variables", "Not configured") in statuses


def test_intrusion_native_layers_keep_metadata_without_payloads():
    config = map_deployment([
        ("objects", A, "IntrusionLayer", {"name": "Layer", "desc": "Layer description",
            "advanced_configs": {"password": "forbidden"}, "rule_configs": {}, "shared": 1}),
        ("objects", B, "IntrusionPDL", {"name": "Policy", "mode": 2,
            "dependencies": [A, "invalid"], "variables": {"secret": "forbidden"}}),
    ], "1", "2")
    layer, policy = config.native_resources
    assert layer.raw_extra["advanced_configs_field_count"] == 1
    assert policy.raw_extra["dependency_ids"] == [A]
    assert policy.raw_extra["dependency_count"] == 2 and policy.raw_extra["mode"] == 2
    assert "forbidden" not in config.model_dump_json()


def test_intrusion_layer_settings_preserve_native_values_without_inheritance():
    config = map_deployment([
        ("objects", A, "IntrusionLayer", {"advanced_configs": {
            "dns": {"state": 2, "source_id": B, "data": {
                "ports": "53 5353", "enable_rdata_overflow": 1, "password": "forbidden"}},
            "http_inspect": {"state": 0, "server": {"default": {
                "normalize_headers": 1, "max_headers": "100", "ports": "forbidden"}}},
            "stream_tcp": {"global": {"memcap": 1000}, "server": {"default": {
                "timeout": "30", "policy": "windows"}}},
            "unknown": {"state": 1, "data": {"secret": "forbidden"}},
        }}),
    ], "1", "2")
    settings = config.native_resources[0].raw_extra["advanced_settings"]
    assert settings["dns"] == {"native_state": 2, "source_id": B, "unprojected_path_field_count": 1,
                               "settings": {"data": {"ports": "53 5353", "enable_rdata_overflow": 1}}}
    assert settings["http_inspect"]["settings"]["server.default"] == {"normalize_headers": 1, "max_headers": "100"}
    assert settings["stream_tcp"]["settings"]["global"]["memcap"] == 1000
    assert settings["stream_tcp"]["settings"]["server.default"]["policy"] == "windows"
    assert "unknown" not in settings and "forbidden" not in config.model_dump_json()
    coverage = config.native_resources[0].raw_extra["advanced_settings_coverage"]
    assert coverage == {"observed_section_count": 4, "unrecognized_section_count": 1,
                        "projected_setting_count": 7, "unprojected_path_field_count": 2}
    derived = build_ftd_derived_views(config)
    preview = build_ftd_preview(SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[])),
                                detail_section="inspection_settings")
    assert preview["rows"][0]["details"]["advanced_settings"] == settings


def test_intrusion_variable_scopes_validate_expressions_without_expansion():
    config = map_deployment([
        ("objects", A, "IntrusionPDL", {"variables": {
            "global_vars": {
                "one": {"name": "HOME_NET", "type": "ipvar", "value": "[192.0.2.0/24,!$EXTERNAL_NET]"},
                "two": {"name": "WEB_PORTS", "type": "portvar", "value": "[80,443,1024:]"},
                "three": {"name": "PASSWORD", "type": "ipvar", "value": "192.0.2.1"},
                "four": {"name": "BAD", "type": "portvar", "value": "65536"},
                "five": {"name": "INJECT", "type": "ipvar", "value": "192.0.2.1\nforbidden"},
                "six": {"name": "CUSTOM", "type": "customvar", "value": "forbidden"},
            },
            "pdl_vars": {"one": {"name": "HOME_NET", "type": "ipvar", "value": "any"}},
        }}),
    ], "1", "2")
    scopes = config.native_resources[0].raw_extra["variable_scopes"]
    assert scopes["global_vars"]["observed_count"] == 6
    assert scopes["global_vars"]["unprojected_count"] == 4
    assert [v["name"] for v in scopes["global_vars"]["entries"]] == ["HOME_NET", "WEB_PORTS"]
    assert scopes["pdl_vars"]["entries"][0]["value"] == "any"
    assert "forbidden" not in config.model_dump_json()
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        import json

        rows = book["Native Sources"].iter_rows(min_row=4, values_only=True)
        details = next(json.loads(row[5]) for row in rows if row[0] == "native_resources" and row[2] == A)
        assert details["variable_scopes"]["global_vars"]["entries"][0]["value"] == "[192.0.2.0/24,!$EXTERNAL_NET]"
        assert details["variable_scopes"]["pdl_vars"]["entries"][0]["value"] == "any"
    finally:
        book.close()


def test_identity_native_settings_preserve_safe_values_and_exclude_content():
    config = map_deployment([
        ("policies", A, "IdentityPolicy", {
            "isCaptiveRuleEnabled": 0, "redirect_port": 885, "max_login_attempts": 3,
            "mapping_filter": B, "auth_cert": C, "active_auth_page": "<script>forbidden</script>",
            "html_active_auth_response": "forbidden", "geoBlocking": {
                "master_list": {"geo_objects": [D], "geo_literals": []}},
            "categories": [{"type": "test", "permission": 2, "rules": []}],
        }),
    ], "1", "2")
    details = config.identity_policies[0].raw_extra
    settings = details["native_settings"]
    assert settings["isCaptiveRuleEnabled"] is False
    assert settings["redirect_port"] == 885 and settings["max_login_attempts"] == 3
    assert settings["mapping_filter"] == B and settings["auth_cert"] == C
    assert settings["active_auth_page_present"] is True
    assert settings["geoBlocking"]["object_ids"] == [D]
    assert details["categories"][0]["permission"] == 2
    assert "forbidden" not in config.model_dump_json()
    coverage = {(row["name"], row["status"]) for row in config.source_metadata["field_accounting"]}
    assert ("IdentityPolicy.redirect_port", "Extracted") in coverage
    assert ("IdentityPolicy.active_auth_page", "Partial") in coverage


def test_identity_invalid_settings_and_empty_rule_selectors():
    config = map_deployment([
        ("policies", A, "IdentityPolicy", {"redirect_port": True, "max_login_attempts": -1}),
        ("objects", B, "FirewallRule", {"action": "allow", "ise": {
            "security_group_tags": [], "endpoint_profile_ids": [], "location_ips": None}}),
        ("policies", C, "FirewallPolicy", {"ruleSets": [{"rules": [B]}], "defaultRule": {
            "action": "block", "safe_search": 0, "http_hdr_val": "forbidden"}}),
    ], "1", "2")
    assert config.identity_policies[0].raw_extra["native_settings"] == {}
    policy = config.access_control_policies[0]
    assert policy.source_attributes["default_settings"]["native_rule_settings"]["safe_search"] is False
    assert "forbidden" not in config.model_dump_json()
    coverage = {(row["name"], row["status"]) for row in config.source_metadata["field_accounting"]}
    assert ("FirewallRule.ise", "Not configured") in coverage


def test_discovery_literals_positions_and_scoped_references_are_preserved():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"name": "host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", B, "NetworkDiscovery", {
            "description": "policy description",
            "hrules": [None, {"uuid": C, "description": "rule description",
                "action": {"action": 0, "objects": {"password": "forbidden"}},
                "networks": [{"type": "literal", "value": "192.0.2.0/24"},
                             {"type": "literal", "value": "not-an-address"},
                             {"type": "object", "value": A},
                             {"type": "unknown", "value": "forbidden"}],
                "zones": [], "destPorts": [], "srcPorts": []}],
            "userConfig": {"http": 0, "captureFailedLoginAttempts": 1, "secret": "forbidden"},
        }),
    ], "1", "2")
    resource, = config.native_resources
    details = resource.raw_extra
    assert details["description"] == "policy description" and details["rule_count"] == 2
    rule, = details["rules"]
    assert rule["position"] == 2 and rule["description"] == "rule description" and rule["action"] == 0
    assert rule["networks"] == [
        {"position": 1, "type": "literal", "value": "192.0.2.0/24", "literal_type": "Network"},
        {"position": 3, "type": "object", "uuid": A}]
    assert rule["networks_unverified_count"] == 2 and rule["networks_count"] == 4
    assert details["user_config"] == {"http": False, "captureFailedLoginAttempts": True}
    derived = build_ftd_derived_views(config)
    assert any(row["field"] == "rules.networks" and row["reference_id"] == A
               for row in derived.resolved_references)
    assert "forbidden" not in config.model_dump_json()
    preview = build_ftd_preview(SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[])),
                                detail_section="network_discovery")
    assert preview["rows"][0]["details"] == details


def test_discovery_rejects_sensitive_text_and_bounds_selectors():
    config = map_deployment([
        ("objects", A, "NetworkDiscovery", {"description": "password forbidden",
          "hrules": [{"description": "=formula", "networks": [
              {"type": "literal", "value": "192.0.2.1"}] * 4097}]}),
    ], "1", "2")
    details = config.native_resources[0].raw_extra
    rule, = details["rules"]
    assert details["description"] is None and rule["description"] is None
    assert len(rule["networks"]) == 4096 and rule["networks_unverified_count"] == 1
    assert "forbidden" not in config.model_dump_json()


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
    }), ("objects", D, "Domain", {"uuid": D, "name": "Domain", "qualified_name": "Domain"})], "1", "2")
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
        assert any(row[0] == "archived_domain_evidence" and row[2] == D for row in rows)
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
    assert any(row.get("verification") == "Pending" for row in eager["fmc_coverage"])
    assert {row["status"] for row in eager["fmc_coverage"] if "verification" not in row} == {"PARTIAL", "UNAVAILABLE"}


def test_scoped_override_reader_keeps_unverified_binary_ids_and_excludes_content():
    import sqlite3
    from uuid import UUID
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import inspection_overrides
    from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import add_inspection_overrides

    config = map_deployment([("policies", A, "Snort3IntrusionPolicy", {"name": "ips", "mode": 0})], "1", "2")
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table ips_rule_overrides(policy_uuid, base_policy_uuid, gid, sid, rev, rule_action, content)")
        db.execute("insert into ips_rule_overrides values (?, null, 1, 7, 3, 0, 'forbidden')", (UUID(A).bytes,))
        assert next(inspection_overrides(db, "UNVERIFIED"))[1]["policy_uuid"] is None
        add_inspection_overrides(config, inspection_overrides(db, "network"))
    finally:
        db.close()
    override, = config.intrusion_rule_overrides
    assert override.rule_id == "7" and override.action == 0 and override.parent_policy_name == "ips"
    assert override.source_context == "archive:1/revision:2"
    assert config.source_metadata["intrusion_override_counts"]["ips_rule_group_overrides"] is None
    assert "forbidden" not in config.model_dump_json()


def test_variable_dns_and_application_selectors_are_distinct_and_sanitized():
    config = map_deployment([
        ("objects", A, "VariableSet", {"name": "vars", "variables": {"1": {
            "name": "HOME_NET", "overridden": 0, "default": {"included": {"literals": ["192.0.2.0/24"]}},
            "custom": {"excluded": {"literals": ["forbidden", "443"], "variables": ["$EXTERNAL_NET"]}}}}}),
        ("policies", B, "DNSPolicy", {"name": "dns", "rules": [
            {"systemDefault": "false", "dnsLists": [A, "forbidden"], "idx": 0, "action": "BLOCK"}]}),
        ("objects", C, "FirewallRule", {"apps": [{"type": "filter", "value": "filter-id",
            "tags": [{"tagId": 1, "tagType": "category", "secret": "forbidden"}]}]}),
        ("policies", D, "FirewallPolicy", {"ruleSets": [{"rules": [C]}],
            "securityIntelligence": {"dnsPolicy": B, "dnsLogging": {"enabled": "0"}}}),
    ], "1", "2")
    variable, = config.variable_sets[0].raw_extra["variables"]
    assert variable["overridden"] is False
    assert variable["custom"]["excluded"]["literals"] == ["443"]
    assert variable["default"]["included"]["literals"] == ["192.0.2.0/24"]
    rule, = config.dns_policies[0].rules
    assert rule.lists_feeds[0].source_id == A and rule.source_attributes["unverified_list_count"] == 1
    assert config.security_intelligence_policies[0].raw_extra["dns_logging"]["enabled"] is False
    assert config.access_control_policies[0].rules[0].inline_application_filters[0].value["tags"][0]["id"] == 1
    assert "forbidden" not in config.model_dump_json()


def test_nested_identity_ports_and_prefilter_source_positions():
    config = map_deployment([
        ("policies", A, "IdentityPolicy", {"categories": [{}, {"rules": [
            {"id": 0, "disabled": 0, "sourcePorts": {"objects": [B]},
             "services": {"literals": [{"protocol": "tcp", "port": "443"}]},
             "destNetworks": {"unknown": [1]}}]}]}),
        ("policies", C, "PrefilterPolicy", {"ruleSets": [{"rules": ["invalid", D]}]}),
        ("objects", D, "PrefilterRule", {"disabled": 1, "services": {"objects": [B]}}),
    ], "1", "2")
    category = config.identity_policies[0].raw_extra["categories"][1]
    rule = category["rules"][0]
    assert category["position"] == 2 and rule["position"] == 1
    assert rule["id"] == 0 and rule["disabled"] is False
    assert rule["unsupported_selectors"] == ["destNetworks"]
    assert rule["selectors"]["destination_ports"][0]["value"]["port"] == "443"
    assert config.prefilter_rules[0].position == 2
    assert config.prefilter_rules[0].source_attributes["disabled"] is True
    issues = build_ftd_derived_views(config).unresolved_references
    assert {"identity_rules.source_ports", "destination_ports"} <= {issue.field for issue in issues}


def test_duplicate_prefilter_parents_do_not_bind_rule():
    config = map_deployment([
        ("policies", C, "PrefilterPolicy", {"ruleSets": [{"rules": [D]}]}),
        ("policies", C, "PrefilterPolicy", {"name": "other"}),
        ("objects", D, "PrefilterRule", {"action": "test"}),
    ], "1", "2")
    assert config.prefilter_rules[0].source_attributes["assignment_status"] == "AMBIGUOUS"


def test_integer_rule_ids_do_not_replace_uuids_or_accept_booleans():
    config = map_deployment([
        ("objects", A, "FirewallRule", {"id": 0}),
        ("objects", B, "FirewallRule", {"id": True}),
        ("policies", C, "FirewallPolicy", {"defaultRule": {"id": 42}, "ruleSets": [{"rules": [A, B]}]}),
        ("policies", D, "PrefilterPolicy", {"defaultRule": {"id": 43}}),
        ("objects", C, "PrefilterRule", {"id": 0, "logging": {"enabled": 0, "end": True, "unknown": 1}}),
    ], "1", "2")
    policy = config.access_control_policies[0]
    assert [r.source_id for r in policy.rules] == [A, B]
    assert [r.source_attributes.get("native_rule_id") for r in policy.rules] == [0, None]
    assert policy.source_attributes["default_settings"]["native_rule_id"] == 42
    assert config.prefilter_policies[0].source_attributes["default_rule_id"] == 43
    attrs = config.prefilter_rules[0].source_attributes
    assert attrs["native_rule_id"] == 0 and attrs["logging"] == {"enabled": False, "end": True}
