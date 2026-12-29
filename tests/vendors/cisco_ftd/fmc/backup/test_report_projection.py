"""Regression coverage for extracted FMC data in web and Excel projections."""
from datetime import datetime, timezone
from io import BytesIO
from types import SimpleNamespace

import pytest
from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.derived.builder import backup_reference_index
from fwmigrate.vendors.cisco_ftd.derived.reconciliation import service_reconcile_key
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_nat import add_lina_nat
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.security_audit import build_ftd_security_audit
from fwmigrate.vendors.cisco_ftd.web_report.builder import build_ftd_preview


A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"
D = "44444444-4444-4444-8444-444444444444"
E = "55555555-5555-4555-8555-555555555555"


def test_backup_reference_index_uses_target_context():
    edges = [
        {"source_context": "owner", "target_source_context": "target", "target_id": A},
        {"source_context": "owner", "target_source_context": "other", "target_id": A},
        {"source_context": "owner", "target_id": A},
    ]
    assert backup_reference_index(edges) == {("target", A): (0,), ("other", A): (1,)}


def test_duplicate_rule_ids_do_not_produce_reference_navigation():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"name": "Host", "isGroup": False, "ip": ["192.0.2.1/32"]}),
        ("objects", B, "FirewallRule", {"name": "Rule", "action": "ALLOW", "sourceNetworks": {"objects": [A]}}),
        ("policies", C, "FirewallPolicy", {"name": "Policy", "ruleSets": [{"name": "Rules", "rules": [B]}]}),
    ], "1", "2")
    rules = config.access_control_policies[0].rules
    rules.append(rules[0].model_copy(deep=True))
    edges = build_ftd_derived_views(config).resolved_references
    assert any(edge.get("owner_id") == B for edge in edges)
    assert not any(edge.get("owner_section") == "policies" for edge in edges if edge.get("owner_id") == B)


def result_for(config):
    return SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                           validation=SimpleNamespace(issues=[]))


def records(book, name):
    header, *rows = book[name].iter_rows(min_row=3, values_only=True)
    return [dict(zip(header, row)) for row in rows]


@pytest.mark.parametrize("profile", ["fast", "full"])
@pytest.mark.parametrize("source_name", [None, "FMC_Backup.tar"])
def test_backup_projection_preserves_values_across_web_and_excel(profile, source_name):
    config = map_deployment([
        ("objects", A, "NetworkObject", {"name": "Host", "isGroup": False, "ip": ["192.0.2.1/32"]}),
        ("objects", B, "FirewallRule", {"name": "Rule", "id": 0, "action": "ALLOW", "disabled": True,
                                        "sourceNetworks": {"objects": [A]}, "urls": {"literals": ["*.example.com", "*.example.net"]},
                                        "logging": {"beginning": False, "end": True}}),
        ("policies", C, "FirewallPolicy", {"name": "Policy", "ruleSets": [{"name": "Rules", "rules": [B]}]}),
        ("objects", D, "PKI_ExternalCA", {"name": "External CA",
                                          "valid_start_date": "Jan  1 00:00:00 2020 GMT",
                                          "valid_end_date": "Jan  1 00:00:00 2025 GMT",
                                          "is_cert_authority": True}),
        ("objects", E, "ServiceObject", {"name": "HTTPS", "isGroup": False, "protocol": "tcp", "port": "443"}),
    ], "1", "2")
    add_lina_nat(config, "object network SERVER\n host 192.0.2.10\n nat (inside,outside) static PUBLIC service tcp 443 8443\n", "config")
    assert config.nat_policies[0].auto_rules
    result = result_for(config)
    assert any(edge.get("owner_section") == "policies" and edge.get("owner_id") == B
               for edge in result.derived.resolved_references)
    policy = build_ftd_preview(result, detail_section="policies")["rows"][0]
    assert policy["source_addresses"] == ["Host"]
    assert policy["destination_addresses"] == ["Unknown"]
    assert policy["enabled"] is False and policy["log_begin"] is False
    assert policy["native_rule_id"] == 0
    assert policy["source_ports"] == ["Unknown"]
    assert policy["selector_coverage"] == "Source ports unverified"
    assert "Source ports: Unknown" not in (policy["match_conditions"] or "")
    assert "Literals (2)" in policy["match_conditions"]
    assert policy["urls"]["literals"] == ["*.example.com", "*.example.net"]
    address = build_ftd_preview(result, detail_section="addresses")["rows"][0]
    assert address["address_kind"] == "ip_host"
    assert address["address_family"] == "ipv4"
    nat = build_ftd_preview(result)["sections"]["nat"][0]
    assert nat["auto_original_service"] == "443"
    assert nat["auto_translated_service"] == "8443"
    assert nat["auto_service_protocol"] == "tcp"
    output = BytesIO()
    export_ftd_excel(result, output, profile=profile, source_name=source_name)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rule = records(book, "Access Control Rules")[0]
        assert rule["Source Networks"] == "Host"
        assert rule["Destination Networks"] == "Unknown"
        assert rule["Enabled"] is False and rule["Log Begin"] is False
        assert rule["Log End"] is True
        assert records(book, "Access Control Rule Evidence")[0]["Native Rule ID"] == "0"
        assert "Realm Users" not in rule and "User Groups" not in rule
        assert "Collection Order" not in rule and "ACL Evidence" not in rule
        item = records(book, "Addresses")[0]
        assert item["Type"] == "IP Host" and item["Address Family"] == "ipv4"
        exported_nat = records(book, "NAT Rules")[0]
        assert exported_nat["Auto NAT Original Service"] == nat["auto_original_service"]
        assert exported_nat["Auto NAT Translated Service"] == nat["auto_translated_service"]
        assert exported_nat["Auto NAT Service Protocol"] == nat["auto_service_protocol"]
        assert records(book, "External CA Metadata")[0]["Name"] == "External CA"
        assert "RA Certificates" not in book.sheetnames
        assert "RA Certificate Maps" not in book.sheetnames
        assert list(rule)[:3] == ["Position", "Rule", "Policy"]
        services = records(book, "Services")
        assert any(row["Name"] == "HTTPS" and row["Port"] == "443" for row in services)
    finally:
        book.close()
    audit = build_ftd_security_audit(config, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert any(row["name"] == "External CA" and row["status"] == "Expired" for row in audit["certificates"])


def test_service_reconciliation_does_not_merge_distinct_icmp_definitions():
    base = {"name": "icmp", "protocol": "icmp"}
    assert service_reconcile_key({**base, "icmp_type": 8, "icmp_code": 0}) != service_reconcile_key(
        {**base, "icmp_type": 0, "icmp_code": 0})


def test_populated_columns_keep_false_zero_and_nested_values():
    from fwmigrate.source_reporting.cell_values import has_reported_value, populated_column_indices

    for value in (None, "", "  ", [], {}, [None, ""], {"nested": []}):
        assert not has_reported_value(value)
    for value in (False, 0, "Any", "Unknown", {"nested": [False]}):
        assert has_reported_value(value)
    assert populated_column_indices(
        ("Identity", "Unused", "Enabled", "Counter", "Late"),
        [(None, None, False, None, None), (None, [], None, 0, "value")],
        ("Identity",),
    ) == (0, 2, 3, 4)


def test_inspection_column_presence_uses_raw_archived_values():
    from fwmigrate.source_reporting.cell_values import prepare_report_columns
    from fwmigrate.vendors.cisco_ftd.export.excel import _inspection_rows
    from fwmigrate.vendors.cisco_ftd.export.excel_schema import SHEET_HEADERS

    policy = SimpleNamespace(name="File", source_id="file-1", rules=[], raw_extra={},
                             source_plane="fmc-backup", source_context=None)
    config = SimpleNamespace(source_plane="fmc-backup", file_policies=[policy], decryption_policies=[],
                             dns_policies=[], intrusion_policies=[], network_analysis_policies=[],
                             identity_policies=[], prefilter_policies=[], variable_sets=[])
    headers = SHEET_HEADERS["Inspection Policies"]
    indices, records = prepare_report_columns(headers, _inspection_rows(config))
    selected = [headers[i] for i in indices]
    assert "Conditions and Settings" not in selected
    assert "Policy Behavior" not in selected
    assert "Additional Settings" not in selected
    assert records[0][headers.index("Policy")] == "File"
    policy.raw_extra = {"configured": False}
    indices, _ = prepare_report_columns(headers, _inspection_rows(config))
    assert "Additional Settings" in [headers[i] for i in indices]


def test_fmc_topology_separates_archived_parent_references_from_inventory(tmp_path):
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina

    config = map_deployment([], "1", "2")
    member = tmp_path / "cli"
    member.write_text(
        "interface Ethernet1/1.97\n vlan 97\n nameif Trust\n"
        " ip address 10.88.2.36 255.255.255.248 standby 10.88.2.35\n"
        "interface Ethernet1/1.151\n vlan 151\n nameif DMZ\n"
        "interface Ethernet2/7\n no shutdown\n"
        "interface Ethernet2/7.4000\n vlan 4000\n nameif transit\n",
        encoding="utf-8",
    )
    add_selected_lina(config, member, "member", byte_limit=4096)
    sections = build_ftd_preview(result_for(config))["sections"]
    inventory = {row["name"]: row for row in sections["interfaces"]}
    topology = {row["name"]: row for row in sections["interface_topology"]}
    assert set(inventory) == {"Ethernet1/1.97", "Ethernet1/1.151", "Ethernet2/7", "Ethernet2/7.4000"}
    assert set(topology) == set(inventory) | {"Ethernet1/1"}
    missing = topology["Ethernet1/1"]
    assert missing["status"] == "Referenced only"
    assert missing["object_family"] == "interface-reference"
    assert missing["topology_child_count"] == 2
    assert not any(key in missing for key in ("ip", "zone", "source_id"))
    for name in ("Ethernet1/1.97", "Ethernet1/1.151"):
        assert topology[name]["topology_parent_id"] == missing["topology_id"]
        assert topology[name]["topology_depth"] == 1
    assert topology["Ethernet2/7.4000"]["topology_parent_id"] == topology["Ethernet2/7"]["topology_id"]
    assert topology["Ethernet2/7"]["topology_child_count"] == 1
    assert not any("topology_id" in row for row in inventory.values())


def test_ftd_topology_preserves_device_scope_and_ambiguous_parents():
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import build_ftd_topology_rows

    rows = [
        {"name": "parent-a", "physical_interface": "Ethernet1/1", "device_id": "a"},
        {"name": "parent-b", "physical_interface": "Ethernet1/1", "device_id": "b"},
        {"name": "child", "parent": "Ethernet1/1", "device_id": "a"},
        {"name": "archived-child", "parent": "Ethernet1/1", "backup_member": "member"},
        {"name": "duplicate-1", "physical_interface": "Ethernet2/1", "device_id": "a"},
        {"name": "duplicate-2", "physical_interface": "Ethernet2/1", "device_id": "a"},
        {"name": "ambiguous", "parent": "Ethernet2/1", "device_id": "a"},
    ]
    projected = build_ftd_topology_rows(rows)
    by_name = {row["name"]: row for row in projected}
    assert by_name["child"]["topology_parent_id"] == by_name["parent-a"]["topology_id"]
    assert by_name["parent-b"]["topology_child_count"] == 0
    assert by_name["archived-child"]["topology_parent_id"] == by_name["Ethernet1/1"]["topology_id"]
    assert by_name["Ethernet1/1"]["status"] == "Referenced only"
    assert by_name["ambiguous"]["topology_parent_id"] is None
    assert by_name["ambiguous"]["topology_issues"]
    assert all("topology_id" not in row for row in rows)
