"""Local FMC acceptance diagnostic; output contains counts and timings only."""
from __future__ import annotations

import csv
import json
from collections import Counter
from io import StringIO
from itertools import zip_longest
from tempfile import TemporaryFile
from time import perf_counter

from fwmigrate.collection.cisco_ftd.fmc.backup.archive import index_backup
from fwmigrate.extraction.models import extraction_status_label


def _memory():
    try:
        import psutil
        info = psutil.Process().memory_info()
        return {"rss_mib": round(info.rss / 1024**2, 1),
                "peak_working_set_mib": round(info.peak_wset / 1024**2, 1) if hasattr(info, "peak_wset") else None}
    except (ImportError, OSError):
        return None


def _pool_link_identities(references):
    """Compare both ID-backed and name-only archived pool references."""
    return [(ref.get("source_id"), ref.get("name")) if isinstance(ref, dict)
            else (ref.source_id, ref.name) for ref in references or ()]


def check_backup(path, archive_id, revision, *, cli_member=None, expected_groups=None,
                 expected_revisions=None):
    """Validate counts and report parity, not semantic truth or live deployment."""
    started = perf_counter()
    catalog = index_backup(path)
    checks = {
        "archive_groups": expected_groups is None or catalog.archive_group_count == expected_groups,
        "archive_revisions": expected_revisions is None or len(catalog.revisions) == expected_revisions,
    }
    result = {
        "configuration_state": "ARCHIVED_UNVERIFIED",
        "semantic_acceptance": "NOT_VERIFIED",
        "archive_bytes": catalog.archive_size,
        "archive_groups": catalog.archive_group_count,
        "revision_count": len(catalog.revisions),
        "revisions_with_deployment": sum(any(m.kind == "deployment" for m in r.members) for r in catalog.revisions),
        "revisions_with_manifest_match": sum(bool(r.manifest_cli_candidate) for r in catalog.revisions),
        "revisions_with_cli_candidate": sum(bool(r.cli_candidates) for r in catalog.revisions),
        "checks": checks,
        "seconds": {"index": round(perf_counter() - started, 3)},
        "memory": {"after_index": _memory()},
    }
    if archive_id is None:
        result["status"] = "INDEX_CHECK_PASSED" if all(checks.values()) else "CHECK_FAILED"
        return result

    from openpyxl import load_workbook
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.vendors.cisco_ftd.reporting_counts import count_nat_rules
    from fwmigrate.vendors.cisco_ftd.reference_reporting import reference_accounting

    selected = catalog.select(archive_id, revision)
    result["selected"] = {"cli_candidate_count": len(selected.cli_candidates),
                          "manifest_candidate": bool(selected.manifest_cli_candidate)}
    t = perf_counter()
    analysis = analyze_backup_revision(path, catalog, archive_id, revision, cli_member=cli_member)
    result["seconds"]["analysis"] = round(perf_counter() - t, 3)
    result["memory"]["after_analysis"] = _memory()
    config = analysis.config
    metadata = config.source_metadata
    reporter = CiscoFTDSourceReporter()
    t = perf_counter()
    preview = reporter.build_preview(analysis)
    result["seconds"]["preview"] = round(perf_counter() - t, 3)
    counts = preview["summary"]["objects"]
    detail_counts = dict(preview["summary"]["backup_section_counts"])
    detail_counts.update(policies=counts["policies"], generated_objects=preview["summary"]["generated_objects"],
                         unresolved_references=preview["summary"]["unresolved_references"])
    result["detail_counts"] = detail_counts
    checks["deferred_section_parity"] = all(
        len(preview["sections"].get(key, [])) == count
        and reporter.build_preview(analysis, detail_section=key)["rows"] == preview["sections"].get(key, [])
        for key, count in detail_counts.items())
    sections = preview["sections"]
    graph = analysis.derived.snapshot_group_graph
    inventory = config.snapshot_inventory
    groups = [] if inventory is None else [
        *inventory.network_groups, *inventory.port_object_groups,
        *(item for item in inventory.other_objects if item.source_attributes.get("native_type") == "AAAGroupServer"),
    ]
    observed_group_edges = {(group.source_id, ref.source_id) for group in groups for ref in group.members or ()
                            if ref.source_attributes.get("status") == "RESOLVED" and ref.source_id}
    checks["vms_group_graph"] = (
        set(graph.groups) == {group.source_id for group in groups if group.source_id}
        and graph.cycle_edges <= observed_group_edges
        and all(row.get("group_status") == graph.groups.get(row.get("source_id"), {}).get("status")
                for row in sections.get("archived_object_evidence", ()) if row["record_kind"] == "Object")
    )
    result["vms_group_graph"] = {"statuses": dict(Counter(row["status"] for row in graph.groups.values())),
                                 "cycle_edges": len(graph.cycle_edges)}
    url_objects = [item for item in config.native_resources
                   if item.source_attributes.get("resource_type") == "URLObject"]
    inline_urls = [value for policy in config.access_control_policies for rule in policy.rules or ()
                   for value in (rule.urls or {}).get("literals", ())]
    result["url_evidence"] = {
        "objects": len(url_objects),
        "wildcard_objects": sum(any("*" in value for value in item.raw_extra.get("entries", ()))
                                for item in url_objects),
        "wildcard_inline_literals": sum("*" in value for value in inline_urls),
        "reference_fields": sum(item.raw_extra.get("member_reference_count") is not None for item in url_objects),
        "group_statuses": dict(Counter(row["status"] for row in analysis.derived.url_group_graph.values())),
    }
    checks["url_graph_accounting"] = (
        len(analysis.derived.url_group_graph) == len(url_objects)
        and len(sections.get("url_objects", ())) == len(url_objects)
        and all(row["details"].get("url_group_resolution") == analysis.derived.url_group_graph.get(id(item))
                for row, item in zip(sections.get("url_objects", ()), url_objects))
    )
    inspection = sections.get("inspection_policies", [])
    identity = [row["details"]["policy"].get("categories", [])
                for row in inspection if row["policy_type"] == "Identity"]
    checks["identity_categories"] = identity == [policy.raw_extra.get("categories", [])
                                                for policy in config.identity_policies]
    checks["prefilter_default_preview"] = [
        row["details"]["policy"].get("default_settings") for row in inspection
        if row["policy_type"] == "Prefilter"
    ] == [policy.raw_extra.get("default_settings") for policy in config.prefilter_policies]
    catalog_evidence = metadata.get("application_catalog_evidence", {})
    catalog_counts = catalog_evidence.get("counts", {})
    checks["application_catalog_accounting"] = (
        catalog_counts.get("referenced_definitions", 0) == len(config.applications)
        and len({item.source_id for item in config.applications}) == len(config.applications)
        and all(item.source_attributes.get("catalog_scope") == "REVISION" for item in config.applications)
    )
    result["identity_rule_count"] = sum(len(category["rules"]) for groups in identity for category in groups)
    generated = sections.get("generated_objects", [])
    address_rows = sections["addresses"] + [r for r in generated if r["object_kind"] == "Address"]
    group_rows = sections["address_groups"] + [r for r in generated if r["object_kind"] == "Group"]
    for label, rows, source in (("addresses", address_rows, config.network_addresses),
                                ("groups", group_rows, config.network_groups),
                                ("services", sections["services"], config.protocol_port_objects),
                                ("service_groups", sections["service_groups"], config.port_object_groups)):
        checks[label + "_source_parity"] = Counter(
            uid for row in rows for uid in row.get("source_ids", [row.get("source_id")])
        ) == Counter(item.source_id for item in source)
    archived_device = config.archived_device_evidence
    device = archived_device.device_uuid_candidate if archived_device else None
    native_count = sum(not device or not item.device_id or item.device_id == device for item in config.device_interfaces)
    rendered_interfaces = len(config.interfaces) + len(config.source_interfaces) + native_count - sum(
        bool(row.get("reconciled")) for row in sections["interfaces"])
    expected = {
        "Addresses": len(address_rows),
        "Address Groups": len(group_rows),
        "Services": len(sections["services"]) + len(sections["service_groups"]),
        "Zones": len(config.security_zones),
        "Interfaces": rendered_interfaces,
        "Routes": len(config.routes) + len(config.static_routes),
        "Access Control Rules": sum(len(policy.rules or []) for policy in config.access_control_policies),
        "RA VPN Policies": len(config.ra_vpn_policies),
        "RA VPN Connection Profiles": len(config.ra_vpn_connection_profiles),
        "Group Policies": len(config.group_policies),
        "VPN Address Pools": len(config.address_pools),
        "NAT Rules": count_nat_rules(config),
        "Source Inventory": len(analysis.inventory_items),
        "Unresolved References": len(analysis.derived.unresolved_references),
        "Resolved References": len(analysis.derived.resolved_references),
        "Archived Objects": len(sections.get("archived_object_evidence", ())),
    }
    finding_rows = preview["sections"]["unresolved_references"]
    finding_fields = ("source_kind", "source_name", "source_id", "source_field", "reference",
                      "expected_kinds", "status", "resolution_label", "resolution_reason", "domain_id",
                      "device_id", "scope", "source_context", "source_evidence")
    csv_buffer = StringIO()
    csv_fields = ("source_id", "source_field", "reference", "status", "resolution_reason")
    writer = csv.DictWriter(csv_buffer, fieldnames=csv_fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(finding_rows)
    csv_buffer.seek(0)
    checks["reference_csv_parity"] = list(csv.DictReader(csv_buffer)) == [
        {key: str(row.get(key) or "") for key in csv_fields} for row in finding_rows]
    t = perf_counter()
    with TemporaryFile("w+b") as handle:
        reporter.export_excel(analysis, handle, collection_status="PARTIAL",
                              source_name="FMC archived revision")
        result["seconds"]["excel_write"] = round(perf_counter() - t, 3)
        handle.seek(0, 2)
        result["workbook_bytes"] = handle.tell()
        handle.seek(0)
        t = perf_counter()
        workbook = load_workbook(handle, read_only=True, data_only=True)
        try:
            overflow_parts = None

            def report_value(value, sheet, coordinate):
                nonlocal overflow_parts
                if value is None or not str(value).startswith("See Text Overflow: "):
                    return value
                if overflow_parts is None:
                    overflow_parts = {}
                    if "Text Overflow" in workbook.sheetnames:
                        for source, cell, part, total, text in workbook["Text Overflow"].iter_rows(
                                min_row=4, max_col=5, values_only=True):
                            overflow_parts.setdefault((source, cell), []).append((part, total, text))
                parts = sorted(overflow_parts.get((sheet, coordinate), ()))
                if not parts or any(part != index or total != len(parts)
                                    for index, (part, total, _) in enumerate(parts, 1)):
                    raise ValueError("Incomplete report text overflow")
                return "".join(text for _, _, text in parts)

            # Shared report sheets reserve rows 1–3 for the title,
            # Summary navigation and column headers; records begin at row 4.
            actual = {name: sum(1 for _ in workbook[name].iter_rows(min_row=4, values_only=True))
                      if name in workbook.sheetnames else 0 for name in expected}

            def sheet_records(name):
                if name not in workbook.sheetnames:
                    return
                header = next(workbook[name].iter_rows(min_row=3, max_row=3, values_only=True))
                for row in workbook[name].iter_rows(min_row=4, values_only=True):
                    yield dict(zip(header, row))

            from fwmigrate.vendors.cisco_ftd.fmc.backup.intrusion_rule_evidence import intrusion_rule_state_rows
            from fwmigrate.vendors.cisco_ftd.export.excel_schema import SHEET_HEADERS

            state_headers = SHEET_HEADERS["Intrusion Rule States"]
            state_rows = list(intrusion_rule_state_rows(config))
            checks["intrusion_rule_state_workbook"] = [
                tuple(row.get(key) for key in state_headers) for row in sheet_records("Intrusion Rule States")
            ] == state_rows
            result["intrusion_rule_state_evidence"] = {
                "pdl_rows": len(state_rows), "uuid_match_statuses": dict(Counter(row[8] for row in state_rows)),
                "source_reference_statuses": dict(Counter(row[13] or "NOT_EVALUATED" for row in state_rows))}

            object_keys = ("record_kind", "source_id", "parent_id", "target_id", "position", "status")
            object_headers = ("Record Kind", "Source ID", "Parent ID", "Target ID", "Position", "Status")
            checks["vms_object_workbook"] = [
                tuple(row.get(key) for key in object_headers) for row in sheet_records("Archived Objects")
            ] == [tuple(row.get(key) for key in object_keys)
                  for row in sections.get("archived_object_evidence", ())]
            rule_ids = [r.source_attributes.get("native_rule_id")
                        for policy in config.access_control_policies for r in policy.rules or ()]
            result["native_rule_counts"] = {
                "acp": sum(uid is not None for uid in rule_ids),
                "acp_defaults": sum("native_rule_id" in p.source_attributes.get("default_settings", {})
                                    for p in config.access_control_policies),
                "prefilter_defaults": sum("default_rule_id" in p.source_attributes for p in config.prefilter_policies),
                "prefilter": sum("native_rule_id" in r.source_attributes for r in config.prefilter_rules),
                "prefilter_logging_flags": sum(len(r.source_attributes.get("logging", {})) for r in config.prefilter_rules)}
            evidence_rows = list(sheet_records("Access Control Rule Evidence"))
            checks["native_rule_ids"] = (
                rule_ids == [row.get("native_rule_id") for row in sections["policies"]]
                and [str(uid) for uid in rule_ids if uid is not None] == [
                    row["Native Rule ID"] for row in evidence_rows if row.get("Native Rule ID") is not None])
            result["fqdn_evidence"] = dict(Counter(analysis.derived.fqdn_evidence.values()))
            checks["fqdn_workbook"] = Counter(
                (row.get("ID"), row["FQDN Evidence"]) for row in sheet_records("Addresses")
                if row.get("FQDN Evidence")) == Counter((row.get("source_id"), row["fqdn_evidence"])
                                       for row in address_rows if row.get("fqdn_evidence"))
            object_counts = metadata.get("lina_object_evidence", {})
            if "description_occurrences" in object_counts:
                checks["lina_description_accounting"] = object_counts["description_occurrences"] == sum(
                    object_counts.get("description_" + key, 0) for key in
                    ("retained", "duplicate", "conflicting", "suppressed", "truncated", "unbound"))
                def evidence_key(value):
                    return json.dumps(value, sort_keys=True, ensure_ascii=False)

                expected_descriptions = Counter(evidence_key(row["lina_description_evidence"])
                    for row in (*address_rows, *group_rows) if row.get("lina_description_evidence"))
                actual_descriptions = Counter()
                for sheet in ("Addresses", "Address Groups"):
                    for row in sheet_records(sheet):
                        if value := row.get("LINA Description Evidence"):
                            actual_descriptions[evidence_key(json.loads(value))] += 1
                checks["lina_description_workbook"] = expected_descriptions == actual_descriptions
            fields = [row.model_dump(mode="python", exclude_unset=True) for row in config.field_accounting]
            keys = ("name", "status", "verification", "count", "source_plane", "target")
            coverage_csv = StringIO()
            csv.DictWriter(coverage_csv, fieldnames=keys).writerows(fields)
            coverage_csv.seek(0)
            checks["coverage_csv_roundtrip"] = list(csv.reader(coverage_csv)) == [
                [str(row[k] or "") for k in keys] for row in fields]
            nat_rows = list(sheet_records("NAT Rules"))
            checks["nat_operand_parity"] = len(nat_rows) == len(sections["nat"]) and all(
                row.get("Position") == view["position"] and row.get("Observed Order") == view["source_order"]
                and tuple(row.get(key) for key in ("Original Source Service", "Translated Source Service",
                    "Original Destination Service", "Translated Destination Service")) == tuple(view[k] for k in (
                    "original_source_service", "translated_source_service",
                    "original_destination_service", "translated_destination_service"))
                for row, view in zip(nat_rows, sections["nat"]))
            checks["field_parity"] = bool(fields) and (
                [row for row in preview["sections"]["fmc_coverage"] if "verification" in row] == fields
                and list(workbook["Extraction Coverage"].iter_rows(min_row=4, max_col=len(keys), values_only=True))
                == [tuple(extraction_status_label(row[k]) if k == "status" else row[k] for k in keys) for row in fields])
            checks["workbook_row_parity"] = actual == expected
            checks["pool_values"] = [
                tuple(row.get(key) for key in ("ID", "Address Family", "Start", "End"))
                for row in sheet_records("VPN Address Pools")
            ] == [(pool.source_id, pool.address_family, pool.start_address, pool.end_address) for pool in config.address_pools]
            checks["profile_pool_links"] = [
                _pool_link_identities(row["details"].get("address_pools"))
                for row in sections.get("ra_vpn_connection_profiles", [])
            ] == [_pool_link_identities(profile.address_pools) for profile in config.ra_vpn_connection_profiles]
            checks["vpn_endpoint_details"] = sum(
                len(row.get("endpoint_details", [])) for row in sections.get("vpn_tunnels", [])
            ) == sum(bool(ep.source_attributes.get("parent_topology_id")) for ep in config.s2s_vpn_endpoints)
            checks["variable_set_details"] = [
                len(row["details"].get("settings", {}).get("variables", []))
                for row in sections.get("variable_sets", [])
            ] == [len(item.raw_extra.get("variables", [])) for item in config.variable_sets]
            checks["override_accounting"] = sum(
                n or 0 for n in metadata.get("intrusion_override_counts", {}).values()
            ) == len(config.intrusion_rule_overrides)
            from fwmigrate.vendors.cisco_ftd.export.excel import _text

            def expected_finding(row):
                values = (_text(row.get(key)) for key in finding_fields)
                return tuple(None if value == "" else value for value in values)

            checks["reference_workbook_parity"] = "Unresolved References" in workbook.sheetnames and all(
                actual_row == expected_row for actual_row, expected_row in zip_longest(
                    workbook["Unresolved References"].iter_rows(min_row=4, values_only=True),
                    (expected_finding(row) for row in finding_rows)))
            inspection_rows = list(sheet_records("Inspection Policies"))
            inspection_ids = {(row.get("Policy Type"), row.get("Policy ID")) for row in inspection_rows}
            checks["nested_inspection_workbook"] = (
                [json.loads(row["Additional Settings"])["policy"].get("categories", []) for row in inspection_rows
                 if row["Policy Type"] == "Identity"] == identity
                and [(row.get("Rule ID"), row.get("Position"), row.get("Action")) for row in inspection_rows if row["Policy Type"] == "Prefilter" and row.get("Rule ID")]
                == [(rule["source_id"], rule["position"], rule.get("action"))
                    for item in inspection if item["policy_type"] == "Prefilter"
                    for rule in item["details"].get("rules", [])])
            checks["prefilter_default_workbook"] = [
                json.loads(row["Additional Settings"])["policy"].get("default_settings")
                for row in inspection_rows if row["Policy Type"] == "Prefilter"
            ] == [
                policy.raw_extra.get("default_settings")
                for policy in config.prefilter_policies
                for _ in range(max(1, sum(
                    bool(policy.source_id) and rule.source_attributes.get("parent_policy_id") == policy.source_id
                    for rule in config.prefilter_rules
                )))
            ]
            preview_ids = {(row["policy_type"], row["source_id"])
                           for row in preview["sections"].get("inspection_policies", [])}
            from fwmigrate.vendors.cisco_ftd.web_report import TYPED_SECTIONS, RESOURCE_SECTIONS
            native_counts = Counter()
            auxiliary_values = []
            discovery_ids = {item.source_id for item in config.native_resources
                             if item.source_attributes.get("resource_type") == "NetworkDiscovery"}
            discovery_workbook = []
            manager_workbook = []
            vms_route_workbook = []
            url_workbook = []
            for row_number, row in enumerate(workbook["Native Sources"].iter_rows(min_row=4, values_only=True), 4):
                native_counts[row[0]] += 1
                if row[0] in {"manager_realm_info", "manager_netmap_info", "manager_classification_new",
                              "manager_realm_candidate"}:
                    manager_workbook.append((row[0], json.loads(report_value(row[5], "Native Sources", f"F{row_number}"))))
                if row[0] == "routes" and str(row[2]).startswith("vms-route:"):
                    vms_route_workbook.append((row[2], json.loads(row[4])["native_route_bindings"]))
                if row[0] == "native_resources" and row[2] in discovery_ids:
                    discovery_workbook.append((row[2], json.loads(row[5])))
                if row[0] == "native_resources" and json.loads(row[4]).get("resource_type") == "URLObject":
                    details = json.loads(report_value(row[5], "Native Sources", f"F{row_number}"))
                    url_workbook.append((row[2], details.get("entries"), details.get("url_group_resolution")))
                if row[0] == "management_settings" and str(row[3]).endswith("/raw_data"):
                    auxiliary_values.append((row[1], row[4], row[5]))
            discovery_preview = [(row["source_id"], row["details"])
                                 for row in sections.get("network_discovery", [])]
            checks["url_workbook_parity"] = url_workbook == [
                (item.source_id, item.raw_extra.get("entries"), analysis.derived.url_group_graph.get(id(item)))
                for item in url_objects]
            manager = config.source_metadata.get("manager_configuration_evidence", {})
            expected_manager = [
                ("manager_" + table, record) for table, evidence in manager.get("tables", {}).items()
                for record in evidence["records"]]
            expected_manager.extend(("manager_realm_candidate", row) for row in
                                    config.source_metadata.get("identity_sql_evidence", {}).get("realm_candidates", []))
            checks["manager_configuration_workbook_parity"] = manager_workbook == expected_manager
            checks["manager_realm_scope"] = all(
                realm.source_context == "fmc-management-sql" and realm.source_id.startswith("fmc-sql:realm:")
                for realm in config.realms
                if realm.source_attributes.get("origin_table") == "db.realm_info"
            )
            from fwmigrate.vendors.cisco_ftd.vpn_reporting import archived_s2s_rows

            checks["vpn_source_workbook_parity"] = [
                (row["Collection"], row["ID"], row["Source Plane"], row["Parent Topology ID"])
                for row in sheet_records("VPN Source Evidence")
            ] == [(row[0], row[2], row[3], row[5]) for row in archived_s2s_rows(config)]
            checks["vpn_typed_settings_workbook"] = [
                (row["ID"], json.loads(row["Typed Settings"])) for row in sheet_records("VPN Source Evidence")
            ] == [(row[2], row[6]) for row in archived_s2s_rows(config)]
            checks["discovery_workbook_parity"] = discovery_workbook == discovery_preview
            discovery_rules = [rule for _, details in discovery_preview for rule in details.get("rules", [])]
            discovery_networks = [entry for rule in discovery_rules for entry in rule.get("networks", [])]
            result["discovery_evidence"] = {
                "policies": len(discovery_preview), "rules": len(discovery_rules),
                "literal_networks": sum(entry["type"] == "literal" for entry in discovery_networks),
                "object_networks": sum(entry["type"] == "object" for entry in discovery_networks),
                "unverified_networks": sum(rule.get("networks_unverified_count", 0) for rule in discovery_rules)}
            checks["discovery_network_accounting"] = all(
                rule.get("networks_count", 0) == len(rule.get("networks", [])) + rule.get("networks_unverified_count", 0)
                and len({entry["position"] for entry in rule.get("networks", [])}) == len(rule.get("networks", []))
                for rule in discovery_rules)
            checks["auxiliary_values"] = auxiliary_values == [
                (item["name"], item["setting"], ", ".join(item["values"]))
                for item in sections.get("system_settings", []) if item["source_attributes"].get("backup_table") == "raw_data"]
            native_count = native_counts["native_resources"]
            checks["typed_section_parity"] = all(
                native_counts[key] == len(getattr(config, key)) == len(preview["sections"].get(key, []))
                for key in TYPED_SECTIONS)
            cli_counts = Counter()
            acl_rows = []
            system_rows = []
            policy_map_rows = []
            binding_rows = []
            route_evidence_rows = {"vms": {}, "lina": {}}
            nat_evidence_rows = {"vms": {}, "lina": {}}
            ownership_rows = []
            vpn_cli_rows = []
            for row_number, row in enumerate(workbook["CLI Source Evidence"].iter_rows(min_row=4, values_only=True), 4):
                cli_counts[row[0]] += 1
                if row[0] == "Archived VMS Route":
                    route_evidence_rows["vms"][row[4]] = json.loads(row[6])["route_source_evidence"]
                elif row[0] == "Route" and row[2] == "fmc-backup-lina":
                    route_evidence_rows["lina"][row[4]] = json.loads(row[6])["route_source_evidence"]
                elif row[0] in {"Archived VMS NAT", "Archived LINA NAT"}:
                    side = "vms" if row[0] == "Archived VMS NAT" else "lina"
                    nat_evidence_rows[side][row[4]] = json.loads(row[6])["nat_source_evidence"]
                elif row[0] == "Archived Device Ownership":
                    ownership_rows.append(json.loads(row[6]))
                elif row[0] == "Archived VPN Statement":
                    vpn_cli_rows.append(json.loads(report_value(row[6], "CLI Source Evidence", f"G{row_number}")))
                if row[0] == "Management Setting":
                    entry = json.loads(row[6])
                    attrs = entry.get("source_attributes", {})
                    if attrs.get("source_plane") == "fmc-backup-lina":
                        system_rows.append((row[4], entry["setting"], entry["values"], attrs.get("statement_status")))
                        if "policy_map_evidence" in entry:
                            policy_map_rows.append(entry["policy_map_evidence"])
                        if "acl_binding_evidence" in entry:
                            binding_rows.append(entry["acl_binding_evidence"])
                if row[0] == "Archived ACL Statement":
                    evidence = json.loads(row[6])
                    acl_rows.append((row[4], row[5], evidence["rule_id"], evidence["kind"], evidence["action"],
                                     evidence["status"], evidence["owner_kind"]))
            acl = analysis.derived.acl_evidence
            checks["route_source_evidence_workbook"] = route_evidence_rows == analysis.derived.route_evidence
            checks["nat_source_evidence_workbook"] = nat_evidence_rows == analysis.derived.nat_evidence
            nat_rules = [rule for policy in analysis.config.nat_policies for collection in (
                policy.manual_rules_before_auto, policy.auto_rules, policy.manual_rules_after_auto,
                policy.unclassified_manual_rules) for rule in collection or ()]
            checks["nat_source_evidence_accounting"] = all(
                len(analysis.derived.nat_evidence.get(side, {})) == sum(
                    rule.source_plane == plane for rule in nat_rules)
                for side, plane in (("vms", "fmc-backup-vms"), ("lina", "fmc-backup-lina")))
            identity_evidence = analysis.config.device_identity_evidence
            expected_ownership = [
                row.model_dump(mode="python", exclude_unset=True)
                for row in identity_evidence.ownership_crosswalk
            ] if identity_evidence else []
            checks["device_ownership_workbook"] = ownership_rows == expected_ownership
            checks["vpn_cli_evidence_workbook"] = vpn_cli_rows == list(analysis.derived.archived_vpn_rows)
            revision_links = config.revision_link_evidence
            device_map = revision_links.maps.get("DEVICE_POLICY_MAP") if revision_links else None
            expected_pairs = Counter(
                (row.device_uuid, row.policy_uuid) for row in revision_links.links
                if row.device_uuid and row.policy_uuid
            ) if revision_links else Counter()
            observed_pairs = Counter()
            for row in ownership_rows:
                for candidate in row.get("revision_policy_candidates", ()):
                    observed_pairs[(row["device_uuid"], candidate["policy_uuid"])] += candidate["map_row_count"]
            checks["revision_device_policy_candidates"] = (
                observed_pairs == expected_pairs if device_map and device_map.candidate_encoding in {"network", "little"}
                else not observed_pairs)
            collection_rows = list(workbook["Collection Evidence"].iter_rows(min_row=4, values_only=True))
            checks["archive_collection_evidence"] = (len(collection_rows) >= 4
                and all(row[2] is False for row in collection_rows[:4]))
            result["nat_source_evidence"] = {
                plane: dict(Counter(row["status"] for row in entries.values()))
                for plane, entries in analysis.derived.nat_evidence.items()
            }
            result["route_source_evidence"] = {
                plane: dict(Counter(row["status"] for row in entries.values()))
                for plane, entries in analysis.derived.route_evidence.items()
            }
            checks["lina_system_workbook"] = system_rows == [
                (row["source_attributes"].get("source_line_number"), row["setting"], row["values"],
                 row["source_attributes"].get("statement_status"))
                for row in sections.get("system_settings", []) if row["source_plane"] == "fmc-backup-lina"]
            checks["policy_map_workbook"] = policy_map_rows == [
                row["policy_map_evidence"] for row in sections.get("system_settings", []) if "policy_map_evidence" in row]
            checks["acl_binding_workbook"] = binding_rows == [
                row["acl_binding_evidence"] for row in sections.get("system_settings", []) if "acl_binding_evidence" in row]
            checks["acl_unidentified_workbook"] = cli_counts["Archived ACL without ID"] == len(
                metadata.get("lina_acl_unidentified", ()))
            result["policy_map_counts"] = metadata.get("lina_policy_map_counts", {})
            result["policy_map_statement_kinds"] = dict(Counter(
                row["kind"] for row in metadata.get("lina_policy_map_rows", ())))
            result["acl_binding_counts"] = dict(Counter(row["status"] for row in analysis.derived.acl_bindings))
            result["lina_system_statement_counts"] = metadata.get("lina_system_statement_counts", {})
            checks["acl_workbook_lines"] = acl_rows == [
                (row["line"], row["line"], row["rule_id"], row["kind"], row["action"],
                 acl[row["rule_id"]]["status"], acl[row["rule_id"]]["owner_kind"])
                for row in metadata.get("lina_acl_rows", ())]
            counts_acl = metadata.get("lina_acl_counts", {})
            result["acl"] = {**counts_acl, "observed_ids": sum(bool(item["lines"]) for item in acl.values()),
                             "distinct_names": len({row["acl_ordinal"] for key in ("lina_acl_rows", "lina_acl_unidentified")
                                                    for row in metadata.get(key, ())}),
                             "statuses": dict(Counter(item["status"] for item in acl.values())),
                             "owner_candidates": dict(Counter(item["owner_kind"] for item in acl.values()
                                                              if item["lines"] and item["owner_kind"]))}
            checks["acl_accounting"] = (
                cli_counts["Archived ACL Statement"] == sum(len(item["lines"]) for item in acl.values())
                == counts_acl.get("candidates", 0) - sum(counts_acl.get(k, 0) for k in ("unsupported", "without_rule_id", "excluded", "truncated")))
            checks["acl_preview"] = all(
                row.get("acl_evidence") == acl.get(row.get("native_rule_id")) for row in sections["policies"])
            acl_workbook = []
            if "Access Control Rule Evidence" in workbook.sheetnames:
                rows = workbook["Access Control Rule Evidence"].iter_rows(min_row=3, values_only=True)
                header = next(rows)
                if "ACL Evidence" in header:
                    index = header.index("ACL Evidence")
                    acl_workbook = [json.loads(row[index]) for row in rows if row[index]]
            checks["acl_selector_workbook"] = acl_workbook == [
                json.loads(json.dumps(row["acl_evidence"], default=str))
                for row in sections["policies"] if row.get("acl_evidence")]
            selector_evidence = [row["vms_selector_evidence"] for row in acl.values()
                                 if "vms_selector_evidence" in row]
            result["acl_selector_evidence"] = {
                "statuses": dict(Counter(row["status"] for row in selector_evidence)),
                "field_states": dict(Counter(
                    field["deployment_state"] + "/" + field["vms_state"]
                    for row in selector_evidence for field in row.get("fields", {}).values())),
            }
            checks["acl_selector_evidence"] = all(
                row.get("effective_conditions_verified") is False
                for row in selector_evidence if row["status"] == "ID_CANDIDATE")
            checks["vpn_topology_parity"] = (
                native_counts["s2s_vpn_topologies"] == len(config.s2s_vpn_topologies)
                and native_counts["s2s_vpn_endpoints"] == len(config.s2s_vpn_endpoints)
                and len(preview["sections"].get("vpn_tunnels", []))
                == len(config.s2s_vpn_topologies) + sum(
                    not ep.source_attributes.get("parent_topology_id") for ep in config.s2s_vpn_endpoints)
                and sum(len(row.get("endpoints", [])) for row in preview["sections"].get("vpn_tunnels", []))
                == sum(bool(ep.source_attributes.get("parent_topology_id")) for ep in config.s2s_vpn_endpoints))
            checks["backup_section_parity"] = (
                preview_ids <= inspection_ids
                and native_count == len(config.native_resources)
                and sum(len(preview["sections"].get(key, [])) for key in RESOURCE_SECTIONS)
                    + sum(item.source_attributes.get("resource_type") == "VMSInterface"
                          for item in config.native_resources)
                    + sum(item.source_attributes.get("resource_type") in {"VMSAccessControlRule", "UnassignedFirewallRule"}
                          for item in config.native_resources)
                    - sum(1 for collection in (config.s2s_ike_settings, config.s2s_ipsec_settings,
                                               config.ra_vpn_ipsec_settings)
                          for item in collection if item.source_plane == "fmc-backup-vms")
                    == native_count
                and cli_counts["Archived VPN Statement"] == len(preview["sections"].get("archived_vpn_evidence", []))
                and cli_counts["Archived Interface Reconciliation"]
                    + sum(item.source_attributes.get("resource_type") == "VMSInterface"
                          for item in config.native_resources)
                    == len(preview["sections"].get("archived_interface_evidence", []))
                and cli_counts["Management Setting"] + native_counts["management_settings"] == len(preview["sections"].get("system_settings", [])))
            vms_access = [item for item in config.native_resources
                          if item.source_attributes.get("resource_type") == "VMSAccessControlRule"]
            unassigned = [item for item in config.native_resources
                          if item.source_attributes.get("resource_type") == "UnassignedFirewallRule"]
            checks["unassigned_rule_evidence"] = (
                [(row["rule_id"], row["details"]) for row in sections.get("archived_acl_evidence", [])
                 if row.get("status") == "UNASSIGNED"] == [(item.source_id, item.raw_extra) for item in unassigned]
                and all(item.raw_extra["rule"].get("policy_id") is None
                        and item.raw_extra["rule"].get("position") is None for item in unassigned))
            checks["vms_access_evidence_parity"] = (
                [row["rule_id"] for row in sections.get("archived_acl_evidence", [])
                 if row.get("status") == "VMS EVIDENCE"] == [item.source_id for item in vms_access]
                and len(vms_access) == metadata.get("vms_configuration", {}).get("UnifiedNGFWRule", 0)
                    + metadata.get("vms_configuration", {}).get("UnifiedNGFWDefaultAction", 0)
                and sum(row.get("Collection") == "native_resources"
                        and "VMSAccessControlRule" in str(row.get("Source Attributes", ""))
                        for row in sheet_records("Native Sources")) == len(vms_access))
            checks["vms_configuration_accounting"] = (
                metadata.get("vms_configuration", {}).get("ManualNat64Rule", 0)
                == sum(len(policy.unclassified_manual_rules or []) for policy in config.nat_policies
                       if policy.source_plane == "fmc-backup-vms")
                and metadata.get("vms_configuration", {}).get("PixF1InterfaceTable", 0)
                == sum(item.source_attributes.get("resource_type") == "VMSInterface"
                       for item in config.native_resources))
            checks["vms_route_evidence_parity"] = vms_route_workbook == [
                (route.source_id, route.source_attributes["native_route_bindings"])
                for route in config.routes if route.source_plane == "fmc-backup-vms"]
            checks["native_policy_settings_workbook"] = [
                json.loads(row["Native Policy Settings"]) for row in sheet_records("Access Control Policies")
                if row.get("Native Policy Settings")
            ] == [policy.raw_extra["native_policy_settings"] for policy in config.access_control_policies
                  if "native_policy_settings" in policy.raw_extra]
            checks["application_catalog_workbook"] = [
                (row["ID"], json.loads(row["Source Attributes"]))
                for row in sheet_records("Native Sources") if row["Collection"] == "applications"
            ] == [(item.source_id, item.source_attributes) for item in config.applications]
            checks["auxiliary_device_evidence_workbook"] = [
                json.loads(row["Raw Source"]) for row in sheet_records("Native Sources")
                if row["Collection"] == "auxiliary_device_evidence"
            ] == ([metadata["auxiliary_device_evidence"]] if metadata.get("auxiliary_device_evidence") else [])
            result["workbook_rows"] = {name: {"expected": count, "actual": actual.get(name)}
                                       for name, count in expected.items()}
        finally:
            workbook.close()
        result["seconds"]["excel_readback"] = round(perf_counter() - t, 3)
    checks["preview_model_parity"] = all(counts[key] == count for key, count in {
        "addresses": expected["Addresses"] - sum(r["object_kind"] == "Address" for r in generated),
        "address_groups": expected["Address Groups"] - sum(r["object_kind"] == "Group" for r in generated),
        "services": len(sections["services"]), "service_groups": len(sections["service_groups"]),
        "interfaces": expected["Interfaces"], "routes": expected["Routes"],
        "policies": expected["Access Control Rules"], "nat": expected["NAT Rules"],
    }.items())
    checks["reference_preview_parity"] = (
        len(preview["sections"]["unresolved_references"]) == expected["Unresolved References"])
    checks["partial_collection"] = config.collection_metadata.status == "PARTIAL"
    checks["archived_state"] = metadata.get("configuration_state") == "ARCHIVED_UNVERIFIED"
    checks["no_complete_semantic_claim"] = all(value not in {"present", "known-empty"}
                                                for value in analysis.derived.source_plane_completeness.values())
    result["preview_counts"] = counts
    deployment_accounting = config.deployment_accounting.root
    record_accounting = config.record_accounting.root
    result["deployment_accounting"] = {
        name: table.model_dump(mode="python", exclude_unset=True)
        for name, table in deployment_accounting.items()
    }
    result["record_accounting"] = {
        name: entry.model_dump(mode="python", exclude_unset=True)
        for name, entry in record_accounting.items()
    }
    checks["record_accounting_reconciled"] = all(
        entry.discovered == entry.mapped + entry.rejected + entry.unsupported
        for entry in record_accounting.values()
    )
    checks["discovered_source_parity"] = sum(
        entry.discovered for entry in record_accounting.values()
    ) == sum(table.rows for table in deployment_accounting.values())
    result["reference_accounting"] = reference_accounting(analysis.derived)
    result["temporary_disk"] = {**metadata.get("temporary_disk", {}), "workbook_bytes": result["workbook_bytes"]}
    result["mapping_issue_counts"] = metadata.get("mapping_issues", {})
    result["lina_object_counts"] = metadata.get("lina_object_evidence", {})
    revision_links = config.revision_link_evidence
    result["link_accounting"] = {
        table: {"status": info.status, "rows": info.rows,
                "matched_edges": info.matched_edge_count or 0, "encoding": info.encoding}
        for table, info in (revision_links.maps.items() if revision_links else ())
    }
    result["auxiliary_accounting"] = metadata["auxiliary_accounting"]
    checks["auxiliary_rows"] = all(
        info["rows"] == sum(info.get(key, 0) for key in ("partial", "inventory_only", "unsupported", "separate_projection"))
        for info in metadata["auxiliary_accounting"].values())
    checks["application_catalog_source_rows"] = (
        metadata["auxiliary_accounting"].get("ApplicationDetectors", {}).get("separate_projection", 0)
        == catalog_counts.get("source_records", 0))
    device_map = revision_links.maps.get("DEVICE_POLICY_MAP") if revision_links else None
    if device_map and "valid_rows" in device_map.model_fields_set:
        device_map_payload = device_map.model_dump(mode="python", exclude_unset=True)
        result["device_policy_evidence"] = device_map_payload
        checks["device_policy_accounting"] = (
            device_map.valid_rows + device_map.unsupported_rows == device_map.rows
            and device_map.matched_edge_count <= device_map.explicit_pairs
            <= device_map.policy_candidates <= device_map.device_matches <= device_map.valid_rows)
    result["inspection_and_vpn"] = {
        "overrides": metadata.get("intrusion_override_counts", {}),
        "variables": sum(len(x.raw_extra.get("variables", [])) for x in config.variable_sets),
        "dns_rules": sum(len(x.rules or ()) for x in config.dns_policies),
        "dns_list_references": sum(len(y.lists_feeds or ()) for x in config.dns_policies for y in x.rules or ()),
        "inline_app_filters": sum(len(rule.inline_application_filters or ()) for policy in config.access_control_policies
                                  for rule in policy.rules or ()),
        "topologies": len(config.s2s_vpn_topologies), "endpoints": len(config.s2s_vpn_endpoints),
        "pool_links": sum(len(x.address_pools or ()) for x in config.ra_vpn_connection_profiles),
        "protected_networks": sum(p.get("type") == "ProtectedNetwork" for ep in config.s2s_vpn_endpoints
                                  for p in ep.raw_extra.get("policies", [])),
        "vpn_acl_entries": sum(entry.get("kind") == "vpn-acl" for entry in analysis.derived.archived_vpn_rows),
    }
    result["vms_configuration"] = metadata.get("vms_configuration", {})
    result["application_catalog"] = catalog_evidence
    result["native_policy_evidence"] = {
        "policies": sum("native_policy_settings" in p.raw_extra for p in config.access_control_policies),
        "rules_with_settings": sum("native_rule_settings" in r.raw_extra for p in config.access_control_policies
                                   for r in p.rules or ()),
        "si_pseudo_rules": sum(p.raw_extra.get("pseudo_rules", {}).get("observed_count", 0)
                               for p in config.security_intelligence_policies),
    }
    result["lina_selection"] = metadata.get("lina_evidence", {}).get("selection", "UNAVAILABLE")
    result["lina_nat_counts"] = metadata.get("lina_nat_evidence", {})
    result["lina_system_counts"] = {
        key: metadata.get("lina_system_evidence", {}).get(key)
        for key in ("management_statement_count", "vpn_statement_count", "evidence_limit_reached")
    }
    result["lina_routing_accounting"] = metadata.get("lina_routing_accounting", {})
    result["capability_coverage"] = config.source_coverage.model_dump(mode="python", exclude_unset=True)
    result["validation_counts"] = dict(Counter(item.severity for item in analysis.validation.issues))
    fields = [row.model_dump(mode="python", exclude_unset=True) for row in config.field_accounting]
    shapes = config.field_shapes.root
    result["field_outcomes"] = fields
    masked_counts = Counter()
    for row in fields:
        if row["name"].endswith(".other"):
            masked_counts[row["name"]] += row["count"]
    checks["masked_field_counts"] = all(
        sum(shapes.get(name, {}).values()) == count for name, count in masked_counts.items())
    result["field_shapes"] = shapes
    checks["backup_family_evidence"] = all(
        analysis.derived.source_plane_completeness[key] == ("partial" if items else "unknown")
        for key, items in (("dns", config.dns_policies), ("intrusion", config.intrusion_policies),
                           ("s2s_vpn", config.s2s_vpn_topologies), ("ra_vpn", config.ra_vpn_policies)))
    result["semantic_coverage"] = analysis.derived.source_plane_completeness
    result["memory"]["after_export"] = _memory()
    result["seconds"]["total"] = round(perf_counter() - started, 3)
    result["status"] = "STRUCTURAL_CHECK_PASSED" if all(checks.values()) else "CHECK_FAILED"
    return result
