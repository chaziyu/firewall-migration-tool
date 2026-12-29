"""Juniper SRX Excel workbook orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fwmigrate.extraction.models import ExtractionStatus
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.source_reporting.excel_topology import topology_rows
from fwmigrate.source_reporting.excel_style import append_report_row, finish_report_workbook, write_report_summary, write_compact_report_sheet
from fwmigrate.source_reporting.collection_excel import collection_summary, write_collection_evidence
from fwmigrate.source_reporting.engineer_excel import write_findings_summary

from .excel_schema import SHEET_HEADERS, SHEET_ORDER, REQUIRED_COLUMNS_BY_SHEET


from .excel_rows import (
    _additional_settings,
    _context_scope,
    _coverage_row,
    _inheritance_rows,
    _native_source_rows,
    _unresolved_reference_row,
    _value,
)


def export_juniper_excel(
    result: Any,
    output: Any,
    *,
    profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    source_name: str | None = None,
    collection_status: str | None = None,
    collection_parts: Any = None,
    collection_warnings: Any = None,
) -> Any:
    profile = ExcelExportProfile(profile)
    with report_workbook(new_report_workbook(write_only=True)) as workbook:
        views = result.derived
        rows = {"Interfaces": views.interface_topology, "Zones": views.zone_memberships,
                "Routing Instances": views.routing_instances, "Address Books": views.address_books,
                "Applications": views.applications, "NAT": views.nat_rule_sets,
                "VPN": views.vpn_relationships,
                **_native_source_rows(result.config, views.inheritance_view),
                "DHCP Local Servers": tuple(item for item in views.dhcp if item["kind"] == "local-server"),
                "DHCP Relay Groups": tuple(item for item in views.dhcp if item["kind"] == "relay-group"),
                "Address Assignment Pools": tuple(item for item in views.dhcp if item["kind"] == "address-assignment-pool"),
                "Access Profiles": views.access_profiles, "Firewall Users": views.firewall_users,
                "APBR": views.apbr, "Remote Access": views.remote_access,
                "Policy Relationships": tuple(row for item in views.policy_relationships
                                               for group in item["zone_policy_sets"] for row in group["policies"])
                                      + tuple(row for item in views.policy_relationships for row in item["global_policies"]),
                "Policy Reference Relationships": tuple(edge for item in views.policy_relationships
                                                          for edge in item["edges"]),
                "NAT Usage": views.nat_usage, "NAT Pool Usage": views.nat_pool_usage, "VPN Relationships": views.vpn_graph,
                "Secure Connect": views.secure_connect_graph, "APBR Relationships": views.apbr_graph,
                "Inheritance": _inheritance_rows(views.inheritance_view),
                "Effective Objects": views.effective_objects,
                "Unresolved References": tuple(_unresolved_reference_row(item) for item in views.dependencies
                                               if item.result in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"})}
        inventory_by_path = {item.source_path: item for item in result.inventory_items}
        def additional_rows():
            for context in result.config.iter_contexts():
                yield from _additional_settings(context, _context_scope(context), (context.name,))
            yield from _additional_settings(result.config.model_dump(
                mode="json", exclude={"contexts", "configuration_groups", "field_provenance",
                                      "field_candidate_history", "non_effective_candidate_history",
                                      "activation_directives", "unsupported_commands"}), "root")
        rows["Additional Settings"] = additional_rows()
        for name in SHEET_ORDER:
            if profile is ExcelExportProfile.FAST and name in {"Source Inventory", "Extraction Coverage"}:
                continue
            if name in {"Summary", "Source Inventory", "Migration Review", "Config Findings", "Extraction Coverage", "Unsupported Source"}:
                sheet = workbook.create_sheet(name)
            if name == "Summary":
                continue
            if name == "Source Inventory":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in result.inventory_items:
                    if not item.commands:
                        append_report_row(sheet, (item.domain, item.source_path, item.source_context, None, None, None,
                                                  None, item.status.value, None, item.requires_manual_review))
                        continue
                    for command in item.commands:
                        append_report_row(sheet, (
                            item.domain, item.source_path, command.source_context or item.source_context,
                            command.line_number, command.operation, command.key, _value(command.values),
                            command.status.value if command.status else None, command.parser_handler,
                            command.requires_manual_review,
                        ))
                continue
            if name == "Migration Review":
                append_report_row(sheet, SHEET_HEADERS[name])
                validation_keys = {(item.code, item.context, item.source_path, item.object_name, item.field)
                                   for item in result.validation.issues}
                for item in result.review_required:
                    if (item.code, item.context, item.source_path, item.object_name, item.field) in validation_keys:
                        continue
                    append_report_row(sheet, (item.severity, item.code, item.category, item.message, item.context,
                                              item.source_path, item.object_name, item.field))
                continue
            if name == "Config Findings":
                append_report_row(sheet, SHEET_HEADERS[name])
                for issue in result.validation.issues:
                    append_report_row(sheet, (issue.severity, issue.category, issue.object_name, issue.context, issue.message,
                                  issue.code, issue.context_type, issue.source_path, issue.object_type,
                                  issue.field, issue.reference, issue.expected_type, issue.resolution_status,
                                  issue.candidate_target_paths))
                continue
            if name == "Extraction Coverage":
                append_report_row(sheet, SHEET_HEADERS[name])
                for section in result.source_sections:
                    append_report_row(sheet, _coverage_row(section, inventory_by_path))
                continue
            if name == "Unsupported Source":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in result.unsupported_items:
                    append_report_row(sheet, (item.source_context, item.source_path, item.source_name, item.reason, item.raw_capture))
                continue
            headers = SHEET_HEADERS[name]
            def projected():
                if name == "Interfaces":
                    yield from topology_rows(
                        rows[name], lambda item: tuple(item.get(header.lower().replace(" ", "_")) for header in headers),
                        identity=lambda item: item.get("topology_id"),
                        parent=lambda item: item.get("topology_parent_id"),
                        kind=lambda item: "logical-unit" if item.get("unit") is not None else item.get("interface_type"),
                    )
                    return
                for item in rows[name]:
                    if isinstance(item, tuple):
                        yield item
                        continue
                    if hasattr(item, "model_dump"):
                        item = item.model_dump(mode="python")
                    elif hasattr(item, "__dict__"):
                        item = item.__dict__
                    yield tuple(item.get(header.lower().replace(" ", "_")) for header in headers)
            write_compact_report_sheet(
                workbook, name, headers, projected(), required=REQUIRED_COLUMNS_BY_SHEET.get(name, ()), format_value=_value,
                fixed=name in {"Additional Settings", "Inheritance", "Effective Objects",
                               "Policy Relationships", "Policy Reference Relationships", "Unresolved References"},
            )
        coverage = []
        if collection_status is not None:
            parts = tuple(collection_parts or ())
            warnings = tuple(collection_warnings or ())
            write_collection_evidence(workbook, collection_status, parts, warnings)
            coverage.extend((*collection_summary(collection_status),
                             ("Incomplete Collection Parts", sum(
                                 not (part.get("complete") if isinstance(part, dict) else getattr(part, "complete", False))
                                 for part in parts))))
            if warnings:
                coverage.append(("Collection Warnings", " | ".join(sanitize_raw_text(str(item)) for item in warnings)))
        write_findings_summary(workbook, ((issue.severity, issue.category, issue.context, issue.message) for issue in result.validation.issues))
        write_report_summary(
            workbook["Summary"], title="Juniper SRX Configuration Report", profile=profile.value.upper(), engineer_layout=True,
            metadata=(("Hostname", result.config.hostname),
                      ("Serial Number", getattr(result.config, "serial_number", None)),
                      ("Firmware Version", result.config.version),
                      ("Timezone", result.config.time_zone),
                      ("DNS Servers", ", ".join(dict.fromkeys(server.server for server in result.config.name_servers if server.server)) or None),
                      ("NTP Servers", ", ".join(dict.fromkeys(server.address for server in result.config.ntp.servers if server.address)) or None),
                      ("Scopes", "\n".join(f"{context.context_type}: {context.name}"
                                           for context in result.config.iter_contexts()) or None),
                      ("Source File", source_name), ("Source Format", result.source_format)),
            validation=(("Errors", len(result.validation.errors)), ("Warnings", len(result.validation.warnings)),
                        ("Unresolved References", sum(item.result in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"}
                                                       for item in views.dependencies))),
            inventory=((name, workbook[name]._report_row_count - 1, name) for name in SHEET_ORDER
                       if name in workbook.sheetnames and name not in {
                           "Summary", "Migration Review", "Config Findings", "Source Inventory",
                           "Extraction Coverage", "Unsupported Source", "Unresolved References", "Additional Settings",
                       }),
            coverage=(*coverage, ("Contexts", len(result.config.contexts)),
                      ("Configuration Groups", len(result.config.configuration_groups)),
                      ("Source Sections", len(result.source_sections)),
                      *((label, sum(item.status == status for item in result.source_sections)) for label, status in (
                          ("Partial Sections", ExtractionStatus.PARTIAL),
                          ("Source Only Sections", ExtractionStatus.SOURCE_ONLY),
                          ("Unsupported Sections", ExtractionStatus.UNSUPPORTED),
                          ("Parse Errors", ExtractionStatus.PARSE_ERROR))),
                      ("Export Limitations", "FAST omits Source Inventory and Extraction Coverage. Use FULL for traceability."
                       if profile is ExcelExportProfile.FAST else "FULL includes Source Inventory and Extraction Coverage.")),
        )
        if profile is ExcelExportProfile.FULL:
            from fwmigrate.extraction.diagnostics import command_coverage_rows, inventory_diagnostic_rows
            from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage, write_diagnostic_inventory
            from ..web_report.shared import _project

            write_diagnostic_coverage(workbook, command_coverage_rows(result.inventory_items))
            write_diagnostic_inventory(workbook, inventory_diagnostic_rows(_project(item) for item in result.inventory_items))
        finish_report_workbook(workbook)
        if hasattr(output, "write"):
            save_report_workbook(workbook, output)
            return output
        path = Path(output)
        save_report_workbook(workbook, path)
        return path


__all__ = ["export_juniper_excel"]
