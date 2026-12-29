from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
import json
from pathlib import Path
from typing import Any, get_args

from openpyxl.cell import WriteOnlyCell

from fwmigrate.analysis.traffic.checkpoint_route_lookup import configured_route_prefix
from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.source_reporting.cell_values import has_reported_value
from fwmigrate.source_reporting.excel_topology import topology_rows
from fwmigrate.source_reporting.excel_style import _LINK_FONT, append_report_row, excel_safe_value, finish_report_workbook, write_report_summary, write_compact_report_sheet
from fwmigrate.source_reporting.collection_excel import collection_summary, write_collection_evidence
from fwmigrate.source_reporting.engineer_excel import write_findings_summary
from ..validation.index import CheckPointValidationIndex
from ..extraction.source_inventory import is_unsupported_inventory_item, inventory_extraction_status
from .excel_schema import (
    DERIVED_REQUIRED_COLUMNS,
    DERIVED_SHEETS,
    REQUIRED_COLUMNS_BY_SHEET,
    SHEET_HEADERS,
    SHEET_ORDER,
    SOURCE_SHEETS,
)


_SOURCE_LABELS = {
    "name": "Name", "uid": "UID", "object_type": "Object Type", "domain": "Domain",
    "domain_uid": "Domain UID", "source_plane": "Source Plane", "command": "Source Command",
    "package": "Package", "package_uid": "Package UID", "layer": "Layer", "layer_uid": "Layer UID",
    "order": "Source Order", "enabled": "Enabled", "comments": "Comments", "tags": "Tags",
    "nat_settings": "Automatic NAT Settings", "ipv4_address": "IPv4 Address", "ipv6_address": "IPv6 Address",
    "network": "Network", "subnet4": "IPv4 Subnet", "mask_length4": "IPv4 Mask Length",
    "subnet6": "IPv6 Subnet", "mask_length6": "IPv6 Mask Length",
    "ipv4_address_first": "IPv4 Range Start", "ipv4_address_last": "IPv4 Range End",
    "ipv6_address_first": "IPv6 Range Start", "ipv6_address_last": "IPv6 Range End",
    "original_source": "Original Source", "original_destination": "Original Destination",
    "original_service": "Original Service", "translated_source": "Translated Source",
    "translated_destination": "Translated Destination", "translated_service": "Translated Service",
    "method": "Translation Method", "hide_behind": "Hide Behind", "rule_number": "Rule Number",
    "source": "Source", "destination": "Destination", "service": "Service", "action": "Action",
    "inline_layer": "Inline Layer", "install_on": "Install On", "explicit_fields": "Source Explicit Fields",
    "raw_extra": "Additional Settings",
}
_HIDDEN_TECHNICAL_COLUMNS = frozenset({
    "raw_extra",
    "explicit_fields",
    "Source Explicit Fields",
    "Additional Settings",
    "Domain UID",
    "UID",
    "Package UID",
    "Layer UID",
    "Parent Layer Uid",
    "Parent Rule Uid",
    "Gateway Uid",
    "Section Uids",
})
_REF_DICT_KEYS = frozenset({
    "uid",
    "name",
    "object_type",
    "type",
    "domain",
    "domain_uid",
    "reference",
    "resolved_uid",
    "resolved_name",
    "status",
    "resolution_status",
    "backup-layer-order",
    "backup-ordering",
    "backup-layer-link-status",
})
_SOURCE_PREFERRED = {
    "Static Routes": ("name", "routing_instance", "address_family", "configured_prefix", "default", "enabled", "next_hops"),
    "Gaia Interfaces": ("name", "routing_instance", "state", "ipv4_address", "mask_length", "mtu", "bond_members", "bond_mode"),
    "Hosts": ("name", "domain", "object_type", "ipv4_address", "ipv6_address", "comments", "nat_settings", "domain_uid", "uid"),
    "Networks": ("name", "domain", "object_type", "subnet4", "mask_length4", "subnet6", "mask_length6", "comments", "nat_settings", "domain_uid", "uid"),
    "Access Rules": ("name", "domain", "package", "layer", "order", "rule_number", "enabled", "source", "destination", "service", "services_and_applications", "content", "content_negate", "action", "inline_layer", "install_on", "backup_captive_portal_enabled", "domain_uid", "uid", "package_uid", "layer_uid"),
    "NAT Rules": ("name", "domain", "package", "layer", "order", "rule_number", "enabled", "original_source", "original_destination", "original_service", "translated_source", "translated_destination", "translated_service", "method", "hide_behind", "install_on", "domain_uid", "uid", "package_uid", "layer_uid"),
    "HTTPS Inspection Rules": ("name", "domain", "layer", "section_path", "rule_number", "enabled", "source", "destination", "service", "site_categories", "action", "blades", "track", "install_on", "uid"),
    "Implied Rules": ("name", "domain", "layer", "section_path", "position_code", "enabled", "source", "destination", "service", "action", "track", "install_on", "uid"),
    "Mobile Access Rules": ("name", "domain", "layer", "section_path", "policy_kind", "rule_type", "condition", "enabled", "mobile_profile", "applications", "user_groups", "install_on", "uid"),
}


def _source_label(key: str) -> str:
    return _SOURCE_LABELS.get(key, key.replace("_", " ").title())


def _excel_safe(value: Any) -> Any:
    value = _plain_value(value)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return excel_safe_value(value)


def _domain_name_map(result: Any) -> dict[str, str]:
    return {
        domain.uid: domain.name
        for domain in getattr(result.config, "domains", ())
        if getattr(domain, "uid", None) and getattr(domain, "name", None)
    }


def _display_domain(value: str | None, domain_names: dict[str, str]) -> str | None:
    if not value:
        return value
    return domain_names.get(value, value)


def _is_reference_dict(value: dict[Any, Any]) -> bool:
    if not value:
        return False
    keys = {str(k) for k in value}
    if not keys.issubset(_REF_DICT_KEYS):
        return False
    return bool(value.get("name") or value.get("uid") or value.get("reference") or value.get("resolved_uid"))


def _reference_label(value: Any) -> Any:
    if isinstance(value, dict) and _is_reference_dict(value):
        return value.get("resolved_name") or value.get("name") or value.get("uid") or value.get("reference") or value.get("resolved_uid")
    return value


def _plain_value(value: Any) -> Any:
    if isinstance(value, Enum): return value.value
    if hasattr(value, "model_dump"): value = value.model_dump(mode="python", by_alias=False)
    elif is_dataclass(value): value = asdict(value)
    if isinstance(value, dict):
        if _is_reference_dict(value):
            return _reference_label(value)
        return sanitize_source_attributes({str(k): _plain_value(v) for k, v in value.items()})
    if isinstance(value, (tuple, list, set)): return ", ".join(str(_plain_value(v)) for v in value)
    return value


def _additional_settings(item: Any) -> str:
    known = set(type(item).model_fields)
    values = sanitize_source_attributes(getattr(item, "raw_extra", {}) or {})
    return "; ".join(f"{key} = {json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, (dict, list)) else value}"
                      for key, value in sorted(values.items())
                      if has_reported_value(value) and (key not in known or value != getattr(item, key, None)))


def _source_headers(result: Any, field: str) -> tuple[str, ...]:
    from ..model.source import CheckPointConfig
    annotation = CheckPointConfig.model_fields[field].annotation
    item_type = next((arg for nested in get_args(annotation) for arg in get_args(nested)
                      if isinstance(arg, type) and hasattr(arg, "model_fields")), None)
    item_type = item_type or next((arg for arg in get_args(annotation)
                                   if isinstance(arg, type) and hasattr(arg, "model_fields")), None)
    fields = tuple(item_type.model_fields) if item_type else ()
    sheet = next((name for name, model_field in SOURCE_SHEETS.items() if model_field == field), "")
    preferred = _SOURCE_PREFERRED.get(sheet, ())
    ordered = (*preferred, *(key for key in fields if key not in preferred))
    labels = tuple(_source_label(key) for key in ordered)
    visible_front = ("Name", "Domain", "Package", "Layer", "Object Type", "Source Order")
    technical_tail = ("Source Plane", "Source Command", "Domain UID", "UID", "Package UID", "Layer UID",
                      "Parent Layer Uid", "Parent Rule Uid", "Gateway Uid", "Section Uids",
                      "Source Explicit Fields", "Additional Settings")
    combined = tuple(dict.fromkeys((
        *visible_front,
        *labels,
        "Analysis Status",
        "Review Reasons",
        *technical_tail,
    )))
    ordered_front = [h for h in combined if h not in _HIDDEN_TECHNICAL_COLUMNS]
    ordered_hidden = [h for h in combined if h in _HIDDEN_TECHNICAL_COLUMNS]
    return (*ordered_front, *ordered_hidden)


def _source_rows(items: Any, headers: tuple[str, ...], validation: CheckPointValidationIndex, sheet_name: str):
    for item in items:
        issues = (*validation.issues_for_uid(item.uid or ""), *validation.issues_for_object(type(item).__name__, item.name or ""))
        values = item.model_dump(mode="python", by_alias=False)
        if sheet_name == "Static Routes":
            values["configured_prefix"] = configured_route_prefix(item)
        if item.raw_extra.get("backup-ordering"):
            values["order"] = None
        row = {"Domain": item.domain or item.domain_uid, "UID": item.uid, "Object Type": item.object_type or type(item).__name__,
               "Source Plane": item.source_plane, "Source Command": item.command, "Package": item.package, "Layer": item.layer,
               "Source Explicit Fields": item.explicit_fields, "Additional Settings": _additional_settings(item)}
        row.update({_source_label(key): value for key, value in values.items() if key != "raw_extra"})
        row.update({"Domain": item.domain or item.domain_uid, "Domain UID": item.domain_uid,
                    "UID": item.uid, "Object Type": item.object_type or type(item).__name__})
        row["Analysis Status"] = "Review Required" if issues else "EXTRACTED"
        row["Review Reasons"] = "; ".join(issue.message for issue in issues)
        yield tuple(row.get(header) for header in headers)


def _issue_target_sheet(issue: Any, object_sheets: dict[str, str]) -> str:
    if issue.object_type and issue.object_type in object_sheets:
        return object_sheets[issue.object_type]
    if issue.category == "collection" or issue.code in {"collection_coverage_unknown", "collection_incomplete"} or issue.field == "collection":
        return "Collection Coverage"
    if issue.category == "scope":
        return "Scope"
    if issue.category == "reference":
        return "Unresolved References"
    if issue.category == "unsupported":
        return "Unsupported Source"
    return ""


def _issue_rows(result: Any, sheet: Any = None):
    names = {type(item).__name__: sheet_name for sheet_name, field in SOURCE_SHEETS.items()
             for item in getattr(result.config, field)}
    valid_sheets = set(sheet.parent.sheetnames) if sheet is not None else set()
    rows = []
    for i in result.validation.issues:
        target = _issue_target_sheet(i, names)
        values = [
            _excel_safe(value) for value in (
                i.severity, i.category, i.object_name, i.scope or i.domain, i.message, i.code,
                i.domain, i.object_type, i.object_uid, i.field, i.command, i.reference, target,
            )
        ]
        if sheet is not None and target and target in valid_sheets:
            link = WriteOnlyCell(sheet, target)
            escaped = target.replace("'", "''")
            link.hyperlink = f"#'{escaped}'!A1"
            link.font = _LINK_FONT
            values[-1] = link
        rows.append(tuple(values))
    return rows


def _unsupported_inventory(result: Any):
    return tuple(
        item for item in result.source_inventory
        if is_unsupported_inventory_item(item)
    )


def _derived_completeness_rows(result: Any):
    return [
        ("NAT Migration Views", result.derived.nat_completeness.complete, result.derived.nat_completeness.unknown, result.derived.nat_completeness.incomplete_commands),
        ("Policy Traversal", result.derived.policy_completeness.complete, result.derived.policy_completeness.unknown, result.derived.policy_completeness.incomplete_commands),
        ("Interfaces", result.derived.interface_completeness.complete, result.derived.interface_completeness.unknown, result.derived.interface_completeness.incomplete_commands),
        ("VPN Community Inspector", result.derived.vpn_completeness.complete, result.derived.vpn_completeness.unknown, result.derived.vpn_completeness.incomplete_commands),
    ]


def _derived_rows(result: Any, sheet: str):
    domain_names = _domain_name_map(result)
    if sheet == "NAT Migration Views":
        backup_rules = {(r.uid, r.domain_uid or r.domain): r for r in result.config.nat_rules
                        if r.raw_extra.get("backup-ordering")}

        def source_order(view):
            rule = backup_rules.get((view.source_uid, view.domain))
            return (rule.rule_number, None) if rule else (view.rule_order, view.effective_precedence)

        return [(v.source_kind, v.owner_name or v.source_name, v.translation_method,
                 v.original_source, v.original_destination, v.translated_source,
                 "; ".join(i.message for i in v.issues), _display_domain(v.domain, domain_names), v.package_name, source_order(v)[0], v.enabled,
                 v.original_service, v.translated_destination,
                 v.translated_service, v.install_on, v.reconciled_owner_uid,
                 v.reconciled_rule_uids, source_order(v)[1], v.ordering_evidence,
                 v.stored_position) for v in result.derived.nat.views]
    if sheet == "Policy Traversal":
        return [(e.package_name, e.layer_name, e.section_name, e.rule_name,
                 e.source_rule.rule_number if e.source_rule.raw_extra.get("backup-ordering") else e.rule_order,
                 e.traversal_position,
                 e.parent_rule_uid, e.inline_depth, "; ".join(i.message for i in e.issues),
                 _display_domain(e.domain, domain_names), e.rule_uid, e.source_rule.enabled, e.source_rule.vpn,
                 e.source_rule.track, e.source_rule.time,
                 e.source_rule.install_on, e.source_rule.source_negate,
                 e.source_rule.destination_negate, e.source_rule.service_negate,
                 e.source_rule.content_negate,
                 "source sequence" if e.ordering_verified else "unverified backup row sequence",
                 e.source_rule.raw_extra.get("backup-position")) for e in result.derived.policy_traversal.entries]
    if sheet == "Interfaces":
        from ..relationships.interface_topology_projection import build_checkpoint_topology_rows
        from ..web_report.shared import build_domain_names, display_scope

        domain_names = build_domain_names(result.config)
        records = build_checkpoint_topology_rows([
            {"name": v.interface_name, "device_uid": v.device_uid,
             "device": v.device_name or getattr(v.gaia_source, "gateway", None),
             "gateway_uid": getattr(v.gaia_source, "gateway_uid", None),
             "cluster_member": getattr(v.gaia_source, "cluster_member", None),
             "scope": display_scope(getattr(v.management_source or v.gaia_source, "domain", None),
                                    getattr(v.management_source or v.gaia_source, "domain_uid", None), domain_names),
             "parent": getattr(v.gaia_source, "parent_interface", None),
             "aggregate_members": getattr(v.gaia_source, "bond_members", None),
             "kind": ("bond" if getattr(v.gaia_source, "bond_members", None)
                      else "vlan" if getattr(v.gaia_source, "vlan_id", None) is not None
                      else getattr(v.management_source, "interface_type", None)),
             "_view": v}
            for v in result.derived.interface_views.views
        ])

        def project(row):
            v = row.get("_view")
            if v is None:
                return (
                    row.get("device"), row.get("device_kind"), row.get("display_name") or row.get("name"),
                    None, None, False, False,
                    "; ".join(row.get("topology_issues") or ()),
                    None, None, None, None, None, None, None, None, None, None,
                    None, None, None, None, None, None, None, None, None, None,
                    None, None, None, None, None, None, None, None, None, None,
                )
            return (v.device_name, v.device_kind, v.interface_name, v.resolved_zone_name, v.zone_assignment_source,
                 v.management_source_present, v.gaia_source_present, "; ".join(i.message for i in v.issues),
                 v.explicit_ipv4, v.explicit_ipv6, getattr(v.gaia_source, "state", None),
                 getattr(v.gaia_source, "parent_interface", None), getattr(v.gaia_source, "vlan_id", None),
                 getattr(v.gaia_source, "bond_members", None),
                 getattr(v.gaia_source, "bond_mode", None),
                 getattr(v.management_source, "anti_spoofing", None),
                 getattr(v.gaia_source, "routing_instance", None),
                 getattr(v.gaia_source, "ipv6_mask_length", None),
                 getattr(v.gaia_source, "link_speed", None), getattr(v.gaia_source, "speed", None),
                 getattr(v.gaia_source, "duplex", None), getattr(v.gaia_source, "auto_negotiation", None),
                 getattr(v.gaia_source, "mtu", None), getattr(v.gaia_source, "label", None),
                 getattr(v.gaia_source, "depend_on", None), getattr(v.gaia_source, "monitor_mode", None),
                 getattr(v.gaia_source, "original_macaddr", None), getattr(v.gaia_source, "bond_group", None),
                 getattr(v.gaia_source, "bond_member_of", None), getattr(v.gaia_source, "bond_ports", None),
                 getattr(v.gaia_source, "bond_lacp_rate", None),
                 getattr(v.gaia_source, "bond_xmit_hash_policy", None),
                 getattr(v.gaia_source, "bond_mii_interval", None), getattr(v.gaia_source, "bond_up_delay", None),
                 getattr(v.gaia_source, "bond_down_delay", None), getattr(v.gaia_source, "bond_primary", None),
                 getattr(v.gaia_source, "duplicity", None),
                 getattr(v.management_source, "backup_native_interface_evidence", None),
                 getattr(v.management_source, "backup_normalized_interface_evidence", None))

        return topology_rows(
            records, project, identity=lambda row: row.get("topology_id"),
            parent=lambda row: row.get("topology_parent_id"), kind=lambda row: row.get("kind"),
            issues=lambda row: row["_view"].issues if row.get("_view") is not None else row.get("topology_issues") or (),
        )
    if sheet == "VPN Community Inspector":
        return [(v.community_name, v.community_type, v.member_gateways, v.member_clusters,
                 v.member_interoperable_devices, v.center_members, v.satellite_members,
                 v.vpn_domains, v.vtis, v.route_based, "; ".join(i.message for i in v.issues)) for v in result.derived.vpn_views.views]
    return [(getattr(i.source, "name", None) or getattr(i.source, "uid", None), i.source_field, i.reference, i.status, i.message)
            for i in result.derived.broken_references]


def export_checkpoint_excel(
    result: Any, output: Any, *, profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    source_name: str | None = None, collection_status: str | None = None,
    collection_parts: Any = (), collection_warnings: Any = (),
) -> Any:
    profile = ExcelExportProfile(profile)
    with report_workbook(new_report_workbook(write_only=True)) as workbook:
        validation = CheckPointValidationIndex(result.validation.issues)
        for name in SHEET_ORDER:
            if profile is ExcelExportProfile.FAST and name == "Source Inventory":
                continue
            if name not in SOURCE_SHEETS and name not in DERIVED_SHEETS:
                sheet = workbook.create_sheet(name)
            if name == "Summary":
                continue
            if name in SOURCE_SHEETS:
                field = SOURCE_SHEETS[name]
                headers = _source_headers(result, field)
                required = REQUIRED_COLUMNS_BY_SHEET.get(name, ("Name", "Analysis Status"))
                write_compact_report_sheet(workbook, name, headers,
                    _source_rows(getattr(result.config, field), headers, validation, name),
                    required=required, format_value=_excel_safe, hidden=_HIDDEN_TECHNICAL_COLUMNS)
            elif name == "Derived Coverage":
                append_report_row(sheet, SHEET_HEADERS[name])
                for row in _derived_completeness_rows(result):
                    append_report_row(sheet, tuple(_excel_safe(v) for v in row))
            elif name in DERIVED_SHEETS:
                write_compact_report_sheet(workbook, name, SHEET_HEADERS[name], _derived_rows(result, name),
                    required=DERIVED_REQUIRED_COLUMNS,
                    format_value=_excel_safe, fixed=name == "Unresolved References", keep_empty=name == "Unresolved References")
            elif name == "Collection Coverage":
                append_report_row(sheet, SHEET_HEADERS[name])
                for i in result.collection: append_report_row(sheet, tuple(_excel_safe(v) for v in (i.command, i.source_plane, i.domain, i.package, i.layer, i.status, i.complete, i.error)))
            elif name == "Scope":
                append_report_row(sheet, SHEET_HEADERS[name])
                scope = getattr(result.scope, "model_dump", lambda: vars(result.scope))()
                for key, value in scope.items(): append_report_row(sheet, (_excel_safe(key), _excel_safe(value)))
            elif name == "Config Findings":
                continue
            elif name == "Source Inventory":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in result.source_inventory:
                    d = item.model_dump(mode="python", by_alias=False)
                    append_report_row(sheet, tuple(_excel_safe(v) for v in (d.get("source_plane"), d.get("domain"), d.get("domain_uid"), d.get("command"), d.get("object_type"), d.get("uid"), d.get("name"), d.get("package"), d.get("layer"), d.get("gateway"), d.get("order"), d.get("explicit_fields"), d.get("values"), _additional_settings(item), inventory_extraction_status(item))))
            elif name == "Unsupported Source":
                append_report_row(sheet, SHEET_HEADERS[name])
                groups = {}
                for item in _unsupported_inventory(result):
                    key = (item.command, item.domain, "UNSUPPORTED_SOURCE", item.object_type or "Unmodeled source object")
                    groups[key] = groups.get(key, 0) + 1
                for item in result.collection:
                    if not item.complete or str(item.status).lower().endswith("unsupported"):
                        key = (item.command, item.source_plane, str(item.status), item.error)
                        groups[key] = groups.get(key, 0) + 1
                for (command, scope, status, reason), count in groups.items(): append_report_row(sheet, tuple(_excel_safe(v) for v in (command, scope, count, reason or status, command)))
            else: append_report_row(sheet, SHEET_HEADERS[name])
        write_collection_evidence(workbook, collection_status, collection_parts or (), collection_warnings or ())
        review_sheet = workbook["Config Findings"]
        append_report_row(review_sheet, SHEET_HEADERS["Config Findings"])
        for row in _issue_rows(result, review_sheet):
            append_report_row(review_sheet, row)
        write_findings_summary(workbook, ((issue.severity, issue.category, issue.scope or issue.domain, issue.message) for issue in result.validation.issues))
        write_report_summary(
            workbook["Summary"], title="Check Point Configuration Report", profile=profile.value.upper(), engineer_layout=True,
            metadata=(("Management Server", result.source_metadata.management_server),
                      ("Serial Number", getattr(result.source_metadata, "serial_number", None)),
                      ("API Version", result.source_metadata.api_version),
                      ("Domain", result.scope.selected_domain), ("Package", result.scope.selected_package),
                      ("Access Layer", result.scope.selected_access_layer), ("Gateway", result.scope.selected_gateway),
                      ("Source File", source_name)),
            validation=(("Errors", len(result.validation.errors)), ("Warnings", len(result.validation.warnings)),
                        ("Unresolved References", len(result.derived.broken_references)),
                        ("Validation Findings", len(result.validation.issues))),
            inventory=((name, len(getattr(result.config, field)), name) for name, field in SOURCE_SHEETS.items()
                       if name in workbook.sheetnames),
            coverage=(*collection_summary(collection_status),
                      ("Source Objects", sum(len(getattr(result.config, f)) for f in SOURCE_SHEETS.values())),
                      ("Derived Views", sum(workbook[s]._report_row_count - 1 for s in DERIVED_SHEETS if s in workbook.sheetnames)),
                      ("Incomplete Collections", len(result.derived.collection_incomplete)),
                      ("Source Inventory Evidence", len(result.source_inventory)),
                      ("Unsupported Source Inventory", len(_unsupported_inventory(result))),
                      ("Scope Ambiguous", "Yes" if getattr(result.scope, "ambiguous", False) else "No"),
                      ("SD-WAN", "No direct R81.00 equivalent"),
                      ("Collector Version", result.source_metadata.collector_version),
                      ("Collection Timestamp", result.source_metadata.collection_timestamp),
                      ("Successful Collection Operations", result.source_metadata.successful_command_count),
                      ("Failed Collection Operations", result.source_metadata.failed_command_count),
                      ("Unsupported Collection Operations", result.source_metadata.unsupported_command_count),
                      ("Permission-Denied Collection Operations", result.source_metadata.permission_denied_count),
                      ("Export Limitations", "FAST omits Source Inventory; collection and derived coverage remain available." if profile is ExcelExportProfile.FAST else "FULL includes Source Inventory and all available collection and derived coverage.")),
        )
        if profile is ExcelExportProfile.FULL:
            from ..diagnostics import checkpoint_coverage_rows, checkpoint_inventory_rows
            from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage, write_diagnostic_inventory

            write_diagnostic_coverage(workbook, checkpoint_coverage_rows(result.source_inventory))
            write_diagnostic_inventory(workbook, checkpoint_inventory_rows(result.source_inventory))
        finish_report_workbook(workbook)
        if hasattr(output, "write"):
            save_report_workbook(workbook, output); return output
        path = Path(output); save_report_workbook(workbook, path); return path


__all__ = ["export_checkpoint_excel"]
