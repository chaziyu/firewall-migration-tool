from __future__ import annotations

from collections import Counter, defaultdict
from functools import cache
from typing import Any, Iterable

from pydantic import BaseModel

from .report_values import address_value, policy_nat_entries, policy_nat_review
from .address_semantics import classify_address
from ...source_reporting.address_presentation import address_object_id, project_address
from ...source_reporting.object_relationships import fortigate_address_references, fortigate_group_references
from .derived import DerivedViews
from .relationships.references import ReferenceKind, resolve_auth_schemes, resolve_internet_service_name, resolve_scoped_reference, resolve_sdwan_service_sla, resolve_dns_domain_filter_table, index_dns_domain_filter_tables, ReferenceIndex
from .relationships.managed_switch_topology import port_identity
from .model.source import FGConfig
from .validation.index import ValidationIssueIndex
from .validation.models import ValidationResult
from .security.extraction import (
    _FORTIOS_ENC_TOKEN_RE,
    _FORTIOS_ENC_VALUE_RE,
    _classify_source_key,
    _normalize_source_key,
    sanitize_source_attributes,
    sanitize_source_value,
)
from .extraction.result import ExtractionResult
from .extraction.coverage import (
    build_typed_source_inventory, build_typed_source_identity_index,
    find_typed_source_object, extraction_status, supports_path,
)
from ...source_reporting.lifecycle import (
    build_fortigate_lifecycle_card,
    evaluate_fortigate_lifecycle,
)
from .vpn_inspector import build_fortigate_vpn_inspector
from .relationships.references import resolve_ipam_pool, resolve_switch_8021x_refs, resolve_proxy_address_refs


def classify_source_evidence(extracted: ExtractionResult) -> tuple[tuple[str, ...], dict[str, int]]:
    typed = build_typed_source_inventory(extracted.config)
    index = build_typed_source_identity_index(typed)
    statuses = tuple(
        extraction_status(supports_path(record.source_path), find_typed_source_object(index, record), record)
        for record in extracted.source_objects
    )
    return statuses, {path: len(items) for path, items in typed.items() if items}


def _source_evidence(
    extracted: ExtractionResult,
    *,
    include_commands: bool = True,
    include_inventory: bool = True,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    record_statuses, typed_counts = source_coverage if source_coverage is not None else classify_source_evidence(extracted)
    by_path: dict[str, Counter] = defaultdict(Counter)
    records = []
    counts: Counter = Counter()
    for record, status in zip(extracted.source_objects, record_statuses, strict=True):
        by_path[record.source_path][status] += 1
        counts[status] += 1
        if not include_inventory:
            continue
        entry: dict[str, Any] = {
            "name": record.object_name, "vdom": record.vdom, "source_path": record.source_path,
            "cli_scope": record.cli_scope, "cli_path": list(record.cli_path),
            "parent_objects": list(record.parent_objects), "extraction_status": status,
            "values": (
                dict(record.values)
                if record.values_sanitized
                else sanitize_source_attributes(record.values, preserve_keys=True)
            ),
            "explicit_fields": list(record.explicit_fields),
            "unset_fields": list(record.unset_fields), "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }
        if include_commands:
            entry["commands"] = [
                {"operation": command.operation, "field": command.key,
                 "values": sanitize_source_value(command.key, list(command.values)),
                 "line_number": command.line_number}
                for command in record.commands
            ]
        else:
            entry["command_count"] = len(record.commands)
        records.append(entry)
    coverage = []
    for path in sorted(by_path.keys() | typed_counts.keys()):
        statuses = by_path[path]
        coverage.append({
            "source_path": path, "source_records": sum(statuses.values()), "typed_objects": typed_counts.get(path, 0),
            "status": "MODEL_GAP" if statuses["MODEL_GAP"] else next(iter(statuses)) if len(statuses) == 1 else "MIXED",
            "source_only_records": statuses["SOURCE_ONLY"], "empty_sections": statuses["EMPTY_SECTION"],
            "model_gaps": statuses["MODEL_GAP"], "typed_with_additional_settings": statuses["TYPED_WITH_RAW_EXTRA"],
        })
    return ({"records": len(extracted.source_objects), "source_only_count": counts["SOURCE_ONLY"],
             "unsupported_count": counts["SOURCE_ONLY"], "empty_section_count": counts["EMPTY_SECTION"],
             "model_gap_count": counts["MODEL_GAP"], "typed_with_additional_settings_count": counts["TYPED_WITH_RAW_EXTRA"]},
            {"extraction_coverage": coverage, "source_inventory": records})


_PRIMITIVE_TYPES = (str, int, float, bool)


def _sanitize_pre_sanitized_field(key: str, detail: Any) -> Any:
    """Sanitize a field whose nested dict/BaseModel values were already sanitized by _source_details."""
    norm_key = _normalize_source_key(key)
    classification = _classify_source_key(norm_key)
    if classification == 1:
        return detail
    if classification == 2:
        return "[REDACTED]"
    t = type(detail)
    if t is str:
        if "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
            return "[REDACTED]"
        return detail
    if t is list:
        if (
            len(detail) == 2
            and detail[0] == "ENC"
            and type(detail[1]) is str
            and _FORTIOS_ENC_TOKEN_RE.match(detail[1])
        ):
            return "[REDACTED]"
        return [
            "[REDACTED]"
            if (type(item) is str or isinstance(item, str))
            and "ENC" in item
            and _FORTIOS_ENC_VALUE_RE.match(item)
            else item
            for item in detail
        ]
    if isinstance(detail, str) and "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
        return "[REDACTED]"
    return detail


@cache
def _all_model_fields(
    model_type: type[BaseModel],
) -> tuple[tuple[str, str], ...]:
    fields: list[tuple[str, str]] = []
    for name in model_type.model_fields:
        if name == "raw_extra":
            fields.append(("raw_extra", "additional_settings"))
        elif name == "explicit_fields":
            fields.append(("explicit_fields", "explicit_fields"))
        else:
            fields.append((name, _normalize_source_key(name)))
    return tuple(fields)


@cache
def _projected_model_fields(
    model_type: type[BaseModel],
    allowed_fields: frozenset[str],
) -> tuple[tuple[str, str], ...]:
    return tuple(
        (name, target_key)
        for name, target_key in _all_model_fields(model_type)
        if name in {"raw_extra", "explicit_fields"} or target_key in allowed_fields
    )


def _source_details(
    value: Any,
    *,
    allowed_fields: frozenset[str] | None = None,
) -> Any:
    """Retain explicit source detail and safe nested evidence without adding defaults."""
    if value is None or type(value) in _PRIMITIVE_TYPES:
        return value
    if isinstance(value, BaseModel):
        row = {}
        fields_set = value.model_fields_set
        field_pairs = (
            _projected_model_fields(type(value), allowed_fields)
            if allowed_fields is not None
            else _all_model_fields(type(value))
        )
        for name, target_key in field_pairs:
            item = getattr(value, name)
            if name == "raw_extra":
                row[target_key] = _source_details(item)
            elif name == "explicit_fields":
                row[target_key] = sorted(item)
            elif type(item) is list and not item and name not in fields_set:
                row[target_key] = None
            else:
                detail = _source_details(item)
                row[target_key] = _sanitize_pre_sanitized_field(target_key, detail)
        return row
    t = type(value)
    if t is dict:
        row = {}
        for key, item in value.items():
            norm_key = _normalize_source_key(key)
            row[norm_key] = _sanitize_pre_sanitized_field(norm_key, _source_details(item))
        return row
    if t is list or t is tuple:
        return [_source_details(item) for item in value]
    if isinstance(value, (list, tuple)):
        return [_source_details(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def _dnsfilter_profile_details(config: FGConfig, profile: Any, tables) -> dict[str, Any]:
    details = _source_details(profile)
    status, table = resolve_dns_domain_filter_table(
        config, vdom=profile.vdom or "root", table_id=profile.domain_filter_table, tables=tables
    )
    details["domain_filter_table_resolution"] = status
    details["domain_filter_table_name"] = table.name if table is not None else None
    return details


def _ssl_ssh_profile_details(index: ReferenceIndex, profile: Any) -> dict[str, Any]:
    details = _source_details(profile)
    for exemption in details.get("exemptions") or []:
        selector = exemption.get("address") if exemption.get("type") == "address" else exemption.get("address6")
        kind = ReferenceKind.ADDRESS if exemption.get("type") == "address" else ReferenceKind.ADDRESS6
        exemption["address_resolution"] = [resolve_scoped_reference(index, kind=kind, vdom=profile.vdom or "root", name=selector)[0]] if selector and exemption.get("type") in {"address", "address6"} else []
    return details


def _messages(
    issue_index: ValidationIssueIndex,
    *,
    vdom: str,
    names: Iterable[object],
    domains: Iterable[str] = (),
) -> list[str]:
    return [
        issue.message
        for issue in issue_index.issues_for(vdom, names, domains)
    ]


def _review(*groups: Iterable[str]) -> str | None:
    messages = list(dict.fromkeys(message for group in groups for message in group))
    return "; ".join(messages) or None


def _source_rows(items: Iterable[Any], fields: tuple[str, ...]) -> list[dict[str, Any]]:
    """Project reviewed source fields plus sanitized evidence and explicitness."""
    allowed = frozenset(fields)
    keep = allowed | {"additional_settings", "explicit_fields"}
    rows = []
    for item in items:
        if isinstance(item, BaseModel):
            rows.append(_source_details(item, allowed_fields=allowed))
        else:
            details = _source_details(item)
            rows.append({key: value for key, value in details.items() if key in keep})
    return rows



def _object_counts(config: FGConfig) -> dict[str, int]:
    return {
        "interfaces": len(config.interfaces),
        "zones": len(config.zones),
        "addresses": len(config.addresses),
        "address_groups": len(config.address_groups),
        "services": len(config.services),
        "service_groups": len(config.service_groups),
        "schedules": len(config.one_time_schedules) + len(config.recurring_schedules),
        "schedule_groups": len(config.schedule_groups),
        "policies": len(config.policies),
        "central_snat": len(config.central_snat),
        "security_policies": len(config.security_policies),
        "protocol_options": len(config.protocol_options),
        "per_ip_shapers": len(config.per_ip_shapers),
        "fortigate_auth_rules": len(config.fortigate_auth_rules),
        "auth_schemes": len(config.auth_schemes),
        "session_ttl_ports": len(config.session_ttl_ports),
        "session_helpers": len(config.session_helpers),
        "ssl_vpn_realms": len(config.ssl_vpn_realms),
        "ssl_vpn_clients": len(config.ssl_vpn_clients),
        "ssl_vpn_host_check_software": len(config.ssl_vpn_host_check_software),
        "ssl_vpn_bookmarks": sum(len(owner.bookmarks) for owner in config.ssl_vpn_user_bookmarks + config.ssl_vpn_user_group_bookmarks),
        "nac_policies": len(config.nac_policies),
        "profile_groups": len(config.profile_groups),
        "address6_templates": len(config.address6_templates),
        "ips_settings": len(config.ips_settings),
        "kmip_servers": len(config.kmip_servers),
        "kerberos_keytabs": len(config.kerberos_keytabs),
        "router_settings": len(config.router_settings),
        "sdn_proxies": len(config.sdn_proxies),
        "on_demand_sniffers": len(config.on_demand_sniffers),
        "affinity_interrupts": len(config.affinity_interrupts),
        "serial_ports": len(config.serial_ports),
        "firewall_regions": len(config.firewall_regions),
        "vendor_macs": len(config.vendor_macs),
        "ip_pools": len(config.ip_pools) + len(config.ip_pools6),
        "vips": len(config.vips) + len(config.vips6),
        "vip_groups": len(config.vip_groups) + len(config.vip_groups6),
        "wildcard_fqdns": len(config.wildcard_fqdns),
        "local_users": len(config.local_users),
        "administrators": len(config.administrators),
        "dhcp_servers": len(config.dhcp_servers),
        "dhcp6_servers": len(config.dhcp6_servers),
        "ssl_vpn_portals": len(config.ssl_vpn_portals),
        "static_routes": len(config.static_routes),
        "ipsec_phase1": len(config.ipsec_phase1),
        "ipsec_policy_phase1": len(config.ipsec_policy_phase1),
        "ipsec_phase2": len(config.ipsec_phase2) + len(config.ipsec_policy_phase2),
        "ipsec_policy_phase2": len(config.ipsec_policy_phase2),
        "system_global": len(config.system_global),
        "system_settings": len(config.system_settings),
        "system_ike": len(config.system_ike),
        "virtual_switches": len(config.virtual_switches),
        "physical_switches": len(config.physical_switches),
        "system_dns": len(config.system_dns),
        "system_ntp": len(config.system_ntp),
        "ha_config": len(config.ha_config),
        "snmp_sysinfo": len(config.snmp_sysinfo),
        "snmp_communities": len(config.snmp_communities),
        "snmp_users": len(config.snmp_users),
        "fortiguard": len(config.fortiguard),
        "router_bgp": len(config.router_bgp),
        "router_ospf": len(config.router_ospf),
        "router_ospf6": len(config.router_ospf6),
        "router_rip": len(config.router_rip),
        "policy_routes": len(config.policy_routes),
        "prefix_lists": len(config.prefix_lists),
        "route_maps": len(config.route_maps),
        "aspath_lists": len(config.aspath_lists),
        "community_lists": len(config.community_lists),
        "router_multicast": len(config.router_multicast),
        "multicast_addresses": len(config.multicast_addresses),
        "multicast_policies": len(config.multicast_policies),
        "system_ipam": len(config.system_ipam),
        "system_netflow": len(config.system_netflow),
        "fortiextenders": len(config.fortiextenders),
        "proxy_policies": len(config.proxy_policies),
        "proxy_addresses": len(config.proxy_addresses),
        "auth_policies": len(config.auth_policies),
        "traffic_shapers": len(config.traffic_shapers),
        "ldb_monitors": len(config.ldb_monitors),
        "virtual_servers": sum(1 for item in config.vips if item.type == "server-load-balance" or item.realservers),
        "antivirus_profiles": len(config.antivirus_profiles),
        "antivirus_settings": len(config.antivirus_settings),
        "webfilter_profiles": len(config.webfilter_profiles),
        "webfilter_search_engines": len(config.webfilter_search_engines),
        "icap_profiles": len(config.icap_profiles),
        "virtual_patch_profiles": len(config.virtual_patch_profiles),
        "fctems": len(config.fctems),
        "ssh_settings": len(config.ssh_settings),
        "ssh_local_cas": len(config.ssh_local_cas),
        "ssh_local_keys": len(config.ssh_local_keys),
        "urlfilter_tables": len(config.urlfilter_tables),
        "dns_domain_filter_tables": len(config.dns_domain_filter_tables),
        "dns_domain_filter_entries": sum(len(item.entries) for item in config.dns_domain_filter_tables),
        "webfilter_local_categories": len(config.webfilter_local_categories),
        "webfilter_local_ratings": len(config.webfilter_local_ratings),
        "webfilter_overrides": len(config.webfilter_overrides),
        "dnsfilter_profiles": len(config.dnsfilter_profiles),
        "application_lists": len(config.application_lists),
        "file_filter_profiles": len(config.file_filter_profiles),
        "emailfilter_profiles": len(config.emailfilter_profiles),
        "voip_profiles": len(config.voip_profiles),
        "waf_profiles": len(config.waf_profiles),
        "ssl_ssh_profiles": len(config.ssl_ssh_profiles),
        "ssl_ssh_protocol_settings": sum(len(item.protocols) for item in config.ssl_ssh_profiles),
        "ssl_ssh_exemptions": sum(len(item.exemptions) for item in config.ssl_ssh_profiles),
        "dlp_profiles": len(config.dlp_profiles),
        "dlp_dependencies": len(config.dlp_dependencies),
        "automation_stitches": len(config.automation_stitches),
        "automation_triggers": len(config.automation_triggers),
        "automation_actions": len(config.automation_actions),
        "ldap_servers": len(config.ldap_servers),
        "radius_servers": len(config.radius_servers),
        "tacacs_servers": len(config.tacacs_servers),
        "fsso_servers": len(config.fsso_servers),
        "fsso_groups": len(config.fsso_groups),
        "fsso_pollings": len(config.fsso_pollings),
        "fortitokens": len(config.fortitokens),
        "user_settings": len(config.user_settings),
        "password_policies": len(config.password_policies),
        "system_password_policies": len(config.system_password_policies),
        "wireless_vaps": len(config.wireless_vaps),
        "wireless_wtps": len(config.wireless_wtps),
        "wtp_profiles": len(config.wtp_profiles),
        "wids_profiles": len(config.wids_profiles),
        "managed_switches": len(config.managed_switches),
        "managed_switch_ports": sum(len(item.ports) for item in config.managed_switches),
        "syslog_settings": len(config.syslog_settings),
        "fortianalyzer_settings": len(config.fortianalyzer_settings),
        "log_fortiguard_settings": len(config.log_fortiguard_settings),
        "log_memory_settings": len(config.log_memory_settings),
        "log_disk_settings": len(config.log_disk_settings),
        "log_settings": len(config.log_settings),
        "log_threat_weights": len(config.log_threat_weights),
        "system_storages": len(config.system_storages),
        "local_in_policies": len(config.local_in_policies),
        "certificates": len(config.certificates),
        "saml_servers": len(config.saml_servers),
        "guest_users": len(config.guest_users),
        "switch_port_policies": len(config.switch_port_policies),
        "switch_8021x_policies": len(config.switch_8021x_policies),
        "switch_local_access_policies": len(config.switch_local_access_policies),
        "switch_lldp_profiles": len(config.switch_lldp_profiles),
        "switch_qos_policies": len(config.switch_qos_policies),
        "switch_vlan_policies": len(config.switch_vlan_policies),
    }


def _managed_switch_port_rows(config: FGConfig, derived: DerivedViews) -> list[dict[str, Any]]:
    topology = {item.identity: item for item in derived.managed_switch_topology.ports}
    rows = []
    for switch in config.managed_switches:
        for port in switch.ports:
            identity = port_identity(switch, port)
            relation = topology.get(identity)
            rows.append({
                **_source_details(port),
                "switch_id": switch.switch_id,
                "switch_name": switch.name,
                "vdom": switch.owner_vdom or switch.vdom,
                "port_name": port.port_name,
                "topology_identity": identity,
                "configured_vlan": port.vlan,
                "allowed_vlans": list(port.allowed_vlans),
                "untagged_vlans": list(port.untagged_vlans),
                "configured_trunk": port.trunk,
                "trunk_members": list(relation.trunk_members) if relation else [],
                "trunk_member_of": list(relation.trunk_member_of) if relation else [],
                "vlan_relationships": [
                    {
                        "relationship_type": edge.relationship_type,
                        "configured_name": edge.configured_name,
                        "target_id": edge.target_id,
                        "resolution": edge.resolution,
                        "fortilink_interface": edge.fortilink_interface,
                        "vlan_id": edge.target_vlan_id,
                    }
                    for edge in (relation.vlan_relationships if relation else ())
                ],
                "mclag_peer_ids": list(relation.mclag_peer_ids) if relation else [],
                "relationship_issues": list(relation.issues) if relation else [],
                "fortilink_port": port.fortilink_port,
                "mclag_icl_port": port.mclag_icl_port,
                "p2p_port": port.p2p_port,
                "stacking_port": port.stacking_port,
                "physical_link_evidence": "configuration only",
            })
    return rows


def _interface_topology_rows(
    interfaces: list[dict[str, Any]],
    vpns: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    # Row IDs are positional so even malformed duplicate source identities remain visible.
    rows = [dict(row, topology_id=f"interface:{index}") for index, row in enumerate(interfaces)]
    names: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        names[(row.get("vdom") or "", row["name"])].append(index)

    parents: dict[int, int] = {}
    children: dict[int, list[int]] = defaultdict(list)
    for child, row in enumerate(rows):
        parent = row.get("hierarchy_parent_index")
        if isinstance(parent, int) and 0 <= parent < len(rows) and parent != child:
            parents[child] = parent
            children[parent].append(child)

    vpn_rows = [dict(vpn, topology_id=f"vpn:{index}", kind="vpn", role=None, status=None, members=[])
                for index, vpn in enumerate(vpns)]
    vpn_children: dict[int, list[int]] = defaultdict(list)
    for vpn_index, vpn in enumerate(vpn_rows):
        scope = vpn.get("vdom") or "root"
        attached = vpn.get("interface")
        matches = names.get((scope, attached), []) if attached else []
        if len(matches) == 1:
            vpn_children[matches[0]].append(vpn_index)
            vpn["topology_parent_id"] = rows[matches[0]]["topology_id"]
        else:
            vpn["topology_parent_id"] = None
            if attached:
                vpn["topology_issues"] = [f"VPN attachment interface {attached!r} is {'missing' if not matches else 'ambiguous'} in VDOM {scope!r}."]
            else:
                vpn["topology_issues"] = []

    rank = {"aggregate": 0, "hardware_switch": 0, "software_switch": 0, "switch": 0, "physical": 1, "vlan": 2, "logical": 3, "tunnel": 4}
    sort_key = lambda index: (rank.get(rows[index].get("kind"), 5), rows[index]["name"])
    roots = sorted((index for index in range(len(rows)) if index not in parents), key=sort_key)
    symbols = {
        "aggregate": "◆",
        "hardware_switch": "▰",
        "software_switch": "▱",
        "switch": "▱",
        "physical": "●",
        "vlan": "▣",
        "logical": "◇",
        "tunnel": "◇",
        "vpn": "◈",
    }
    result: list[dict[str, Any]] = []
    def emit_interface(index: int, depth: int = 0, prefix: str = "", child_indent: str = "") -> None:
        row = rows[index]
        row["topology_parent_id"] = rows[parents[index]]["topology_id"] if index in parents else None
        row["topology_child_count"] = len(children[index]) + len(vpn_children[index])
        row["topology_depth"] = depth
        row["display_name"] = f"{prefix}{symbols.get(row.get('kind'), '◇')} {row['name']}"
        result.append(row)
        child_entries = [("interface", child) for child in sorted(children[index], key=sort_key)]
        child_entries.extend(("vpn", child) for child in sorted(vpn_children[index], key=lambda child: vpn_rows[child]["name"]))
        for child_index, (child_type, child) in enumerate(child_entries):
            last = child_index == len(child_entries) - 1
            prefix = child_indent + ("└─ " if last else "├─ ")
            next_indent = child_indent + ("   " if last else "│  ")
            if child_type == "interface":
                emit_interface(child, depth + 1, prefix, next_indent)
                continue
            vpn = vpn_rows[child]
            vpn["ip"] = vpn.get("remote_gateway")
            vpn["parent"] = vpn.get("interface")
            vpn["topology_child_count"] = 0
            vpn["topology_depth"] = depth + 1
            vpn["topology_issues"] = vpn.get("topology_issues", [])
            vpn["display_name"] = f"{prefix}{symbols['vpn']} {vpn['name']}"
            result.append(vpn)

    for index in roots:
        emit_interface(index)
    emitted = {row["topology_id"] for row in result}
    for index in range(len(rows)):
        if rows[index]["topology_id"] not in emitted:
            rows[index]["topology_issues"].append("Topology cycle prevented this row from being attached; shown at root.")
            emit_interface(index)
    for vpn in vpn_rows:
        if vpn["topology_parent_id"] is None:
            vpn["ip"] = vpn.get("remote_gateway")
            vpn["parent"] = vpn.get("interface")
            vpn["topology_child_count"] = 0
            vpn["topology_depth"] = 0
            vpn["display_name"] = f"{symbols['vpn']} {vpn['name']}"
            result.append(vpn)
    return result


def _address_rows(config: FGConfig, issue_index: ValidationIssueIndex, fortios_version: str | None = None,
                  references: dict[str, list[dict[str, Any]]] | None = None) -> list[dict[str, Any]]:
    rows = []
    occurrences: dict[tuple[str | None, str, str], int] = defaultdict(int)
    for item in config.addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        occurrence_key = (item.vdom, section, item.name)
        occurrence = occurrences.get(occurrence_key, 0)
        occurrences[occurrence_key] = occurrence + 1
        semantics = classify_address(item, fortios_version=fortios_version)
        rows.append({
            "name": item.name,
            "vdom": item.vdom,
            "address_family": item.address_family,
            "type": item.type,
            "value": address_value(item),
            **project_address(
                vendor="fortigate",
                identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
                name=item.name,
                scope_id=item.vdom,
                source_section=section,
                source_path=None,
                source_type=item.type,
                configured_family=item.address_family,
                semantics=semantics,
                selector_interface=item.interface,
                associated_interface=item.associated_interface,
            ),
            "incoming_references": (references or {}).get(address_object_id(
                ("fortigate", item.vdom, section, item.address_family, item.name, occurrence)
            ), []),
            "selector_interface": item.interface, "country": item.country, "macaddr": item.macaddr,
            "sub_type": item.sub_type, "obj_tag": item.obj_tag, "obj_type": item.obj_type, "tag_type": item.tag_type,
            "associated_interface": item.associated_interface,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.name,),
                    domains=("address", "address6"),
                )
            ),
        })
    return rows


def build_web_report(
    config: FGConfig,
    derived: DerivedViews,
    validation: ValidationResult,
    *,
    top_level_sections: int,
    extracted: ExtractionResult | None = None,
    include_source_commands: bool = True,
    defer_details: bool = False,
    detail_section: str | None = None,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = None,
) -> dict[str, Any]:
    """Build a secret-safe presentation model for the browser report."""

    if detail_section == "source_inventory":
        return {"rows": _source_evidence(
            extracted, include_commands=include_source_commands, source_coverage=source_coverage,
        )[1]["source_inventory"] if extracted else []}
    issue_index = ValidationIssueIndex(validation)
    if detail_section == "addresses":
        version = extracted.source_metadata.fortios_version if extracted else None
        return {"rows": _address_rows(config, issue_index, version, fortigate_address_references(config, derived.references))}
    vpn_topology = {(item.vdom, item.name): item for item in derived.topology.vpns}
    nat_counts, nat = policy_nat_entries(config, derived)
    vpn_phase2 = {(item.vpn_type, item.vdom, item.name): item for item in derived.vpn.phase2}
    vpn_issues: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for issue in derived.vpn.issues:
        vpn_issues[(issue.vpn_type, issue.vdom, issue.phase2)].append(issue.message)

    severity_counts: dict[str, int] = defaultdict(int)
    validation_rows = []
    for issue in validation.issues:
        severity = getattr(issue.severity, "value", str(issue.severity))
        severity_counts[severity] += 1
        validation_rows.append(
            {
                "severity": severity,
                "domain": issue.domain,
                "vdom": issue.vdom,
                "object_name": issue.object_name,
                "field": issue.field,
                "message": issue.message,
            }
        )

    interfaces = []
    _INTERFACE_EXTRA_FIELDS = (
        "mtu", "tcp_mss", "distance", "priority", "ha_priority", "min_links",
        "weight", "snmp_index", "link_up_delay", "link_down_delay",
        "dhcp_renew_time", "defaultgw", "lacp_mode", "lacp_speed",
        "aggregate_type", "management_ip", "dhcp_relay_ip",
    )
    for interface_index, item in enumerate(config.interfaces):
        top = derived.topology.interfaces[interface_index] if interface_index < len(derived.topology.interfaces) else None
        source = _source_rows((item,), (
            "alias", "description", "mode", "dedicated_to", "mtu_override", "dhcp_relay_service",
            "allowaccess", "vlanid", "vrf", "secondary_ips", "members", "ipv6",
            "cli_scope", "cli_vdom", "unset_fields",
            "remote_ip", "ike_saml_server", "netflow_sampler", "speed", "src_check", "secondary_ip", "ip_managed_by_fortiipam",
            "fortilink", "fortilink_split_interface", "fortilink_neighbor_detect", "fortilink_backup_link",
            "auto_auth_extension_device", "lacp_mode", "lacp_speed", "min_links",
        ))[0]
        extra_settings = source.get("additional_settings") or {}
        extra_projected = {
            field: extra_settings.get(field)
            for field in _INTERFACE_EXTRA_FIELDS
        }
        interfaces.append(
            {
                **source,
                **extra_projected,
                "name": item.name,
                "vdom": item.vdom,
                "ip": item.ip,
                "ipv6_address": item.ipv6.ip6_address if item.ipv6 else None,
                "type": item.type,
                "kind": top.kind if top else None,
                "role": item.role,
                "parent": top.parent if top else item.interface,
                "hierarchy_parent": top.hierarchy_parent if top else None,
                "relationship_type": top.relationship_type if top else None,
                "fortilink_role": top.fortilink if top else "unknown",
                "fortilink": item.fortilink,
                "fortilink_split_interface": item.fortilink_split_interface,
                "fortilink_neighbor_detect": item.fortilink_neighbor_detect,
                "fortilink_backup_link": item.fortilink_backup_link,
                "auto_auth_extension_device": item.auto_auth_extension_device,
                "lacp_mode": item.lacp_mode,
                "lacp_speed": item.lacp_speed,
                "min_links": item.min_links,
                "hierarchy_parent_index": top.hierarchy_parent_index if top else None,
                "security_zone": (top.security_zones[0] if len(top.security_zones) == 1 else list(top.security_zones)) if top else None,
                "sdwan_zone": (top.sdwan_zones[0] if len(top.sdwan_zones) == 1 else list(top.sdwan_zones)) if top else None,
                "topology_issues": list(top.issues) if top else [],
                "status": item.status,
                "aggregate": top.aggregate if top else None,
                "physical_interfaces": list(top.physical_interfaces) if top else [],
                "topology_path": list(top.path) if top else [],
                "members": list(top.members) if top else source["members"],
                "review": _review(
                    top.issues if top else (),
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("interface", "interface_topology"),
                    ),
                ),
            }
        )

    version = extracted.source_metadata.fortios_version if extracted else None
    address_references = fortigate_address_references(config, derived.references)
    addresses = [] if defer_details else _address_rows(config, issue_index, version, address_references)

    address_group_references = fortigate_group_references(config, derived.references)
    address_groups = [
        {
            "name": item.name,
            "object_id": address_object_id(("fortigate", item.vdom, "firewall addrgrp6" if item.address_family == "ipv6" else "firewall addrgrp", item.address_family, item.name, 0)),
            "vdom": item.vdom,
            "address_family": item.address_family,
            "members": list(item.members) if item.members is not None else None,
            "exclude_members": list(item.exclude_members) if item.exclude_members is not None else None,
            "exclusion_enabled": str(item.exclude or "").lower() == "enable",
            "relationship_members": address_group_references.get((item.vdom, item.name, item.address_family), []),
            "configured_member_count": len(item.members or ()),
            "resolved_member_count": sum(edge["resolution_status"] == "resolved" for edge in address_group_references.get((item.vdom, item.name, item.address_family), []) if edge["reference_type"] == "group_membership"),
            "unresolved_member_count": sum(edge["resolution_status"] != "resolved" for edge in address_group_references.get((item.vdom, item.name, item.address_family), []) if edge["reference_type"] == "group_membership"),
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.name,),
                    domains=("address_group", "address_group6"),
                )
            ),
        }
        for item in config.address_groups
    ]

    services = [
        {
            "name": item.name,
            "source_name": item.source_name,
            "vdom": item.vdom,
            "protocol": item.protocol,
            "port": item.port,
            "source_port": item.source_port,
            "protocol_number": item.protocol_number,
            "icmp_type": item.icmp_type,
            "icmp_code": item.icmp_code,
            "generated": item.generated,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.source_name, item.name),
                    domains=("service",),
                )
            ),
        }
        for item in derived.services.services
    ]

    service_groups = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "members": list(item.members) if item.members is not None else None,
            "generated": item.generated,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.name,),
                    domains=("service_group", "service"),
                )
            ),
        }
        for item in derived.services.groups
    ]

    schedules = [
        {
            "name": item.name,
            "type": "one-time",
            "vdom": item.vdom,
            "start": item.start,
            "end": item.end,
            "start_utc": item.start_utc,
            "end_utc": item.end_utc,
            "expiration_days": item.expiration_days,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule", "schedule_onetime"))),
        }
        for item in config.one_time_schedules
    ] + [
        {
            "name": item.name,
            "type": "recurring",
            "vdom": item.vdom,
            "days": list(item.days),
            "start": item.start,
            "end": item.end,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule", "schedule_recurring"))),
        }
        for item in config.recurring_schedules
    ]

    schedule_groups = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "members": list(item.members),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule_group",))),
        }
        for item in config.schedule_groups
    ]

    policies = []
    policy_details = _source_rows(config.policies, (
        "srcaddr_negate", "dstaddr_negate", "service_negate", "groups", "users", "logtraffic", "comments",
        "utm_status", "inspection_mode", "profile_type", "profile_group", "av_profile", "ips_sensor",
        "webfilter_profile", "dnsfilter_profile", "application_list", "ssl_ssh_profile", "vpntunnel",
        "nat64", "nat46", "natinbound", "natoutbound", "natip", "ippool", "poolname", "poolname6",
        "dlp_profile", "match_vip", "match_vip_only", "traffic_shaper", "traffic_shaper_reverse", "ztna_status", "timeout_send_rst", "auto_asic_offload", "np_acceleration", "session_ttl", "ztna_ems_tag", "per_ip_shaper",
        "fixedport", "port_preserve", "internet_service", "internet_service_name", "internet_service_group",
        "internet_service_custom", "internet_service_src", "internet_service_src_name",
        "internet_service_src_group", "internet_service_src_custom",
    ))
    for item, detail in zip(config.policies, policy_details):
        key = (item.vdom, item.policy_id)
        nat_items = nat.get(key, ())
        service_catalog = []
        for direction, names, enabled in (
            ("Destination", item.internet_service_name or (), item.internet_service),
            ("Source", item.internet_service_src_name or (), item.internet_service_src),
        ):
            for name in names:
                resolution, target = resolve_internet_service_name(derived.references, vdom=item.vdom, name=name)
                service_catalog.append({
                    "direction": direction, "name": name, "enabled": enabled,
                    "internet_service_id": target.internet_service_id if target else None,
                    "resolution_status": resolution,
                })
        policies.append(
            {
                **detail,
                "policy_id": item.policy_id,
                "object_id": address_object_id(("fortigate", item.vdom, "firewall policy", item.policy_id, 0)),
                "name": item.name,
                "source_name": item.name,
                "vdom": item.vdom,
                "source_interfaces": list(item.srcintf) if item.srcintf is not None else None,
                "destination_interfaces": list(item.dstintf) if item.dstintf is not None else None,
                "source_addresses": list(item.srcaddr) if item.srcaddr is not None else None,
                "destination_addresses": list(item.dstaddr) if item.dstaddr is not None else None,
                "source_addresses_ipv6": list(item.srcaddr6) if item.srcaddr6 is not None else None,
                "destination_addresses_ipv6": list(item.dstaddr6) if item.dstaddr6 is not None else None,
                "source_address_negate_ipv6": item.srcaddr6_negate,
                "destination_address_negate_ipv6": item.dstaddr6_negate,
                "services": list(item.service) if item.service is not None else None,
                "schedule": item.schedule,
                "profile_protocol_options": item.profile_protocol_options,
                "per_ip_shaper": item.per_ip_shaper,
                "action": item.action,
                "nat": item.nat,
                "status": item.status,
                "internet_service_catalog": service_catalog,
                "review": _review(
                    policy_nat_review(key, nat_counts, nat_items),
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.policy_id, item.name),
                        domains=("policy", "nat"),
                    ),
                ),
            }
        )

    security_policies = [
        {"policy_id": item.policy_id, "vdom": item.vdom, "action": item.action,
         "app_category": list(item.app_category),
         "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.policy_id,), domains=("security_policy",)))}
        for item in config.security_policies
    ]
    protocol_options = [
        {"name": item.name, "vdom": item.vdom, "comment": item.comment,
         "protocols": _source_details(item.protocols),
         "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("protocol_options",)))}
        for item in config.protocol_options
    ]
    per_ip_shapers = [
        {"name": item.name, "vdom": item.vdom, "max_bandwidth": item.max_bandwidth,
         "bandwidth_unit": item.bandwidth_unit,
         "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("per_ip_shaper",)))}
        for item in config.per_ip_shapers
    ]

    nat_rows = [
        {
            "vdom": item.vdom,
            "policy_id": item.policy_id,
            "policy_name": item.policy_name,
            "translation_type": item.translation_type,
            "pool_names": list(item.pool_names),
            "translated_addresses": list(item.translated_addresses),
            "egress_interfaces": list(item.egress_interfaces),
            "review": _review(item.issues, policy_nat_review((item.vdom, item.policy_id), nat_counts, ()) if item.policy_id is None or nat_counts[(item.vdom, item.policy_id)] != 1 else ()),
        }
        for item in derived.nat
    ]

    routes = [
        {
            "route_id": item.seq_num,
            "vdom": item.vdom,
            "address_family": item.address_family,
            "destination": item.dst,
            "destination_address": item.dstaddr,
            "gateway": item.gateway,
            "device": item.device,
            "distance": item.distance,
            "priority": item.priority,
            "status": item.status,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.seq_num,),
                    domains=("static_route", "static_route6"),
                )
            ),
        }
        for item in config.static_routes
    ]

    vpn_tunnels = []
    for item in config.ipsec_phase1:
        top = vpn_topology.get((item.vdom, item.name))
        vpn_tunnels.append(
            {
                "name": item.name,
                "vdom": item.vdom,
                "interface": item.interface,
                "remote_gateway": item.remote_gw or item.remotegw_ddns,
                "ike_version": item.ike_version,
                "mode_cfg": item.mode_cfg,
                "eap": item.eap,
                "eap_identity": item.eap_identity,
                "xauthtype": item.xauthtype,
                "authusrgrp": item.authusrgrp,
                "ipv4_start_ip": item.ipv4_start_ip,
                "ipv4_end_ip": item.ipv4_end_ip,
                "ipv4_split_include": item.ipv4_split_include,
                "ipv4_split_exclude": item.ipv4_split_exclude,
                "dns_mode": item.dns_mode,
                "npu_offload": item.npu_offload,
                "peertype": item.peertype, "net_device": item.net_device, "transport": item.transport,
                "type": item.type,
                "proposal": list(item.proposal),
                "aggregate": top.aggregate if top else None,
                "physical_interfaces": list(top.physical_interfaces) if top else [],
                "topology_path": list(top.path) if top else [],
                "review": _review(
                    top.issues if top else (),
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("ipsec_phase1", "vpn_topology"),
                    ),
                ),
            }
        )

    vpn_phase2_rows = []
    for item in config.ipsec_phase2:
        normalized = vpn_phase2.get(("route-based", item.vdom, item.name))
        vpn_phase2_rows.append(
            {
                "name": item.name,
                "vdom": item.vdom,
                "phase1": item.phase1name,
                "proposal": list(item.proposal),
                "keepalive": item.keepalive, "auto_negotiate": item.auto_negotiate,
                "pfs": item.pfs,
                "dh_groups": list(item.dhgrp) if item.dhgrp is not None else None,
                "source_range": normalized.source_range if normalized else None,
                "destination_range": (
                    normalized.destination_range if normalized else None
                ),
                "source_range6": normalized.source_range6 if normalized else None,
                "destination_range6": normalized.destination_range6 if normalized else None,
                "review": _review(
                    vpn_issues[("route-based", item.vdom, item.name)],
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("vpn_phase2",),
                    ),
                ),
            }
        )

    policy_vpn_phase2_rows = []
    for item in config.ipsec_policy_phase2:
        normalized = vpn_phase2.get(("policy-based", item.vdom, item.name))
        policy_vpn_phase2_rows.append({
            "name": item.name, "vdom": item.vdom, "phase1": item.phase1name,
            "proposal": list(item.proposal), "pfs": item.pfs, "dh_groups": list(item.dhgrp) if item.dhgrp is not None else None,
            "source_range": normalized.source_range if normalized else None,
            "destination_range": normalized.destination_range if normalized else None,
            "source_range6": normalized.source_range6 if normalized else None,
            "destination_range6": normalized.destination_range6 if normalized else None,
            "review": _review(
                vpn_issues[("policy-based", item.vdom, item.name)],
                _messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("ipsec_policy_phase2",)),
            ),
        })

    policy_vpn_phase1_rows = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "remote_gateway": item.remote_gw or item.remotegw_ddns,
            "ike_version": item.ike_version,
            "authentication_method": item.authmethod,
            "psk_configured": item.psk_configured,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("ipsec_policy_phase1",))),
        }
        for item in config.ipsec_policy_phase1
    ]

    ssl_vpn_realms = [
        {"url_path": item.url_path, "vdom": item.vdom,
         "login_page_configured": bool(item.login_page),
         "login_page_length": len(item.login_page or ""),
         "radius_server": item.radius_server, "radius_port": item.radius_port,
         "virtual_host": item.virtual_host, "review": None}
        for item in config.ssl_vpn_realms
    ]
    ssl_vpn_bookmarks = [
        {"owner_type": owner_type, "owner_name": owner.owner_name, "name": bookmark.name,
         "apptype": bookmark.apptype, "url": bookmark.url, "host": bookmark.host,
         "logon_password_configured": bookmark.logon_password_configured,
         "sso_password_configured": bookmark.sso_password_configured, "vdom": owner.vdom}
        for owner_type, owners in (("user", config.ssl_vpn_user_bookmarks), ("group", config.ssl_vpn_user_group_bookmarks))
        for owner in owners for bookmark in owner.bookmarks
    ]
    nac_policies = [
        {
            **_source_details(item),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("nac_policy",))),
        }
        for item in config.nac_policies
    ]

    unresolved = [
        {
            "source_kind": item.source_kind,
            "vdom": item.source_vdom,
            "source_name": item.source_name,
            "source_field": item.source_field,
            "reference": item.reference,
            "expected_kinds": [kind.value for kind in item.expected_kinds],
        }
        for item in derived.broken_references
    ]

    sdwan_rows = _source_rows(config.sdwans, ("vdom", "status", "load_balance_mode", "zones", "members", "health_checks", "services"))
    for source, sdwan in zip(sdwan_rows, config.sdwans):
        for health_row, health in zip(source.get("health_checks") or (), sdwan.health_checks):
            health_row["review"] = _review(_messages(
                issue_index, vdom=sdwan.vdom, names=(health.name,), domains=("sdwan_health_check",),
            ))
        for rule_row, rule in zip(source.get("services") or (), sdwan.services):
            rule_row["internet_service_resolution"] = {
                name: resolve_internet_service_name(derived.references, vdom=sdwan.vdom, name=name)[0]
                for name in rule.internet_service_name or ()
            }
            rule_row["review"] = _review(_messages(
                issue_index, vdom=sdwan.vdom, names=(rule.id,), domains=("sdwan_rule",),
            ))
            for sla_row, sla in zip(rule_row.get("sla") or (), rule.sla):
                status, target = resolve_sdwan_service_sla(sdwan, sla)
                sla_row["resolution_status"] = status
                sla_row["target"] = _source_details(target) if target is not None else None

    internet_service_rows = []
    seen_services = set()
    for policy in config.policies:
        for direction, names in (("Destination", policy.internet_service_name or ()),
                                 ("Source", policy.internet_service_src_name or ())):
            for name in names:
                key = (policy.vdom, name)
                if key in seen_services:
                    continue
                seen_services.add(key)
                status, target = resolve_internet_service_name(derived.references, vdom=policy.vdom, name=name)
                internet_service_rows.append({
                    "name": name, "vdom": policy.vdom,
                    "internet_service_id": target.internet_service_id if target else None,
                    "resolution_status": status,
                })

    shaping_rows = _source_rows(config.shaping_policies, ("policy_id", "order", "vdom", "status", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule", "traffic_shaper", "traffic_shaper_reverse", "per_ip_shaper"))
    for row, policy in zip(shaping_rows, config.shaping_policies):
        related = (
            ("forward", ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper),
            ("reverse", ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper_reverse),
            ("per_ip", ReferenceKind.PER_IP_SHAPER, policy.per_ip_shaper),
        )
        ref_status = []
        for label, kind, name in related:
            status, target = resolve_scoped_reference(derived.references, kind=kind, vdom=policy.vdom, name=name)
            if name:
                ref_status.append(f"{label}: {name} ({status})")
            if label == "per_ip":
                row["per_ip_max_bandwidth"] = target.max_bandwidth if target else None
                row["per_ip_bandwidth_unit"] = target.bandwidth_unit if target else None
            else:
                row[f"{label}_guaranteed_bandwidth"] = target.guaranteed_bandwidth if target else None
                row[f"{label}_maximum_bandwidth"] = target.maximum_bandwidth if target else None
                row[f"{label}_bandwidth_unit"] = target.bandwidth_unit if target else None
        row["reference_status"] = "; ".join(ref_status) or "No shaper references"

    administrators = []
    for item in config.administrators:
        resolution = derived.administrator_remote_groups.get((item.cli_vdom or "global", item.name))
        administrators.append({
            **{key: value for key, value in _source_details(item).items() if key != "cli_vdom"},
            "vdom": item.cli_vdom,
            "remote_group_status": resolution.status if resolution else None,
            "remote_group_resolved_name": resolution.resolved_name if resolution else None,
            "remote_group_resolved_vdom": resolution.resolved_vdom if resolution else None,
            "remote_group_matches": [
                {
                    "server_name": match.server_name,
                    "group_name": match.group_name,
                    "server_type": "LDAP" if match.is_ldap else "Other",
                }
                for match in resolution.matches
            ] if resolution else [],
            "review": _review(_messages(
                issue_index,
                vdom=item.cli_vdom or "global",
                names=(item.name,),
                domains=("administrator",),
            )),
        })

    dns_tables = index_dns_domain_filter_tables(config) if config.dnsfilter_profiles else {}
    source_sections = {
        "zones": _source_rows(config.zones, ("name", "vdom", "members", "description", "intrazone")),
        "user_groups": _source_rows(config.user_groups, ("name", "vdom", "id", "group_type", "members", "matches", "guests",
                                                         "authtimeout", "auth_concurrent_override", "auth_concurrent_value")),
        "fsso_groups": [
            {**_source_details(item),
             "server_resolution": evidence.server_resolution,
             "user_groups": list(evidence.user_groups),
             "policy_ids": list(evidence.policy_ids)}
            for item, evidence in zip(config.fsso_groups, derived.fsso_group_evidence, strict=True)
        ],
        "admin_profiles": [{**{key: value for key, value in _source_details(item).items() if key != "scope"},
                            "profile_scope": item.scope, "vdom": item.cli_vdom} for item in config.admin_profiles],
        "ips_sensors": _source_rows(config.ips_sensors, ("name", "vdom", "comment", "block_malicious_url",
                                                       "scan_botnet_connections", "extended_log", "replacemsg_group", "entries")),
        "external_resources": _source_rows(config.external_resources, ("name", "vdom", "type", "resource", "comments", "refresh_rate")),
        "service_categories": _source_rows(config.service_categories, ("name", "vdom", "comment")),
        "sdwan": sdwan_rows,
        "dos_policies": _source_rows(config.dos_policies, ("policy_id", "vdom", "status", "interface", "srcaddr", "dstaddr", "service", "anomalies")),
        "shaping_policies": shaping_rows,
        "internet_service_names": internet_service_rows,
        "dos_policy_anomalies": [
            {"policy_id": policy.policy_id, "policy_status": policy.status,
             "anomaly": anomaly.name if anomaly else None,
             "anomaly_status": anomaly.status if anomaly else None,
             "threshold": anomaly.threshold if anomaly else None,
             "action": anomaly.action if anomaly else None,
             "action_review": "Explicit block" if anomaly and anomaly.action and anomaly.action.lower() == "block" and "action" in anomaly.explicit_fields else None,
             "log": anomaly.log if anomaly else None,
             "log_packet": anomaly.log_packet if anomaly else None, "vdom": policy.vdom}
            for policy in config.dos_policies
            for anomaly in (policy.anomalies or (None,))
        ],
        "ssl_vpn_settings": _source_rows(config.ssl_vpn_settings, ("vdom", "status", "source_interface", "source_address",
            "source_address6", "tunnel_ip_pools", "tunnel_ipv6_pools", "default_portal", "port", "servercert",
            "dns_server1", "dns_server2", "ssl_min_proto_ver", "ssl_max_proto_ver", "auth_timeout", "idle_timeout", "login_attempt_limit", "login_block_time", "login_timeout",
            "reqclientcert", "banned_cipher", "authentication_rules")),
        "vips": _source_rows(
            (*config.vips, *config.vips6),
            ("name", "vdom", "address_family", "type", "status", "extip", "extaddr", "extintf",
             "mappedip", "mapped_addr", "portforward", "portmapping_type", "protocol", "extport", "mappedport",
             "arp_reply", "nat_source_vip", "service", "ldb_method", "server_type", "monitor",
             "nat64", "nat66", "ndp_reply", "ipv4_mappedip", "ipv4_mappedport", "comment", "realservers"),
        ),
        "ip_pools": _source_rows(
            (*config.ip_pools, *config.ip_pools6),
            ("name", "vdom", "address_family", "type", "startip", "endip", "source_startip", "source_endip",
             "startport", "endport", "associated_interface", "arp_reply", "arp_intf", "permit_any_host",
             "nat64", "add_nat64_route", "nat46", "add_nat46_route", "exclude_ip", "comments"),
        ),
        "vip_groups": _source_rows(
            (*config.vip_groups, *config.vip_groups6),
            ("name", "vdom", "address_family", "interface", "members", "comments"),
        ),
        "wildcard_fqdns": _source_rows(config.wildcard_fqdns, ("name", "vdom", "wildcard_fqdn", "comment")),
        "local_users": _source_rows(
            config.local_users,
            ("name", "vdom", "id", "type", "status", "two_factor", "ldap_server", "radius_server",
             "tacacs_server", "authtimeout", "passwd_time", "passwd_policy", "email_to"),
        ),
        "administrators": administrators,
        "dhcp_servers": _source_rows(
            config.dhcp_servers,
            ("id", "vdom", "interface", "status", "server_type", "ip_mode", "default_gateway",
             "ntp_service", "ntp_server1", "ntp_server2", "ntp_server3", "vci_match", "vci_string",
             "netmask", "lease_time", "dns_service", "dns_server1", "dns_server2", "dns_server3",
             "dns_server4", "timezone_option", "timezone", "relay_agent", "ip_ranges", "exclude_ranges", "reserved_addresses"),
        ),
        "ssl_vpn_portals": _source_rows(
            config.ssl_vpn_portals,
            ("name", "vdom", "tunnel_mode", "ipv6_tunnel_mode", "ip_pools", "ipv6_pools", "web_mode",
             "split_tunneling", "split_tunneling_routing_address", "ipv6_split_tunneling",
             "ipv6_split_tunneling_routing_address", "limit_user_logins", "forticlient_download",
             "host_check", "host_check_policy", "dns_server1", "dns_server2"),
        ),
        "fortigate_auth_rules": [
            {**_source_details(rule), "scheme_resolution": resolve_auth_schemes(derived.references, rule)}
            for rule in config.fortigate_auth_rules
        ],
        "auth_schemes": _source_rows(config.auth_schemes, ("name", "method", "user_database", "vdom")),
        "session_ttl_ports": _source_rows(config.session_ttl_ports, ("id", "protocol", "start_port", "end_port", "timeout", "vdom")),
        "session_helpers": _source_rows(config.session_helpers, ("id", "name", "vdom", "protocol", "port")),
        "ssl_vpn_clients": _source_rows(
            config.ssl_vpn_clients,
            ("name", "vdom", "interface", "server", "port", "user", "peer", "realm", "certificate",
             "psk_configured", "source_ip", "ipv4_subnets", "ipv6_subnets", "distance", "priority",
             "class_id", "status", "comment"),
        ),
        "ssl_vpn_host_check_software": _source_rows(
            config.ssl_vpn_host_check_software,
            ("name", "vdom", "os_type", "type", "version", "guid", "check_items"),
        ),
        "profile_groups": _source_rows(
            config.profile_groups,
            ("name", "vdom", "application_list", "av_profile", "ips_sensor", "webfilter_profile",
             "dnsfilter_profile", "ssl_ssh_profile", "casb_profile", "cifs_profile",
             "diameter_filter_profile", "dlp_profile", "emailfilter_profile", "file_filter_profile",
             "icap_profile", "profile_protocol_options", "sctp_filter_profile", "ssh_filter_profile",
             "ips_voip_filter", "videofilter_profile", "virtual_patch_profile", "voip_profile", "waf_profile"),
        ),
        "address6_templates": _source_rows(
            config.address6_templates,
            ("name", "vdom", "ip6", "subnet_segment_count", "fabric_object", "segments"),
        ),
        "ips_settings": _source_rows(config.ips_settings, ("vdom", "ips_packet_quota", "packet_log_history")),
        "kmip_servers": _source_rows(
            config.kmip_servers,
            ("name", "vdom", "interface", "interface_select_method", "source_ip", "source_port",
             "username", "password_configured", "ssl_min_proto_version", "server_identity_check", "server_list"),
        ),
        "kerberos_keytabs": _source_rows(
            config.kerberos_keytabs,
            ("name", "vdom", "principal", "ldap_server", "pac_data", "keytab_configured"),
        ),
        "router_settings": _source_rows(config.router_settings, ("vdom", "hostname", "show_filter")),
        "sdn_proxies": _source_rows(
            config.sdn_proxies,
            ("name", "vdom", "type", "server", "server_port", "username", "password_configured"),
        ),
        "on_demand_sniffers": _source_rows(
            config.on_demand_sniffers,
            ("name", "vdom", "interface", "hosts", "ports", "protocols", "max_packet_count",
             "non_ip_packet", "advanced_filter"),
        ),
        "affinity_interrupts": _source_rows(
            config.affinity_interrupts,
            ("id", "interrupt", "affinity_cpumask", "default_affinity_cpumask"),
        ),
        "serial_ports": _source_rows(config.serial_ports, ("name",)),
        "firewall_regions": _source_rows(config.firewall_regions, ("id", "name", "city")),
        "vendor_macs": _source_rows(config.vendor_macs, ("id", "name", "mac_number", "obsolete")),
        "system_global": [_source_details(item) for item in config.system_global],
        "system_settings": [_source_details(item) for item in config.system_settings],
        "system_ike": [_source_details(item) for item in config.system_ike],
        "dhcp6_servers": [_source_details(item) for item in config.dhcp6_servers],
        "virtual_switches": [_source_details(item) for item in config.virtual_switches],
        "physical_switches": [_source_details(item) for item in config.physical_switches],
        "system_dns": [_source_details(item) for item in config.system_dns],
        "system_ntp": [_source_details(item) for item in config.system_ntp],
        "ha_config": [_source_details(item) for item in config.ha_config],
        "snmp_sysinfo": [_source_details(item) for item in config.snmp_sysinfo],
        "snmp_communities": [_source_details(item) for item in config.snmp_communities],
        "snmp_users": [_source_details(item) for item in config.snmp_users],
        "fortiguard": [_source_details(item) for item in config.fortiguard],
        "router_bgp": [_source_details(item) for item in config.router_bgp],
        "router_ospf": [_source_details(item) for item in config.router_ospf],
        "router_ospf6": [_source_details(item) for item in config.router_ospf6],
        "router_rip": [_source_details(item) for item in config.router_rip],
        "policy_routes": [_source_details(item) for item in config.policy_routes],
        "prefix_lists": [_source_details(item) for item in config.prefix_lists],
        "route_maps": [_source_details(item) for item in config.route_maps],
        "aspath_lists": [_source_details(item) for item in config.aspath_lists],
        "community_lists": [_source_details(item) for item in config.community_lists],
        "router_multicast": [_source_details(item) for item in config.router_multicast],
        "system_ipam": [{**_source_details(item), "rules": [
            {**_source_details(rule), "pool_resolution": resolve_ipam_pool(item, rule.pool)} for rule in item.rules
        ]} for item in config.system_ipam],
        "system_netflow": [_source_details(item) for item in config.system_netflow],
        "fortiextenders": [_source_details(item) for item in config.fortiextenders],
        "proxy_policies": [{**_source_details(item), "address_resolution": resolve_proxy_address_refs(derived.references, item)} for item in config.proxy_policies],
        "proxy_addresses": [_source_details(item) for item in config.proxy_addresses],
        "auth_policies": [_source_details(item) for item in config.auth_policies],
        "traffic_shapers": [_source_details(item) for item in config.traffic_shapers],
        "ldb_monitors": [_source_details(item) for item in config.ldb_monitors],
        "virtual_servers": _source_rows(
            (item for item in config.vips if item.type == "server-load-balance" or item.realservers),
            ("name", "vdom", "type", "status", "extip", "extintf", "extport", "server_type", "ldb_method", "monitor", "realservers", "comment"),
        ),
        "antivirus_profiles": [_source_details(item) for item in config.antivirus_profiles],
        "antivirus_settings": [_source_details(item) for item in config.antivirus_settings],
        "webfilter_profiles": [
            {**_source_details(item),
             "ftgd_wf_options": (item.ftgd_wf.options if item.ftgd_wf else item.ftgd_options),
             "ftgd_wf_overrides": (item.ftgd_wf.overrides if item.ftgd_wf else item.ftgd_ovrd),
             "ftgd_wf_exempt_quota": item.ftgd_wf.exempt_quota if item.ftgd_wf else None,
             "ftgd_wf_rate_image_urls": item.ftgd_wf.rate_image_urls if item.ftgd_wf else None}
            for item in config.webfilter_profiles
        ],
        "webfilter_search_engines": [_source_details(item) for item in config.webfilter_search_engines],
        "icap_profiles": [_source_details(item) for item in config.icap_profiles],
        "virtual_patch_profiles": [_source_details(item) for item in config.virtual_patch_profiles],
        "fctems": [_source_details(item) for item in config.fctems],
        "ssh_settings": [_source_details(item) for item in config.ssh_settings],
        "ssh_local_cas": [_source_details(item) for item in config.ssh_local_cas],
        "ssh_local_keys": [_source_details(item) for item in config.ssh_local_keys],
        "urlfilter_tables": [_source_details(item) for item in config.urlfilter_tables],
        "dns_domain_filter_tables": [_source_details(item) for item in config.dns_domain_filter_tables],
        "webfilter_local_categories": [_source_details(item) for item in config.webfilter_local_categories],
        "webfilter_local_ratings": [_source_details(item) for item in config.webfilter_local_ratings],
        "webfilter_overrides": [_source_details(item) for item in config.webfilter_overrides],
        "dnsfilter_profiles": [_dnsfilter_profile_details(config, item, dns_tables) for item in config.dnsfilter_profiles],
        "application_lists": [_source_details(item) for item in config.application_lists],
        "file_filter_profiles": [_source_details(item) for item in config.file_filter_profiles],
        "emailfilter_profiles": [_source_details(item) for item in config.emailfilter_profiles],
        "voip_profiles": [_source_details(item) for item in config.voip_profiles],
        "waf_profiles": [_source_details(item) for item in config.waf_profiles],
        "ssl_ssh_profiles": [_ssl_ssh_profile_details(derived.references, item) for item in config.ssl_ssh_profiles],
        "dlp_profiles": [_source_details(item) for item in config.dlp_profiles],
        "dlp_dependencies": [_source_details(item) for item in config.dlp_dependencies],
        "automation_stitches": [_source_details(item) for item in config.automation_stitches],
        "automation_triggers": [_source_details(item) for item in config.automation_triggers],
        "automation_actions": [_source_details(item) for item in config.automation_actions],
        "ldap_servers": [_source_details(item) for item in config.ldap_servers],
        "radius_servers": [_source_details(item) for item in config.radius_servers],
        "tacacs_servers": [_source_details(item) for item in config.tacacs_servers],
        "fsso_servers": [_source_details(item) for item in config.fsso_servers],
        "multicast_addresses": [_source_details(item) for item in config.multicast_addresses],
        "multicast_policies": [
            {**_source_details(item),
             "srcaddr_resolution": list(derived.multicast_policy_references.get((item.vdom or "root", item.policy_id), {}).get("srcaddr", ())),
             "dstaddr_resolution": list(derived.multicast_policy_references.get((item.vdom or "root", item.policy_id), {}).get("dstaddr", ()))}
            for item in config.multicast_policies
        ],
        "fsso_pollings": [_source_details(item) for item in config.fsso_pollings],
        "fortitokens": [_source_details(item) for item in config.fortitokens],
        "user_settings": [_source_details(item) for item in config.user_settings],
        "password_policies": [_source_details(item) for item in config.password_policies],
        "system_password_policies": [_source_details(item) for item in config.system_password_policies],
        "wireless_vaps": [_source_details(item) for item in config.wireless_vaps],
        "wireless_wtps": [_source_details(item) for item in config.wireless_wtps],
        "wtp_profiles": [_source_details(item) for item in config.wtp_profiles],
        "wids_profiles": [_source_details(item) for item in config.wids_profiles],
        "managed_switches": [_source_details(item) for item in config.managed_switches],
        "managed_switch_ports": _managed_switch_port_rows(config, derived),
        "managed_switch_relationships": [
            {
                "source_id": edge.source_id,
                "relationship_type": edge.relationship_type,
                "configured_name": edge.configured_name,
                "target_id": edge.target_id,
                "resolution": edge.resolution,
                "evidence": edge.evidence,
                "fortilink_interface": edge.fortilink_interface,
                "target_vlan_id": edge.target_vlan_id,
                "operational_status": edge.operational_status,
                "vdom": edge.vdom,
            }
            for edge in derived.managed_switch_topology.edges
        ],
        "fortilink_settings": [
            {
                **_source_details(item),
                "fortilink_interface_resolution": (
                    "Scope not established" if item.vdom is None else
                    resolve_scoped_reference(derived.references, kind=ReferenceKind.INTERFACE, vdom=item.vdom, name=item.fortilink)[0]
                ),
                "relationship_evidence": "explicit switch-controller fortilink-settings binding",
            }
            for item in config.fortilink_settings
        ],
        "syslog_settings": [_source_details(item) for item in config.syslog_settings],
        "fortianalyzer_settings": [_source_details(item) for item in config.fortianalyzer_settings],
        "log_fortiguard_settings": [_source_details(item) for item in config.log_fortiguard_settings],
        "log_memory_settings": [_source_details(item) for item in config.log_memory_settings],
        "log_disk_settings": [_source_details(item) for item in config.log_disk_settings],
        "log_settings": [_source_details(item) for item in config.log_settings],
        "log_threat_weights": [_source_details(item) for item in config.log_threat_weights],
        "system_storages": [_source_details(item) for item in config.system_storages],
        "local_in_policies": [_source_details(item) for item in config.local_in_policies],
        "certificates": _source_rows(
            config.certificates,
            ("name", "store", "vdom", "ca_identifier", "comments", "source", "source_ip",
             "range", "scep_url", "private_key_configured", "password_configured"),
        ),
        "saml_servers": [_source_details(item) for item in config.saml_servers],
        "guest_users": [_source_details(item) for item in config.guest_users],
        "switch_port_policies": [_source_details(item) for item in config.switch_port_policies],
        "switch_8021x_policies": [{**_source_details(item), "reference_resolution": resolve_switch_8021x_refs(derived.references, item)} for item in config.switch_8021x_policies],
        "switch_local_access_policies": [_source_details(item) for item in config.switch_local_access_policies],
        "switch_lldp_profiles": [_source_details(item) for item in config.switch_lldp_profiles],
        "switch_qos_policies": [_source_details(item) for item in config.switch_qos_policies],
        "switch_vlan_policies": [_source_details(item) for item in config.switch_vlan_policies],
    }

    vdoms = sorted(
        {
            row["vdom"]
            for rows in (
                interfaces,
                address_groups,
                services,
                service_groups,
                schedules,
                schedule_groups,
                policies,
                security_policies,
                protocol_options,
                per_ip_shapers,
                routes,
                vpn_tunnels,
                vpn_phase2_rows,
                policy_vpn_phase1_rows,
                policy_vpn_phase2_rows,
                nac_policies,
                validation_rows,
                unresolved,
                *source_sections.values(),
            )
            for row in rows
            if row.get("vdom")
        } | {item.vdom for item in config.addresses if item.vdom}
    )

    evidence_summary, evidence_sections = (
        _source_evidence(
            extracted, include_commands=include_source_commands, include_inventory=not defer_details,
            source_coverage=source_coverage,
        )
        if extracted is not None
        else ({}, {})
    )
    meta = extracted.source_metadata if extracted is not None else None
    address_kind_counts = Counter(
        classify_address(item, fortios_version=meta.fortios_version if meta else None).address_kind.value
        for item in config.addresses
    )
    address_scope_counts = Counter(str(item.vdom or "<unscoped>") for item in config.addresses)
    source_meta_dict = (
        {
            "fortios_version": meta.fortios_version,
            "hardware_model": meta.hardware_model,
            "firmware_build": meta.firmware_build,
            "serial_number": meta.serial_number,
        }
        if meta is not None
        else {}
    )
    lifecycle_result = evaluate_fortigate_lifecycle(
        meta.hardware_model if meta is not None else None,
        meta.fortios_version if meta is not None else None,
        serial_raw=meta.serial_number if meta is not None else None,
        cache_only=True,
    )
    return {
        "vendor": "fortigate",
        "summary": {
            **evidence_summary,
            "source_metadata": source_meta_dict,
            "lifecycle": build_fortigate_lifecycle_card(lifecycle_result),
            "top_level_sections": top_level_sections,
            "objects": _object_counts(config),
            "address_inventory": {
                "total": len(config.addresses),
                "loaded": len(config.addresses),
                "by_kind": dict(address_kind_counts),
                "by_scope": dict(address_scope_counts),
                "completeness": "unknown",
            },
            "validation": {
                "issue_count": len(validation_rows),
                "severity_counts": dict(severity_counts),
            },
            "vdoms": vdoms,
            "scopes": vdoms,
        },
        "sections": {
            **evidence_sections,
            **source_sections,
            "interfaces": interfaces,
            "interface_topology": _interface_topology_rows(
                interfaces,
                vpn_tunnels,
            ),
            "addresses": addresses,
            "address_groups": address_groups,
            "services": services,
            "service_groups": service_groups,
            "schedules": schedules,
            "schedule_groups": schedule_groups,
            "policies": policies,
            "central_snat": [item.model_dump(mode="json", exclude={"raw_extra"}) for item in config.central_snat],
            "security_policies": security_policies,
            "protocol_options": protocol_options,
            "per_ip_shapers": per_ip_shapers,
            "nat": nat_rows,
            "routes": routes,
            "vpn_inspector": build_fortigate_vpn_inspector(config, derived),
            "vpn_tunnels": vpn_tunnels,
            "vpn_phase2": vpn_phase2_rows,
            "policy_vpn_phase1": policy_vpn_phase1_rows,
            "policy_vpn_phase2": policy_vpn_phase2_rows,
            "ssl_vpn_realms": ssl_vpn_realms,
            "ssl_vpn_bookmarks": ssl_vpn_bookmarks,
            "nac_policies": nac_policies,
            "validation": validation_rows,
            "unresolved_references": unresolved,
        },
    }
