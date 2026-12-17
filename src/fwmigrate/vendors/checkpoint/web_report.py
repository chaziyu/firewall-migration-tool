"""Explicit, secret-safe Check Point presentation projection."""

from __future__ import annotations

from dataclasses import fields
from enum import Enum
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from fwmigrate.sanitization.secret_redaction import (
    REDACTED_PLACEHOLDER,
    _RAW_TEXT_KEYS,
    _normalize_kebab_key,
    is_sensitive_key,
    sanitize_raw_text,
)
from fwmigrate.analysis.traffic.checkpoint_route_lookup import gateway_context
from .export.excel_schema import SOURCE_SHEETS
from .object_evidence import object_id, address_definition
from .relationships.references import CPResolvedReference, iter_rule_references

if TYPE_CHECKING:
    from .source_report import CheckPointSourceResult

_PRIMITIVES = frozenset((str, int, float, bool))


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(field.name for field in fields(cls))


@lru_cache(maxsize=4096)
def _key_meta(key: str) -> tuple[bool, bool, bool]:
    norm = _normalize_kebab_key(key)
    return norm.endswith(("configured", "present")), is_sensitive_key(key), norm in _RAW_TEXT_KEYS


def _sanitize_raw_projected(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_raw_text(value)
    if isinstance(value, list):
        return [_sanitize_raw_projected(item) for item in value]
    return value


def _project_dict(value: dict[Any, Any]) -> dict[str, Any]:
    has_generator_id = "gid" in value
    projected: dict[str, Any] = {}
    for raw_key, item in value.items():
        key_str = raw_key if type(raw_key) is str else str(raw_key)
        if has_generator_id and key_str.lower() == "sid" and type(item) is int:
            projected[key_str] = item
            continue
        is_flag, sensitive, is_raw_text = _key_meta(key_str)
        if isinstance(item, bool) and is_flag:
            projected[key_str] = item
        elif sensitive:
            projected[key_str] = REDACTED_PLACEHOLDER
        else:
            child = _project(item)
            projected[key_str] = _sanitize_raw_projected(child) if is_raw_text else child
    return projected


def _project(value: Any) -> Any:
    value_type = type(value)
    if value is None or value_type in _PRIMITIVES:
        return value
    if isinstance(value, Enum):
        return value.value
    if value_type is dict or isinstance(value, dict):
        return _project_dict(value)
    if value_type is list or value_type is tuple or value_type is set or isinstance(value, (list, tuple, set)):
        return [_project(item) for item in value]
    if hasattr(value, "model_dump"):
        return _project_dict(value.model_dump(mode="python", by_alias=False))
    if hasattr(value_type, "__dataclass_fields__"):
        return _project_dict({name: getattr(value, name) for name in _dataclass_field_names(value_type)})
    return str(value)


def _refs(values):
    return [_project(v) for v in values or ()]


def _build_gaia_sections(config: Any, source_inventory: tuple[Any, ...], ref_names) -> dict[str, list[dict[str, Any]]]:
    """Project Gaia OS, user, RBA, and service records into standard web preview section buckets."""
    out: dict[str, list[dict[str, Any]]] = {}

    admins = [
        {
            "name": u.name,
            "uid": u.uid,
            "gid": u.gid,
            "home": u.home,
            "shell": u.shell,
            "roles": ref_names(u.roles),
            "access_mechanisms": list(u.access_mechanisms or ()),
            "password_configured": bool(u.raw_extra.get("password_configured")),
            "scope": u.domain,
            "source_plane": u.source_plane,
        }
        for u in config.gaia_users
    ]
    if admins:
        out["administrators"] = admins

    roles = [
        {
            "name": r.name,
            "all_features": r.all_features,
            "read_write_features": list(r.read_write_features or ()),
            "read_only_features": list(r.read_only_features or ()),
            "virtual_system_access": list(r.virtual_system_access or ()),
            "permissions": list(r.permissions or ()),
            "scope": r.domain,
        }
        for r in config.gaia_rba_roles
    ]
    if roles:
        out["admin_roles"] = roles

    tacacs_servers: list[dict[str, Any]] = []
    system_global: list[dict[str, Any]] = []
    system_dns: list[dict[str, Any]] = []
    system_ntp: list[dict[str, Any]] = []
    system_password_policies: list[dict[str, Any]] = []
    snmp_sysinfo: list[dict[str, Any]] = []
    snmp_users: list[dict[str, Any]] = []
    syslog_settings: list[dict[str, Any]] = []
    scp_server_profiles: list[dict[str, Any]] = []
    inventory_rows: list[dict[str, Any]] = []

    for item in source_inventory:
        obj_type = getattr(item, "object_type", None)
        if obj_type == "gaia-show-evidence":
            continue
        values = dict(getattr(item, "values", {}) or {})
        inventory_rows.append({
            "type": obj_type,
            "name": getattr(item, "name", None),
            "source_plane": getattr(item, "source_plane", None),
            "command": getattr(item, "command", None),
            "details": _project(values),
        })

        if obj_type == "gaia-aaa":
            auth_order = list(values.get("auth_order") or ())
            for srv in values.get("tacacs_servers") or ():
                tacacs_servers.append({
                    "name": f"tacacs-{srv.get('id')}",
                    "server": srv.get("host"),
                    "timeout": srv.get("timeout"),
                    "key_configured": bool(srv.get("key_configured")),
                    "auth_order": auth_order,
                })
        elif obj_type == "gaia-system":
            system_global.append({
                "hostname": values.get("hostname"),
                "management_interface": values.get("management_interface"),
                "timezone": values.get("timezone"),
                "version": values.get("gaia_db_version"),
                "admintimeout": values.get("web_session_timeout"),
                "admin_port": values.get("http_port"),
                "admin_sport": values.get("https_port"),
                "telnet_enabled": values.get("telnet_enabled"),
                "tls_enabled": values.get("tls_enabled"),
                "tls_supported": values.get("tls_supported"),
                "arp_cache_size": values.get("arp_cache_size"),
                "arp_validity_timeout": values.get("arp_validity_timeout"),
                "banner_configured": values.get("banner_configured"),
                "motd_configured": values.get("motd_configured"),
                "expert_password_configured": values.get("expert_password_configured"),
                "grub_password_configured": values.get("grub_password_configured"),
            })
        elif obj_type == "gaia-dns":
            resolvers = list(values.get("resolvers") or ())
            system_dns.append({
                "mode": values.get("mode"),
                "primary": resolvers[0] if resolvers else None,
                "secondary": resolvers[1] if len(resolvers) > 1 else None,
                "resolvers": resolvers,
            })
        elif obj_type == "gaia-ntp":
            preferred = values.get("preferred")
            servers = list(values.get("servers") or ())
            if servers:
                for srv in servers:
                    system_ntp.append({
                        "server": srv.get("server"),
                        "preferred": preferred,
                        "type": srv.get("type"),
                        "version": srv.get("version"),
                    })
            elif preferred:
                system_ntp.append({"preferred": preferred})
        elif obj_type == "gaia-pwcontrol":
            system_password_policies.append({
                "minimum_length": values.get("minlen"),
                "hashing_algorithm": values.get("hashing-algorithm"),
                "minscore": values.get("minscore"),
                "history": values.get("history"),
                "history_len": values.get("history_len"),
                "expiry": values.get("expiry"),
                "nonuse_days": values.get("nonuse_days"),
                "tally_max": values.get("tally_max"),
                "tally_time": values.get("tally_time"),
            })
        elif obj_type == "gaia-snmp":
            snmp_sysinfo.append({
                "version": values.get("version"),
                "mode": values.get("mode"),
                "location": values.get("syslocation"),
                "trap_user": values.get("trap_user"),
                "traps_polling_frequency": values.get("traps_polling_frequency"),
                "trap_receivers": values.get("trap_receivers"),
                "ro_users": values.get("ro_users"),
                "enabled_traps": values.get("enabled_traps"),
            })
            for u in values.get("v3_users") or ():
                snmp_users.append({
                    "name": u.get("name"),
                    "security_level": u.get("seclvl"),
                    "auth_proto": u.get("auth_proto"),
                    "auth_pwd_configured": bool(u.get("auth_key_configured")),
                    "priv_proto": u.get("priv_proto"),
                    "priv_pwd_configured": bool(u.get("priv_key_configured")),
                })
        elif obj_type == "gaia-syslog":
            send_audit = values.get("send_audit_to_mgmt")
            for idx, srv in enumerate(values.get("remote_servers") or (), 1):
                syslog_settings.append({
                    "syslog_name": f"remote-{idx}",
                    "server": srv.get("host"),
                    "port": srv.get("port"),
                    "mode": srv.get("protocol"),
                    "selector": srv.get("selector"),
                    "send_audit_to_mgmt": send_audit,
                })
        elif obj_type == "gaia-backup-scheduled":
            scp_server_profiles.append({
                "name": getattr(item, "name", None),
                "type": values.get("type"),
                "ip": values.get("ip"),
                "username": values.get("username"),
                "upload_path": values.get("upload_path"),
                "password_configured": bool(values.get("password_configured")),
                "created": values.get("created"),
                "updated": values.get("updated"),
            })

    for key, rows in (
        ("tacacs_servers", tacacs_servers),
        ("system_global", system_global),
        ("system_dns", system_dns),
        ("system_ntp", system_ntp),
        ("system_password_policies", system_password_policies),
        ("snmp_sysinfo", snmp_sysinfo),
        ("snmp_users", snmp_users),
        ("syslog_settings", syslog_settings),
        ("scp_server_profiles", scp_server_profiles),
        ("source_inventory", inventory_rows),
    ):
        if rows:
            out[key] = rows

    return out


def build_checkpoint_preview(
    result: CheckPointSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    config, derived = result.config, result.derived

    def ref_names(values):
        return [label for value in values or () if (label :=
                (value if isinstance(value, str) else getattr(value, "name", None) or getattr(value, "uid", None)))]

    # Build direct reference occurrences once per report request, and only
    # when a section needs them. Never infer references by matching names.
    incoming = None

    def incoming_for(item):
        nonlocal incoming
        if incoming is None:
            incoming = {}
            def add(owner, field, target, reference):
                if target is None:
                    return
                edge = {"source_name": owner.name or owner.uid,
                        "scope_id": owner.domain_uid or owner.domain,
                        "reference_field": field, "configured_name": reference,
                        "reference_type": owner.object_type or type(owner).__name__,
                        "resolution_status": "resolved"}
                incoming.setdefault(id(target), []).append(edge)
            for owner, field, resolution in iter_rule_references(config, derived.references):
                if isinstance(resolution, CPResolvedReference):
                    add(owner, field, resolution.target, resolution.reference)
            for edge in derived.references.memberships:
                if edge.status == "resolved":
                    add(edge.owner, edge.source_field, edge.resolved_target, edge.member_reference)
        return incoming.get(id(item), [])

    def reference_fields(item):
        references = incoming_for(item)
        return {"incoming_references": references, "reference_count": len(references),
                "reference_coverage": "collected direct references only"}

    def build_policy_rows() -> list[dict[str, Any]]:
        positions = {id(rule): position for position, rule in enumerate(config.access_rules)}
        occurrences = {}
        for entry in derived.policy_traversal.entries:
            key = id(entry.source_rule)
            occurrences[key] = occurrences.get(key, 0) + 1
        rows: list[dict[str, Any]] = []
        for entry in derived.policy_traversal.entries:
            rule = entry.source_rule
            action_list = ref_names((rule.action,)) if rule.action is not None else ()
            inline_list = ref_names((rule.inline_layer,)) if rule.inline_layer is not None else ()
            rows.append(_project_dict({
                "policy_id": entry.rule_order,
                "object_id": (object_id("access_rules", rule, positions[id(rule)])
                              if occurrences[id(rule)] == 1 and id(rule) in positions else None),
                "name": entry.rule_name,
                "source_addresses": ref_names(rule.source),
                "destination_addresses": ref_names(rule.destination),
                "services": ref_names((*(rule.service or ()), *(rule.services_and_applications or ()))),
                "action": action_list[0] if action_list else None,
                "source_order": entry.rule_order,
                "package": entry.package_name,
                "layer": entry.layer_name,
                "section": entry.section_name,
                "inline_layer": inline_list[0] if inline_list else None,
                "inline_depth": entry.inline_depth,
                "traversal_position": entry.traversal_position,
                "domain": entry.domain,
                "scope": entry.domain,
                "rule_uid": entry.rule_uid,
                "package_uid": entry.package_uid,
                "layer_uid": entry.layer_uid,
                "parent_rule_uid": entry.parent_rule_uid,
                "section_path": list(entry.section_path),
                "enabled": rule.enabled,
                "vpn": ref_names(rule.vpn),
                "track": next(iter(ref_names((rule.track,))), None),
                "time": ref_names(rule.time),
                "install_on": ref_names(rule.install_on),
                "content": ref_names(rule.content),
                "source_negate": rule.source_negate,
                "destination_negate": rule.destination_negate,
                "service_negate": rule.service_negate,
                "content_negate": rule.content_negate,
                "comments": rule.comments,
                "source_plane": rule.source_plane,
                "review": [_project(i) for i in entry.issues],
            }))
        return rows

    def build_addresses_rows():
        addresses = []
        address_kinds = {"hosts": "ip_host", "networks": "ip_subnet", "address_ranges": "ip_range",
                         "dns_domains": "fqdn", "wildcard_addresses": "ip_wildcard",
                         "dynamic_addresses": "dynamic", "updatable_objects": "vendor_specific"}
        for field in ("hosts", "networks", "address_ranges", "dns_domains", "wildcard_addresses", "dynamic_addresses", "updatable_objects"):
            for position, item in enumerate(getattr(config, field)):
                ipv4 = next((getattr(item, key, None) for key in
                             ("ip_address", "ipv4_address", "network", "subnet4", "ipv4_address_first") if getattr(item, key, None) is not None), None)
                ipv6 = next((getattr(item, key, None) for key in ("ipv6_address", "subnet6") if getattr(item, key, None) is not None), None)
                other = next((getattr(item, key, None) for key in
                              ("ipv4_address_first", "fqdn", "domain_name", "wildcard") if getattr(item, key, None) is not None), None)
                address_family = "Dual Stack" if ipv4 is not None and ipv6 is not None else "IPv6" if ipv6 is not None else "IPv4" if ipv4 is not None else None
                _, normalized, _ = address_definition(field, item)
                addresses.append({"name": item.name, "value": ipv4 or ipv6 or other,
                    "object_id": object_id(field, item, position), "normalized_value": normalized,
                    "ipv4_value": ipv4, "ipv6_value": ipv6, "type": field, "address_kind": address_kinds[field],
                    "ipv4_mask_length": item.mask_length4, "ipv4_range_end": item.ipv4_address_last,
                    "ipv6_mask_length": item.mask_length6,
                    "address_family": address_family,
                    "scope": item.domain_uid or item.domain, "domain": item.domain, "uid": item.uid, "domain_uid": item.domain_uid,
                    "object_type": item.object_type, "comments": item.comments,
                    "tags": item.tags, "nat_settings": _project(item.nat_settings),
                    "is_sub_domain": getattr(item, "is_sub_domain", None),
                    **reference_fields(item), "review": []})
        return addresses

    def build_address_groups_rows():
        address_groups = [{"name": item.name, "members": ref_names(item.members), "exclude_members": [],
                           "scope": item.domain_uid or item.domain, "uid": item.uid, "domain": item.domain,
                           "object_id": object_id("groups", item, position),
                           **reference_fields(item)} for position, item in enumerate(config.groups)]
        address_groups.extend({"name": item.name, "members": ref_names((item.include,)),
                               "exclude_members": ref_names((item.except_,)), "scope": item.domain_uid or item.domain,
                               "uid": item.uid, "domain": item.domain, **reference_fields(item),
                               "object_id": object_id("groups_with_exclusion", item, position)}
                              for position, item in enumerate(config.groups_with_exclusion))
        return address_groups

    def build_services_rows():
        services = [{"name": item.name, "protocol": item.protocol or item.ip_protocol,
                     "port": item.port, "source_port": item.source_port, "scope": item.domain_uid or item.domain,
                     "uid": item.uid, "domain": item.domain, **reference_fields(item)}
                    for item in config.services]
        return services

    def build_service_groups_rows():
        service_groups = [{"name": item.name, "members": ref_names(item.members), "scope": item.domain_uid or item.domain,
                           "uid": item.uid, "domain": item.domain, **reference_fields(item)}
                          for item in config.service_groups]
        return service_groups

    def build_nat_rows():
        nat = [{"source_kind": v.source_kind, "source_owner": v.owner_name or v.source_name,
                "translation_classification": v.translation_method, "original_source": _refs(v.original_source),
                "original_destination": _refs(v.original_destination), "translated_source": _refs(v.translated_source),
                "translated_destination": _refs(v.translated_destination),
                "original_service": _refs(v.original_service),
                "translated_service": _refs(v.translated_service) if v.translated_service is not None else None,
                "rule_order": v.rule_order, "enabled": v.enabled, "scope": v.domain,
                "package": v.package_name, "package_uid": v.package_uid,
                "source_uid": v.source_uid, "owner_uid": v.owner_uid,
                "install_on": _refs(v.install_on), "auto_generated": v.auto_generated,
                "effective_precedence": v.effective_precedence,
                "reconciled_owner_uid": v.reconciled_owner_uid,
                "reconciled_rule_uids": list(v.reconciled_rule_uids),
                "issues": [_project(i) for i in v.issues]}
               for v in derived.nat.views]
        return nat

    def build_vpn_inspector_rows():
        # Community inspector is a configured association view, not an IPsec
        # tunnel health report. Keep unresolved or standalone VTIs visible.
        vpn_inspector = []
        for view in derived.vpn_views.views:
            community = view.community_source
            vpn_inspector.append({
                "name": view.community_name or (view.vtis[0].name if view.vtis else None),
                "scope": (community.domain_uid or community.domain) if community else
                         ((view.vtis[0].domain_uid or view.vtis[0].domain) if view.vtis else None),
                "community_type": view.community_type,
                "community_uid": view.community_uid,
                "gateways": ref_names(view.member_gateways),
                "clusters": ref_names(view.member_clusters),
                "interoperable_devices": ref_names(view.member_interoperable_devices),
                "centers": ref_names(view.center_members),
                "satellites": ref_names(view.satellite_members),
                "vpn_domains": ref_names(view.vpn_domains),
                "vtis": ref_names(view.vtis),
                "encryption_method": getattr(community, "encryption_method", None),
                "ike_properties": _project(view.ike_properties),
                "ipsec_properties": _project(view.ipsec_properties),
                "route_based": view.route_based,
                "operational_status": "Not collected",
                "issues": [_project(issue) for issue in view.issues],
                **(reference_fields(community) if community else {}),
            })
        return vpn_inspector

    builders = {
        "policies": build_policy_rows, "addresses": build_addresses_rows,
        "address_groups": build_address_groups_rows, "services": build_services_rows,
        "service_groups": build_service_groups_rows, "nat": build_nat_rows,
        "checkpoint_vpn_inspector": build_vpn_inspector_rows,
    }
    if detail_section in builders:
        return {"rows": _project(builders[detail_section]())}

    address_fields = ("hosts", "networks", "address_ranges", "dns_domains",
                      "wildcard_addresses", "dynamic_addresses", "updatable_objects")
    deferred_source_fields = {*address_fields, "groups", "groups_with_exclusion",
                              "services", "service_groups", "access_rules", "nat_rules"}
    source = {field: ([] if defer_details and field in deferred_source_fields
                      else [_project(item) for item in getattr(config, field)])
              for field in SOURCE_SHEETS.values()}
    section_counts = {
        "addresses": sum(len(getattr(config, field)) for field in address_fields),
        "address_groups": len(config.groups) + len(config.groups_with_exclusion),
        "services": len(config.services), "service_groups": len(config.service_groups),
        "policies": len(derived.policy_traversal.entries), "nat": len(derived.nat.views),
        "checkpoint_vpn_inspector": len(derived.vpn_views.views),
    }

    nat = [] if defer_details else build_nat_rows()
    traversal = [] if defer_details else [{"package": e.package_name, "layer": e.layer_name, "section": e.section_name,
                  "rule": e.rule_name, "source_rule_order": e.rule_order,
                  "derived_traversal_position": e.traversal_position, "parent_rule": e.parent_rule_uid,
                  "inline_depth": e.inline_depth, "issues": [_project(i) for i in e.issues]}
                 for e in derived.policy_traversal.entries]
    interfaces = [{"device": v.device_name, "device_kind": v.device_kind, "interface": v.interface_name,
                  "resolved_zone": v.resolved_zone_name, "zone_assignment_source": v.zone_assignment_source,
                  "management_source_present": v.management_source_present, "gaia_source_present": v.gaia_source_present,
                  "issues": [_project(i) for i in v.issues]} for v in derived.interface_views.views]
    vpn = [{"vpn_community": v.community_name, "community_type": v.community_type,
            "gateways": _refs(v.member_gateways), "clusters": _refs(v.member_clusters),
            "interoperable_devices": _refs(v.member_interoperable_devices), "centers": _refs(v.center_members),
            "satellites": _refs(v.satellite_members), "vpn_domains": _refs(v.vpn_domains),
            "vtis": _refs(v.vtis), "route_based": v.route_based,
            "community_uid": v.community_uid,
            "scope": (getattr(v.community_source, "domain_uid", None) or getattr(v.community_source, "domain", None)),
            "encryption_method": getattr(v.community_source, "encryption_method", None),
            "ike_properties": _project(v.ike_properties),
            "ipsec_properties": _project(v.ipsec_properties),
            "issues": [_project(i) for i in v.issues]}
           for v in derived.vpn_views.views]
    vpn_inspector = [] if defer_details else build_vpn_inspector_rows()
    interfaces = [{"name": v.interface_name, "display_name": v.interface_name,
                   "kind": getattr(v.management_source, "interface_type", None) or v.device_kind,
                   "device_kind": v.device_kind,
                   "ip": [value for value in (v.explicit_ipv4, v.explicit_ipv6) if value],
                   "zone": [v.resolved_zone_name] if v.resolved_zone_name else [],
                   "status": getattr(v.gaia_source, "state", None),
                   "device_uid": v.device_uid,
                   "parent": getattr(v.gaia_source, "parent_interface", None),
                   "tag": getattr(v.gaia_source, "vlan_id", None),
                   "aggregate_members": getattr(v.gaia_source, "bond_members", None),
                   "bond_mode": getattr(v.gaia_source, "bond_mode", None),
                   "anti_spoofing": getattr(v.management_source, "anti_spoofing", None),
                   "topology": v.topology,
                   "ipv4_mask_length": getattr(v.gaia_source, "mask_length", None),
                   "management_ipv4_mask_length": getattr(v.management_source, "ipv4_mask_length", None),
                   "scope": (getattr(v.management_source or v.gaia_source, "domain_uid", None)
                             or getattr(v.management_source or v.gaia_source, "domain", None)),
                   "device": v.device_name or getattr(v.gaia_source, "gateway", None),
                   "gateway_uid": getattr(v.gaia_source, "gateway_uid", None),
                   "gateway_context": gateway_context(v.gaia_source) if v.gaia_source else None,
                   "cluster_member": getattr(v.gaia_source, "cluster_member", None),
                   "zone_assignment_source": v.zone_assignment_source,
                   "management_source_present": v.management_source_present,
                   "gaia_source_present": v.gaia_source_present, "review": [_project(i) for i in v.issues]}
                  for v in derived.interface_views.views]
    # Only link unambiguous, explicitly declared parent interfaces on the same device.
    # Preserve all flat inventory rows, including conflicting source records.
    topology_rows = []
    topology_keys = {}
    for index, row in enumerate(interfaces):
        owner = (row.get("scope"), row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
                 row.get("cluster_member"))
        key = (*owner, row.get("name"))
        topology_keys.setdefault(key, []).append(index)
        topology_rows.append({**row, "topology_id": f"checkpoint-interface:{index}",
                              "topology_parent_id": None})
    for index, row in enumerate(topology_rows):
        owner = (row.get("scope"), row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
                 row.get("cluster_member"))
        if not owner[1] or not row.get("parent"):
            continue
        candidates = topology_keys.get((*owner, row["parent"]), [])
        if len(candidates) == 1 and candidates[0] != index:
            row["topology_parent_id"] = topology_rows[candidates[0]]["topology_id"]
    # Bond membership is a separate explicit relationship. Only assign a parent
    # when the member has exactly one candidate bond and no existing parent.
    bond_parents = {}
    for index, row in enumerate(topology_rows):
        owner = (row.get("scope"), row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
                 row.get("cluster_member"))
        if not owner[1]:
            continue
        for member in row.get("aggregate_members") or ():
            candidates = topology_keys.get((*owner, member), [])
            if len(candidates) == 1 and candidates[0] != index:
                bond_parents.setdefault(candidates[0], set()).add(row["topology_id"])
    for index, parents in bond_parents.items():
        row = topology_rows[index]
        if len(parents) == 1 and not row["topology_parent_id"] and not row.get("parent"):
            row["topology_parent_id"] = next(iter(parents))
    by_id = {row["topology_id"]: row for row in topology_rows}
    for row in topology_rows:
        seen = {row["topology_id"]}
        parent_id = row["topology_parent_id"]
        while parent_id:
            if parent_id in seen:
                row["topology_parent_id"] = None
                break
            seen.add(parent_id)
            parent_id = by_id[parent_id]["topology_parent_id"]
    child_counts = {}
    for row in topology_rows:
        parent_id = row["topology_parent_id"]
        if parent_id:
            child_counts[parent_id] = child_counts.get(parent_id, 0) + 1
    for row in topology_rows:
        row["topology_child_count"] = child_counts.get(row["topology_id"], 0)
        depth = 0
        parent_id = row["topology_parent_id"]
        while parent_id:
            depth += 1
            parent_id = by_id[parent_id]["topology_parent_id"]
        row["topology_depth"] = depth
    addresses = [] if defer_details else build_addresses_rows()
    address_groups = [] if defer_details else build_address_groups_rows()
    services = [] if defer_details else build_services_rows()
    service_groups = [] if defer_details else build_service_groups_rows()
    schedules = [{"name": item.name, "value": _project(item), "scope": item.domain}
                 for item in (*config.times, *config.time_groups)]
    policies = [] if defer_details else build_policy_rows()
    routes = []
    for route in config.gaia_static_routes:
        for hop in route.next_hops or (None,):
            routes.append({"route_id": route.name, "destination": route.ipv4_destination or route.ipv6_destination,
                           "gateway": hop.gateway if hop else None, "device": hop.interface if hop else None,
                           "distance": hop.priority if hop else None,
                           "priority": hop.priority if hop else None,
                           "next_hop_type": hop.next_hop_type if hop else None,
                           "next_hop_enabled": hop.enabled if hop else None,
                           "enabled": route.enabled,
                           "blackhole": hop.blackhole if hop else None,
                           "reject": hop.reject if hop else None,
                           "monitored_ip": hop.monitored_ip if hop else None,
                           "gateway_owner": route.gateway, "gateway_uid": route.gateway_uid,
                           "gateway_context": gateway_context(route), "cluster_member": route.cluster_member,
                           "status": "DISABLED" if route.enabled is False else "EXTRACTED",
                           "address_family": route.address_family, "scope": route.domain_uid or route.domain,
                           "source_plane": route.source_plane})
    validation = [_project(item) for item in result.validation.issues]
    unresolved = [{"source_kind": getattr(item.source, "object_type", None),
                   "source_name": getattr(item.source, "name", None), "source_field": item.source_field,
                   "reference": item.reference, "status": item.status,
                   "expected_kinds": [kind.value for kind in item.expected_kinds], "scope": item.scope}
                  for item in derived.broken_references]
    unsupported_inventory = [
        item for item in result.source_inventory
        if getattr(item, "object_type", None) != "gaia-show-evidence"
    ]
    scopes = sorted({item.domain for field in SOURCE_SHEETS.values() for item in getattr(config, field)
                     if getattr(item, "domain", None)} |
                    ({result.scope.selected_domain} if result.scope.selected_domain else set()))
    sections = {"interfaces": interfaces, "interface_topology": topology_rows,
                "addresses": addresses, "address_groups": address_groups,
                "services": services, "service_groups": service_groups,
                "schedules": schedules, "policies": policies, "nat": nat,
                "routes": routes, "vpn_tunnels": vpn, "vpn_phase2": [],
                "checkpoint_vpn_inspector": vpn_inspector,
                "validation": [{"severity": row.get("severity"), "domain": row.get("category"),
                                "object_name": row.get("object_name"), "field": row.get("field"),
                                "message": row.get("message"), "scope": row.get("scope")}
                               for row in validation],
                "unresolved_references": unresolved}
    # Promote existing typed records; source state remains unchanged.
    for key, field in (
        ("policy_packages", "policy_packages"), ("access_layers", "access_layers"),
        ("applications", "applications"), ("schedule_groups", "time_groups"),
        ("zones", "security_zones"), ("gateways", "gateways"), ("clusters", "clusters"),
        ("vpn_communities", "vpn_communities"), ("vpn_domains", "vpn_domains"), ("vtis", "vtis"),
        ("threat_profiles", "threat_profiles"), ("threat_rules", "threat_rules"),
        ("threat_exceptions", "threat_rule_exceptions"), ("threat_layers", "threat_layers"),
        ("https_inspection_rules", "https_inspection_rules"),
        ("management_users", "users"), ("user_groups", "user_groups"),
        ("access_roles", "access_roles"), ("management_administrators", "administrators"),
        ("permission_profiles", "permission_profiles"), ("dhcp_servers", "gaia_dhcp_servers"),
    ):
        records = getattr(config, field)
        if records:
            sections[key] = [{**_project(item), "scope": item.domain_uid or item.domain} for item in records]
    if result.collection:
        sections["collection_coverage"] = [{
            "command": item.command, "source_plane": item.source_plane,
            "scope": item.domain_uid or item.domain, "package": item.package,
            "layer": item.layer, "gateway": item.gateway,
            "status": item.status.value, "complete": item.complete,
            "error": item.error, "error_code": item.error_code,
        } for item in result.collection]
    for key, rows in _build_gaia_sections(config, result.source_inventory, ref_names).items():
        if rows:
            sections[key] = rows
    return {
        "vendor": "checkpoint",
        "deferred_sections": section_counts if defer_details else {},
        "summary": {
            "source_objects": sum(len(getattr(config, field)) for field in SOURCE_SHEETS.values()),
            "derived_views": section_counts["nat"] + section_counts["policies"] + len(interfaces) + len(vpn),
            "validation_findings": len(result.validation.issues),
            "incomplete_collections": len(derived.collection_incomplete),
            "source_inventory_evidence": len(result.source_inventory),
            "unsupported_source_inventory": len(unsupported_inventory),
            "scope_ambiguous": bool(getattr(result.scope, "ambiguous", False)),
            "capabilities": {"SD-WAN": "No direct R81.00 equivalent"},
            "derived_source_complete": {
                "nat": derived.nat_completeness.complete,
                "policy": derived.policy_completeness.complete,
                "interfaces": derived.interface_completeness.complete,
                "vpn": derived.vpn_completeness.complete,
            },
            "derived_source_coverage_unknown": {
                "nat": derived.nat_completeness.unknown,
                "policy": derived.policy_completeness.unknown,
                "interfaces": derived.interface_completeness.unknown,
                "vpn": derived.vpn_completeness.unknown,
            },
            "objects": {
                "interfaces": len(interfaces),
                **section_counts,
                "routes": len(routes),
            },
            "validation": {
                "issue_count": len(validation),
                "severity_counts": {
                    "error": sum(item.severity == "error" for item in result.validation.issues),
                    "warning": sum(item.severity == "warning" for item in result.validation.issues),
                },
            },
            "scopes": _project(scopes),
        },
        "collection": [_project(item) for item in result.collection],
        "scope": _project(result.scope),
        "source": source,
        "derived": {
            "nat": _project(nat),
            "policy_traversal": _project(traversal),
            "interfaces": _project(interfaces),
            "vpn": _project(vpn),
            "completeness": {
                "nat": _project(derived.nat_completeness),
                "policy": _project(derived.policy_completeness),
                "interfaces": _project(derived.interface_completeness),
                "vpn": _project(derived.vpn_completeness),
            },
            "unresolved_references": [_project(i) for i in derived.broken_references],
        },
        "validation": validation,
        "source_inventory": [_project(i) for i in result.source_inventory],
        "unsupported": {
            "inventory": [_project(i) for i in unsupported_inventory],
            "collections": [_project(i) for i in result.collection if not i.complete],
        },
        "source_metadata": _project(result.source_metadata),
        "sections": _project(sections),
    }


__all__ = ["build_checkpoint_preview"]
