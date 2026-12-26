"""Pair-specific completeness accounting for FortiGate to PAN-OS migration."""

from collections import Counter
import json

from ..fortigate_review_coverage import inventory_review_annotation, known_consumers, source_review_annotation, explicitly_disabled_ssl_vpn_scopes


# FortiGate source families that are extracted and preserved but are not currently
# represented by PANMigrationPlan. Track only source evidence, never suggested
# target objects or deployment recommendations.
_SOURCE_ONLY_FAMILIES = (
    ("central_snat", "central_snat"),
    ("wildcard_fqdns", "wildcard_fqdn"),
    ("ip_pools6", "ip_pool6"),
    ("vip_groups", "vip_group"),
    ("vips6", "vip6"),
    ("vip_groups6", "vip_group6"),
    ("security_policies", "security_policy"),
    ("protocol_options", "protocol_options"),
    ("per_ip_shapers", "per_ip_shaper"),
    ("session_helpers", "session_helper"),
    ("nac_policies", "nac_policy"),
    ("address6_templates", "address6_template"),
    ("ips_settings", "ips_settings"),
    ("kmip_servers", "kmip_server"),
    ("kerberos_keytabs", "kerberos_keytab"),
    ("router_settings", "router_settings"),
    ("sdn_proxies", "sdn_proxy"),
    ("on_demand_sniffers", "on_demand_sniffer"),
    ("affinity_interrupts", "affinity_interrupt"),
    ("serial_ports", "serial_port"),
    ("firewall_regions", "firewall_region"),
    ("vendor_macs", "vendor_mac"),
    ("ssl_vpn_realms", "ssl_vpn_realm"),
    ("ssl_vpn_clients", "ssl_vpn_client"),
    ("ssl_vpn_user_bookmarks", "ssl_vpn_user_bookmark"),
    ("ssl_vpn_user_group_bookmarks", "ssl_vpn_user_group_bookmark"),
    ("ssl_vpn_host_check_software", "ssl_vpn_host_check_software"),
    ("service_categories", "service_category"),
    ("ipsec_phase1", "ipsec_phase1"),
    ("ipsec_phase2", "ipsec_phase2"),
    ("ipsec_policy_phase1", "ipsec_policy_phase1"),
    ("ipsec_policy_phase2", "ipsec_policy_phase2"),
    ("schedule_groups", "schedule_group"),
    ("dhcp6_servers", "dhcp6_server"),
    ("proxy_policies", "proxy_policy"),
    ("local_in_policies", "local_in_policy"),
    ("multicast_policies", "multicast_policy"),
    ("shaping_policies", "shaping_policy"),
    ("dos_policies", "dos_policy"),
    ("local_users", "local_user"),
    ("user_groups", "user_group"),
    ("administrators", "administrator"),
    ("admin_profiles", "admin_profile"),
    ("ips_sensors", "ips_sensor"),
    ("profile_groups", "profile_group"),
    ("sdwans", "sdwan_settings"),
    ("ssl_vpn_settings", "ssl_vpn_settings"),
    ("ssl_vpn_portals", "ssl_vpn_portal"),
    ("external_resources", "external_resource"),
)

# Scope is based on the implemented planner families, not all parsed FortiOS
# configuration. Related unsupported native records remain visible.
_SCOPED_FAMILIES = frozenset({
    "central_snat", "wildcard_fqdns", "ip_pools6", "vip_groups", "vips6",
    "vip_groups6", "security_policies", "protocol_options", "per_ip_shapers",
    "session_helpers", "address6_templates", "ipsec_phase1", "ipsec_phase2",
    "ipsec_policy_phase1", "ipsec_policy_phase2", "schedule_groups",
    "dhcp6_servers", "proxy_policies", "local_in_policies", "multicast_policies",
    "shaping_policies", "dos_policies",
})
_SCOPED_PATHS = (
    "firewall address", "firewall address6", "firewall address6-template",
    "firewall addrgrp", "firewall addrgrp6", "firewall wildcard-fqdn",
    "firewall service", "firewall schedule", "firewall ippool", "firewall ippool6",
    "firewall vip", "firewall vip6", "firewall vipgrp", "firewall vipgrp6",
    "firewall policy", "firewall policy6", "firewall security-policy",
    "firewall proxy-policy", "firewall local-in-policy", "firewall multicast-policy",
    "firewall central-snat-map", "firewall profile-protocol-options",
    "firewall shaping-policy", "firewall shaper", "firewall DoS-policy",
    "router static", "router static6", "system interface", "system zone",
    "system switch-interface", "system virtual-switch", "system physical-switch",
    "system dhcp server", "system dhcp6 server", "system settings",
    "system session-helper", "system ike", "vpn ipsec",
)

def _selected_path(path, scope):
    if path == "firewall service category":
        return False
    if scope == "services":
        prefixes = ("firewall service",)
    elif scope in {"objects", "addresses"}:
        prefixes = ("firewall address", "firewall address6", "firewall address6-template",
                    "firewall addrgrp", "firewall addrgrp6", "firewall wildcard-fqdn",
                    "firewall proxy-address")
        if scope == "objects":
            prefixes += ("firewall service",)
    else:
        prefixes = _SCOPED_PATHS
    return any(path == prefix or path.startswith(prefix + " ") for prefix in prefixes)


def _outside_scope_record(scope, count):
    label = {"services": "Services", "objects": "Objects", "addresses": "Addresses"}.get(scope, "supported conversion")
    return {
        "status": "SOURCE_ONLY", "source_vdom": None, "source_kind": "source_section",
        "scope_excluded": True, "source_name": f"Outside selected {label} scope",
        "family": "source_sections", "target_object_type": None, "readiness": "UNSUPPORTED",
        "review_classification": "REFERENCE_ONLY", "source_record_count": count,
        "reason": "Configuration outside the selected conversion scope remains in Read Config. "
                  "This is not a complete firewall migration.",
    }


# Typed source reporting does not imply that this migration pair can render it.
_REPORT_ONLY_TYPED_PATHS = frozenset({
    "antivirus settings", "voip profile sip", "system ipam pools", "system ipam pools exclude",
    "system ipam rules", "switch-controller security-policy 802-1X",
    "switch-controller security-policy local-access", "firewall proxy-address",
})


# Native edit keys differ from descriptive labels. Keep these aligned with the
# FortiGate typed source inventory; singleton sections have no edit key.
_SOURCE_IDENTITY_FIELDS = {
    "central_snat": "policy_id",
    "security_policies": "policy_id",
    "session_helpers": "id",
    "affinity_interrupts": "id",
    "firewall_regions": "id",
    "vendor_macs": "id",
    "ssl_vpn_realms": "url_path",
    "ssl_vpn_user_bookmarks": "owner_name",
    "ssl_vpn_user_group_bookmarks": "owner_name",
    "ips_settings": None,
    "router_settings": None,
    "sdwans": None,
    "ssl_vpn_settings": None,
    "dhcp6_servers": "id",
    "proxy_policies": "policy_id",
    "local_in_policies": "policy_id",
    "multicast_policies": "policy_id",
    "shaping_policies": "policy_id",
    "dos_policies": "policy_id",
}


def _identity(item, index, family):
    # None may mean global or unavailable scope; neither establishes root.
    vdom = getattr(item, "vdom", None)
    field = _SOURCE_IDENTITY_FIELDS.get(family, "name")
    if field is None:
        return vdom, family
    value = getattr(item, field, None)
    if value in (None, ""):
        value = getattr(item, "raw_extra", {}).get(f"unparsed_{field}")
    return vdom, str(value) if value not in (None, "") else f"<unidentified:{index}>"


def build_migration_coverage(source, *, planned_vpn_sources=(), planned_vip_groups=(),
                             plan=None, options=None, source_inventory=None, scoped_only=False):
    """Return migration work that is preserved but not executable yet.

    This is deliberately FortiGate -> PAN-OS specific. It does not create a
    vendor-neutral model and it does not infer target configuration.
    """
    scope = getattr(options, 'conversion_settings', {}).get('planning_scope', 'full')
    scoped_only = scoped_only or scope != 'full'
    inventory_available = source_inventory is not None
    if source_inventory is not None and not isinstance(source_inventory, (tuple, list)):
        source_inventory = tuple(source_inventory)
    outside_count = 0
    if scoped_only and source_inventory is not None:
        selected_records = []
        for record in source_inventory:
            if _selected_path(record.source_path, scope):
                selected_records.append(record)
            elif record.object_name is not None or record.commands:
                outside_count += 1
        source_inventory = tuple(selected_records)
    unplanned = []
    if scope in {'services', 'objects', 'addresses'}:
        unplanned.extend(_unmodeled_source_records(source, source_inventory))
        if scope != 'services':
            for attribute, kind in (('wildcard_fqdns', 'wildcard_fqdn'), ('address6_templates', 'address6_template')):
                for index, item in enumerate(getattr(source, attribute, ()) or ()):
                    vdom, name = _identity(item, index, attribute)
                    unplanned.append({'status': 'SOURCE_ONLY', 'source_vdom': vdom,
                        'source_kind': kind, 'source_name': name, 'family': attribute,
                        'target_object_type': None, 'readiness': 'UNSUPPORTED',
                        'reason': 'This address definition requires manual target semantics.'})
        scope_complete = not unplanned
        unplanned.append(_outside_scope_record(scope, outside_count))
        return {'inventory_available': inventory_available, 'complete': False,
                'scope_complete': scope_complete, 'outside_scope_count': outside_count,
                'unplanned_count': len(unplanned), 'reference_only_count': 1,
                'counts': {'SOURCE_ONLY': len(unplanned)}, 'unplanned': unplanned}

    # Direct source evidence replaces the old recommendation engine. Outside
    # scope metadata is counted, not individually classified or indexed.
    consumers = known_consumers(source) if not scoped_only or getattr(source, "wildcard_fqdns", ()) or getattr(source, "vip_groups", ()) else {}
    disabled_ssl_vpn = explicitly_disabled_ssl_vpn_scopes(source, source_inventory) if not scoped_only else ()
    if plan is not None:
        unplanned.extend(_unplanned_interfaces(source, plan, options))
        unplanned.extend(_unplanned_zones(source, plan, options))
    unplanned.extend(_unplanned_ip_pools(source, plan))
    unplanned.extend(_unmodeled_source_records(source, source_inventory, consumers))
    if scoped_only and not inventory_available:
        # Direct planner callers may not have native inventory. Never claim
        # full migration coverage for known unselected typed families.
        outside_count = sum(len(getattr(source, attribute, ()) or ()) for attribute, _ in _SOURCE_ONLY_FAMILIES
                            if attribute not in _SCOPED_FAMILIES)

    central_rows = {(item.source_vdom or "root", item.source_policy_id)
                    for item in getattr(plan, "nat_rules", ()) if item.source_kind == "central_snat"
                    and item.source_policy_id is not None}
    for attribute, source_kind in _SOURCE_ONLY_FAMILIES:
        if scoped_only and attribute not in _SCOPED_FAMILIES:
            continue
        for index, item in enumerate(getattr(source, attribute, ()) or ()):
            if attribute == "central_snat" and (item.vdom or "root", item.policy_id) in central_rows:
                # Planned rows (including blocked ones) already appear in the review.
                continue
            vdom, name = _identity(item, index, attribute)
            if source_kind.startswith('ipsec_') and (vdom or 'root', source_kind, name) in planned_vpn_sources:
                continue
            represented_group = attribute == 'vip_groups' and (vdom, name) in planned_vip_groups
            group_comment = attribute == 'vip_groups' and item.comments is not None
            if represented_group and not group_comment:
                continue
            reason = "Source configuration is preserved but this migration pair has no executable planner coverage for it."
            if group_comment:
                reason = ("VIP-group comment requires manual metadata review; flattened VIP membership and traffic "
                          "commands do not preserve the source group's comment.")
                if not represented_group:
                    reason += " Group membership and consumer coverage also remain unresolved."
            elif attribute == 'session_helpers' and item.name is not None:
                reason = (f"FortiGate system session-helper entry {name!r} (helper type {item.name!r}) is preserved "
                          "but requires manual target application/helper review; no target commands are emitted.")
            unplanned.append({
                "status": "SOURCE_ONLY",
                "source_vdom": vdom,
                "source_kind": source_kind,
                "source_name": name,
                "family": attribute,
                "target_object_type": None,
                "readiness": "UNSUPPORTED",
                "reason": reason,
                **source_review_annotation(source_kind, vdom, name, consumers, disabled_ssl_vpn_scopes=disabled_ssl_vpn),
            })

    scope_complete = not unplanned
    if scoped_only and outside_count:
        unplanned.append(_outside_scope_record(scope, outside_count))
    unplanned.sort(key=lambda item: (
        item["status"],
        str(item["source_vdom"]).casefold(),
        str(item["source_kind"]).casefold(),
        str(item["source_name"]).casefold(),
    ))
    counts = Counter(item["status"] for item in unplanned)
    return {
        "inventory_available": inventory_available,
        "complete": scope_complete and not outside_count,
        "scope_complete": scope_complete,
        "outside_scope_count": outside_count,
        "unplanned_count": len(unplanned),
        "reference_only_count": sum(row.get("review_classification") == "REFERENCE_ONLY" for row in unplanned),
        "counts": {
            "SOURCE_ONLY": counts["SOURCE_ONLY"],
        },
        "unplanned": unplanned,
    }


def _unmodeled_source_records(source, inventory, consumers=None):
    """Account for native extraction evidence without exporting its values."""
    if inventory is None:
        return
    from fwmigrate.vendors.fortigate.extraction.coverage import (
        build_typed_source_identity_index, build_typed_source_inventory,
        extraction_status, find_typed_source_object, supports_path,
    )
    paths = {record.source_path for record in inventory}
    if not paths:
        return
    index = build_typed_source_identity_index(build_typed_source_inventory(source, source_paths=paths))
    for record in inventory:
        status = extraction_status(supports_path(record.source_path),
                                   find_typed_source_object(index, record), record)
        report_only = (record.source_path in _REPORT_ONLY_TYPED_PATHS
                       or record.source_path.startswith("waf profile signature ")
                       or record.source_path.startswith("waf profile constraint ")
                       or record.source_path == "waf profile signature")
        if status not in {'SOURCE_ONLY', 'MODEL_GAP'} and not (report_only and status != 'EMPTY_SECTION'):
            continue
        # Encode the complete native identity: repeated leaf names under
        # different sections/parents must remain separate review objects.
        name = json.dumps((record.cli_scope, record.source_path, *record.parent_objects, record.object_name),
                          ensure_ascii=False)
        annotation = inventory_review_annotation(record.source_path, record.parent_objects)
        if annotation.get('review_group', {}).get('family') == 'waf_profile':
            profile = annotation['review_group']['name']
            found = sorted((consumers or {}).get('waf_profile', {}).get((record.vdom, profile), ()))
            annotation['review_usage'] = 'REFERENCED' if found else 'UNKNOWN'
            annotation['review_consumers'] = found
            annotation['review_reason'] += (' Known direct references: ' + '; '.join(found[:8]) + '.') if found else ' Usage is unverified.'
        yield {'status': 'SOURCE_ONLY', 'source_vdom': record.vdom,
               'source_kind': 'source_section', 'source_name': name, 'family': 'source_sections',
               'target_object_type': None, 'readiness': 'UNSUPPORTED',
               'source_scope': record.cli_scope, 'source_path': record.source_path,
               'parent_objects': list(record.parent_objects), 'source_line': record.start_line_number,
               'extraction_status': status,
               **annotation,
               'reason': f'Preserved FortiGate section {record.source_path!r} ({record.cli_scope} scope) '
                         'is outside supported migration source coverage. Review or explicitly retire '
                         'this configuration; no target commands are emitted for this record.'}


def _unplanned_ip_pools(source, plan):
    """Track pool definitions through scoped NAT consumers, not names alone.

    Like interfaces, a pool with a corresponding plan is covered even if that
    plan is blocked: its rule status/warnings describe the remaining work.
    Split service rules and combined SNAT/DNAT retain the source policy ID.
    """
    policies = {}
    for policy in getattr(source, 'policies', ()):
        policies.setdefault((policy.vdom or 'root', policy.policy_id), []).append(policy)
    represented = set()
    for rule in getattr(plan, 'nat_rules', ()):
        if (rule.source_policy_id is None or not rule.translated_addresses
                or not rule.source_translation_type or rule.source_interface_address):
            continue
        owners = policies.get((rule.source_vdom or 'root', rule.source_policy_id), ())
        if len(owners) == 1:
            represented.update((owners[0].vdom or 'root', name) for name in owners[0].poolname or ())
    for pool in getattr(source, 'ip_pools', ()):
        vdom = pool.vdom or 'root'
        if (vdom, pool.name) in represented:
            continue
        yield {'status': 'SOURCE_ONLY', 'source_vdom': vdom, 'source_kind': 'ip_pool',
               'source_name': pool.name, 'family': 'ip_pools', 'target_object_type': None,
               'readiness': 'UNSUPPORTED',
               'reason': 'IPv4 IP-pool definition has no corresponding translated-address NAT plan. '
                         'Review its consumers or explicitly retire the definition; no standalone pool commands are emitted.'}


def _unplanned_zones(source, plan, options):
    represented = {(item.source_vdom or 'root', item.source_name) for item in plan.zones
                   if item.source_kind == 'zone'}
    represented.update((ref.source_vdom or 'root', ref.source_name) for item in plan.zones
                       for ref in item.source_contributors if ref.source_kind == 'zone')
    for zone in getattr(source, 'zones', ()):
        vdom = zone.vdom or 'root'
        if (vdom, zone.name) in represented:
            continue
        zone_mappings = getattr(options, 'zones', None)
        mappings = zone_mappings if zone_mappings is not None else getattr(options, 'interfaces', {})
        mapping = mappings.get(vdom, {}).get(zone.name)
        pending = not getattr(mapping, 'target_zone', None)
        yield {'status': 'SOURCE_ONLY', 'source_vdom': vdom, 'source_kind': 'zone',
               'source_name': zone.name, 'family': 'zone', 'target_object_type': None,
               'readiness': 'PENDING' if pending else 'UNSUPPORTED',
               'reason': 'Source zone is not represented by the current plan. Review its target zone '
                         'mapping and member interfaces; no zone commands are emitted for this record.'}


def _unplanned_interfaces(source, plan, options):
    interfaces = {(item.vdom or 'root', item.name): item for item in source.interfaces}
    planned = {(item.source_vdom or 'root', item.source_name): item for item in plan.interfaces}
    represented = set(planned)
    mappings = getattr(options, 'interfaces', {})
    excluded = set(getattr(options, 'conversion_settings', {}).get('excluded_interfaces', ()))
    for identity, source_interface in interfaces.items():
        parent = planned.get(identity)
        if ((source_interface.type or '').casefold() != 'aggregate' or parent is None
                or parent.interface_family != 'aggregate-ethernet'):
            continue
        for member in source_interface.members:
            mapping = mappings.get(identity[0], {}).get(member)
            target = getattr(mapping, 'target_interface', None)
            if target and target in parent.aggregate_members:
                represented.add((identity[0], member))
    for vdom, name in interfaces:
        if (vdom, name) in represented:
            continue
        mapping = mappings.get(vdom, {}).get(name)
        readiness = 'UNSUPPORTED'
        if f'{vdom}/{name}' in excluded:
            reason = 'Source interface is explicitly excluded from conversion; no interface commands are emitted.'
        elif not getattr(mapping, 'target_interface', None):
            readiness = 'PENDING'
            reason = ('Source interface has no approved target placement in this plan. '
                      'Review its interface and zone mappings and source support; no commands are emitted for this record.')
        else:
            reason = 'Source interface is not represented by the current interface plan; review its source support and parent relationships.'
        yield {'status': 'SOURCE_ONLY', 'source_vdom': vdom, 'source_kind': 'interface',
               'source_name': name, 'family': 'interface', 'target_object_type': None,
               'readiness': readiness, 'reason': reason}


__all__ = ["build_migration_coverage"]


def represented_vip_groups(source, plan, satisfied_keys):
    """Return satisfied membership/consumer groups; metadata coverage is separate."""
    from .planning.addresses import vip_group_addresses
    from .plan_dependencies import item_key
    result = set()
    policies_by_destination = {}
    for policy in source.policies:
        for name in dict.fromkeys(policy.dstaddr or ()):
            policies_by_destination.setdefault((policy.vdom or 'root', name), []).append(policy)
    security_by_source = {}
    for rule in plan.security_rules:
        security_by_source.setdefault((rule.source_vdom, rule.source_policy_id, rule.source_name), []).append(rule)
    vip_addresses = {}
    vip_rules = {}
    for collection, index in ((plan.addresses, vip_addresses), (plan.nat_rules, vip_rules)):
        for item in collection:
            if item.source_kind == 'vip':
                index.setdefault((item.source_vdom, item.source_name), []).append(item)
    for group in getattr(source, 'vip_groups', ()):
        vdom = group.vdom or 'root'
        members, warnings = vip_group_addresses(source, vdom, (group.name,))
        if warnings:
            continue
        consumers = policies_by_destination.get((vdom, group.name), ())
        if not consumers:
            continue
        required = [rule for policy in consumers for rule in security_by_source.get(
            (vdom, policy.policy_id, policy.name or str(policy.policy_id)), ())]
        if len(required) != len(consumers):
            continue
        complete = True
        for member in members:
            addresses = vip_addresses.get((vdom, member), ())
            rules = vip_rules.get((vdom, member), ())
            if len(addresses) != 1 or not rules:
                complete = False
            required.extend((*addresses, *rules))
        if complete and all(item_key(item) in satisfied_keys for item in required):
            result.add((vdom, group.name))
    return result
