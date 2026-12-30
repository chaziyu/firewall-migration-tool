"""Read-only presentation helpers shared by FortiGate preview and Excel."""
from collections import Counter, defaultdict

from fwmigrate.source_reporting.address_presentation import project_address
from .address_semantics import classify_address
from .model.identity.endpoint import FGFCTEMSEntry
from .model.network.sdwan import FGSDWANHealthCheck, FGSDWANMember, FGSDWANService, FGSDWANSettings
from .relationships.topology.context import TopologyBuildContext, build_topology_context
from .relationships.topology.sdwan import (
    SDWANSettingsIndex,
    build_sdwan_settings_index,
    resolve_sdwan_member_zone,
)
from .transform.policies import effective_policy_action
from .security.extraction import sanitize_source_attributes


def credential_presence(value: bool | None) -> str:
    return "Not explicitly configured" if value is None else "Yes" if value else "Explicitly unset"


def policy_positions(policies):
    """Actual configured sequence within each VDOM, independent of policy ID."""
    positions = defaultdict(int)
    for policy in policies:
        scope = policy.vdom or "root"
        positions[scope] += 1
        yield policy, positions[scope]


def policy_decision(policy):
    return {
        "effective_action": effective_policy_action(policy.action),
        "action_origin": "Explicit" if "action" in policy.explicit_fields else "FortiOS default",
        "effective_status": policy.status or "enable",
        "status_origin": "Explicit" if "status" in policy.explicit_fields else "FortiOS default",
    }


def address_report_records(addresses, version=None):
    """Stream the canonical address value, classification and occurrence identity."""
    occurrences = defaultdict(int)
    for item in addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        occurrence = occurrences[key]
        occurrences[key] += 1
        metadata = project_address(
            vendor="fortigate",
            identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
            name=item.name, scope_id=item.vdom, source_section=section, source_path=None,
            source_type=item.type, configured_family=item.address_family,
            semantics=classify_address(item, fortios_version=version),
            selector_interface=item.interface, associated_interface=item.associated_interface,
        )
        # Only supply a semantic default in the displayed value. The source
        # selector and explicit field set remain unchanged.
        value = address_value(item)
        if (item.subnet is None and metadata["source_value"] is None
                and metadata["effective_vendor_type"] == "ipmask"
                and metadata["normalized_value"] == "0.0.0.0/0"
                and metadata["definition_status"] == "valid"):
            value = metadata["normalized_value"]
        yield item, value, metadata


def policy_nat_entries(config, derived):
    counts = Counter((item.vdom, item.policy_id) for item in config.firewall.firewall_policies)
    grouped = defaultdict(list)
    for item in derived.nat:
        grouped[(item.vdom, item.policy_id)].append(item)
    return counts, grouped


def policy_nat_review(key, counts, entries):
    if key[1] is None or counts[key] != 1:
        return ['Ambiguous policy identity; NAT entries were not joined.']
    reasons = [reason for item in entries for reason in item.issues]
    if len(entries) > 1:
        reasons.append('Multiple NAT modes: ' + ', '.join(item.translation_type for item in entries))
    return reasons


def address_value(item):
    selectors = {
        'geography': ('country',),
        'dynamic': ('sub-type', 'sdn', 'sdn-addr-type', 'sdn-tag', 'filter', 'clearpass-spt',
                    'fsso-group', 'obj-type', 'obj-id', 'obj-tag', 'tag-type', 'tag-detection-level',
                    'hw-model', 'hw-vendor', 'os', 'sw-version', 'organization', 'tenant',
                    'epg-name', 'policy-group', 'node-ip-only'),
        'interface-subnet': ('interface', 'subnet-name'),
        'mac': ('macaddr',),
        'route-tag': ('route-tag',),
    }
    if item.type in selectors:
        raw = sanitize_source_attributes(item.raw_extra, preserve_keys=True)
        configured = [f'{key}={raw[key]}' for key in selectors[item.type]
                      if key in raw and raw[key] not in (None, '', [], {})]
        return '; '.join(configured) if configured else f'Unknown: {item.type} selector not explicitly configured'
    values = {
        key: value for key, value in (
            ('subnet', item.subnet), ('ip6', item.ip6),
            ('iprange', f'{item.start_ip or "?"}-{item.end_ip or "?"}'
             if item.start_ip is not None or item.end_ip is not None else None),
            ('fqdn', item.fqdn), ('wildcard', item.wildcard),
            ('wildcard-fqdn', item.wildcard_fqdn),
        ) if value is not None
    }
    # FortiOS explicitly selects the representation with type. No default type
    # is supplied for absent source fields.
    selected = {'ipmask': 'subnet', 'ipprefix': 'ip6', 'iprange': 'iprange', 'fqdn': 'fqdn',
                'wildcard': 'wildcard'}.get(item.type)
    if item.type is not None and selected is None:
        return f'Unsupported address type: {item.type}'
    if selected in values:
        return values[selected]
    if selected is not None:
        return f'Unknown: {item.type} selector not explicitly configured'
    if len(values) == 1:
        return next(iter(values.values()))
    if len(values) > 1:
        return 'Ambiguous: ' + '; '.join(f'{key}={value}' for key, value in values.items())
    return None



def fctems_configuration_state(item: FGFCTEMSEntry) -> str:
    """Describe explicit connector evidence, not live registration or connectivity."""
    if item.server and item.server.strip():
        return "Server specified"
    if item.raw_extra or item.id is None:
        return "Review required"
    if item.explicit_fields or item.access_key_configured or item.name:
        return "Partial configuration"
    if item.source_has_content:
        # Unset-only or otherwise unmodeled structural evidence is not an empty slot.
        return "Review required"
    # Preserve directly constructed models with non-default values as well.
    if any(getattr(item, field) not in (None, "", [], {}, False)
           for field in type(item).model_fields
           if field not in {"id", "raw_extra", "explicit_fields", "unset_fields", "source_scope", "source_key", "source_parents", "source_has_content"}):
        return "Partial configuration"
    return "Empty slot"


def fctems_inventory_counts(items) -> dict[str, int]:
    states = Counter(fctems_configuration_state(item) for item in items)
    return {
        "source_slots": len(items),
        "empty_slots": states["Empty slot"],
        "reportable_entries": len(items) - states["Empty slot"],
        "server_specified": states["Server specified"],
        "partial_configuration": states["Partial configuration"],
        "review_required": states["Review required"],
    }


def email_alert_records(config):
    """Keep SMTP transport and alert settings separately scoped in one report section."""
    for path, name, items in (
        ("alertemail setting", "Alert Settings", config.system.email_alert_settings),
        ("system email-server", "SMTP Server", config.system.email_servers),
    ):
        for item in items:
            yield path, name, item


def replacement_message_rows(records):
    """Project customized source evidence only; empty templates stay in diagnostics."""
    for record in records:
        parts = record.source_path.split(maxsplit=3)
        if len(parts) < 3 or parts[:2] != ["system", "replacemsg"] or not record.commands:
            continue
        name = record.object_name or (parts[3].strip('"') if len(parts) > 3 else None)
        if not name:
            continue
        # Use the sanitized source inventory, not unsanitized CLI or HTML rendering.
        values = sanitize_source_attributes(record.values, preserve_keys=True)
        yield {
            "name": name, "category": parts[2], "vdom": record.vdom,
            "source_path": record.source_path, "extraction_status": "SOURCE_ONLY",
            "format": values.get("format"), "header": values.get("header"),
            "settings": values,
            "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }


def sdwan_rule_values(
    sdwan: FGSDWANSettings,
    rule: FGSDWANService,
    order: int,
    version: str | None,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    """Shared configured intent; never infer live selection or load balance."""
    mode = rule.mode
    origin = "Explicit" if mode is not None else "Not reported"
    # A documented default is a candidate, not evidence of live configuration.
    raw_keys = {key.replace("-", "_") for key in rule.raw_extra}
    explicit = {key.replace("-", "_") for key in rule.explicit_fields}
    if mode is None and "mode" not in explicit and not any(
        key == "mode" or key.endswith("_mode") for key in raw_keys
    ) and version in {"7.4.6", "7.6.3"}:
        mode, origin = "manual", "Documented default"
    strategy = {
        "manual": "Manual", "priority": "Best Quality", "sla": "Lowest Cost (SLA)",
        "load-balance": "Maximize Bandwidth (legacy)",
    }.get(mode, mode) if mode else None
    return {
        "source_order": order, "steering_strategy": strategy, "mode_origin": origin,
        "mode_reference": (
            f"https://docs.fortinet.com/document/fortigate/{version}/cli-reference/838040159/config-system-sdwan"
            if origin == "Documented default" else None
        ),
        "resolved_members": sdwan_member_labels(
            sdwan,
            rule.priority_members,
            index=_sdwan_index(sdwan, topology_context),
        ),
        "load_balance": rule.load_balance,
    }


def sdwan_member_labels(
    sdwan: FGSDWANSettings,
    member_ids: list[int] | None,
    *,
    index: SDWANSettingsIndex | None = None,
) -> list[str]:
    settings_index = index if index is not None else build_sdwan_settings_index(sdwan)
    result = []
    for seq in member_ids or ():
        matches = settings_index.members_by_id.get(seq, ())
        if len(matches) == 1 and matches[0].interface:
            result.append(f"{matches[0].interface} (#{seq})")
        else:
            status = "ambiguous" if len(matches) > 1 else "unresolved"
            result.append(f"#{seq} ({status})")
    return result


def sdwan_health_values(
    sdwan: FGSDWANSettings,
    health: FGSDWANHealthCheck,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    settings_index = _sdwan_index(sdwan, topology_context)
    # A health check with multiple targets cannot be represented by target #1.
    target = health.sla[0] if len(health.sla) == 1 else None
    return {
        "resolved_members": sdwan_member_labels(sdwan, health.members, index=settings_index)
        if health.members and health.members != [0] else [],
        "latency": health.latency_threshold if health.latency_threshold is not None
        else target.latency_threshold if target else None,
        "jitter": health.jitter_threshold if health.jitter_threshold is not None
        else target.jitter_threshold if target else None,
        "packetloss": health.packetloss_threshold if health.packetloss_threshold is not None
        else target.packetloss_threshold if target else None,
        "sla_target_count": len(health.sla),
    }


def sdwan_member_values(
    config,
    topology,
    sdwan: FGSDWANSettings,
    member: FGSDWANMember,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    """Resolve exact same-VDOM interface and VPN ancestry without guessing by name."""
    scope = sdwan.vdom
    if topology_context is None:
        interfaces = [item for item in config.network.interfaces
                      if scope is not None and item.vdom == scope and item.name == member.interface]
        tops = [item for item in topology.interfaces
                if scope is not None and item.vdom == scope and item.name == member.interface]
        vpns = [item for item in topology.vpns
                if scope is not None and item.vdom == scope and item.name == member.interface]
    else:
        key = (scope, member.interface or "")
        interfaces = topology_context.interfaces_by_scope_name.get(key, ()) if scope is not None else ()
        tops = topology_context.interface_topology_by_scope_name.get(key, ()) if scope is not None else ()
        vpns = topology_context.vpn_topology_by_scope_name.get(key, ()) if scope is not None else ()
    interface = interfaces[0] if len(interfaces) == 1 else None
    top = tops[0] if len(tops) == 1 else None
    vpn = vpns[0] if len(vpns) == 1 else None
    ambiguous = len(interfaces) > 1 or len(tops) > 1 or len(vpns) > 1
    zone, resolution = resolve_sdwan_member_zone(
        sdwan,
        member,
        index=_sdwan_index(sdwan, topology_context),
    )
    return {
        "effective_zone": zone if resolution in {"Default", "Explicit"} else None,
        "zone_resolution": resolution,
        "interface_resolution": "Ambiguous" if ambiguous else "Resolved" if interface or vpn else "Unresolved",
        "link_type": None if ambiguous else "IPsec" if vpn else top.kind if top else interface.type if interface else None,
        "addressing_mode": interface.mode if interface and not ambiguous else None,
        "interface_alias": interface.alias if interface and not ambiguous else None,
        "estimated_upstream_bandwidth": interface.estimated_upstream_bandwidth if interface and not ambiguous else None,
        "estimated_downstream_bandwidth": interface.estimated_downstream_bandwidth if interface and not ambiguous else None,
        "vpn_underlay": vpn.attached_interface if vpn and not ambiguous else None,
        "physical_interfaces": list((vpn or top).physical_interfaces) if (vpn or top) and not ambiguous else [],
        "aggregate": (vpn or top).aggregate if (vpn or top) and not ambiguous else None,
    }


_INTERFACE_TYPE_LABELS = {
    "physical": "Physical",
    "vlan": "VLAN",
    "aggregate": "Aggregate",
    "redundant": "Redundant",
    "tunnel": "IPsec",
    "ipsec": "IPsec",
    "loopback": "Loopback",
    "switch": "Switch",
    "hard-switch": "Switch",
    "software-switch": "Software switch",
    "vap-switch": "VAP switch",
    "wl-mesh": "Mesh",
    "emac-vlan": "EMAC VLAN",
}


def _sdwan_index(
    sdwan: FGSDWANSettings,
    topology_context: TopologyBuildContext | None,
) -> SDWANSettingsIndex:
    if topology_context is not None:
        return topology_context.sdwan_index(sdwan)
    return build_sdwan_settings_index(sdwan)

_ADDRESSING_MODE_LABELS = {
    "pppoe": "PPPoE",
    "dhcp": "DHCP",
}


def _format_interface_type(
    link_type: str | None,
    addressing_mode: str | None = None,
    *,
    is_vpn: bool = False,
) -> str:
    """Return a concise human-readable type combining link type and addressing mode."""
    if is_vpn:
        return "IPsec"
    raw_type = (link_type or "").strip().lower()
    base = _INTERFACE_TYPE_LABELS.get(raw_type, link_type.strip() if link_type else "Interface")
    raw_mode = (addressing_mode or "").strip().lower()
    mode_label = _ADDRESSING_MODE_LABELS.get(raw_mode)
    if mode_label and mode_label.lower() != base.lower():
        return f"{base} / {mode_label}"
    return base


def _resolve_scoped_interface(
    config,
    topology,
    scope: str | None,
    name: str | None,
    *,
    topology_context: TopologyBuildContext | None = None,
):
    """Resolve an exact same-VDOM interface and its topology entry without guessing."""
    if not scope or not name:
        return None, None, False
    key = (scope, name)
    if topology_context is None:
        interfaces = [item for item in config.network.interfaces if item.vdom == scope and item.name == name]
        tops = [item for item in topology.interfaces if item.vdom == scope and item.name == name]
    else:
        interfaces = topology_context.interfaces_by_scope_name.get(key, ())
        tops = topology_context.interface_topology_by_scope_name.get(key, ())
    ambiguous = len(interfaces) > 1 or len(tops) > 1
    if ambiguous:
        return None, None, True
    return (
        interfaces[0] if interfaces else None,
        tops[0] if tops else None,
        False,
    )


def _format_ip_cidr(value: str | None) -> str | None:
    """Normalize 'IP MASK' strings into CIDR notation; preserve unparseable values verbatim."""
    if not value or not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return None
    parts = text.split()
    if len(parts) == 2:
        import ipaddress
        try:
            return str(ipaddress.ip_interface(f"{parts[0]}/{parts[1]}"))
        except ValueError:
            return text
    return text


def _format_zone_relationship(member_count: int) -> str:
    if member_count == 0:
        return "No members"
    return "1 member" if member_count == 1 else f"{member_count} members"


def sdwan_topology_rows(config, derived, sdwan: FGSDWANSettings, owner_id: str) -> list[dict]:
    """Project configured SD-WAN network connectivity into a recursive tree.

    Includes zones, members, VPN underlays, physical parents, and aggregate
    members. Rules, health checks, and consumer references remain in their
    dedicated subsections and Excel sheets.
    """
    topology_context = getattr(derived, "topology_context", None)
    if topology_context is None:
        topology_context = build_topology_context(config)
        topology_context.bind_interface_topology(derived.topology)
    sdwan_index = topology_context.sdwan_index(sdwan)

    rows = []

    def add(
        name,
        kind,
        relation,
        resolution,
        parent=None,
        evidence=None,
        target=None,
        *,
        ip=None,
        gateway=None,
        addressing_mode=None,
        vlan_id=None,
        issues=None,
    ):
        identity = f"{owner_id}:{len(rows)}"
        rows.append({
            "id": identity,
            "parent_id": parent,
            "name": name,
            "kind": kind,
            "relationship": relation,
            "resolution": resolution,
            "target": target,
            "vdom": sdwan.vdom,
            "evidence": evidence,
            "ip": _format_ip_cidr(ip),
            "gateway": gateway,
            "addressing_mode": addressing_mode,
            "vlan_id": vlan_id,
            "issues": list(issues) if issues else [],
        })
        return identity

    def add_interface_ancestry(start_name: str, parent_id: str, first_relation: str, *, include_self: bool, visited: set[str]):
        if not start_name or start_name in visited:
            return
        iface, top, ambiguous = _resolve_scoped_interface(
            config,
            derived.topology,
            sdwan.vdom,
            start_name,
            topology_context=topology_context,
        )
        if ambiguous:
            add(
                start_name,
                "Interface",
                first_relation,
                "Ambiguous",
                parent_id,
                evidence="Multiple same-VDOM matches",
                issues=["Ambiguous same-VDOM interface"],
            )
            return
        raw_type = top.kind if top else (iface.type if iface else None)
        mode = iface.mode if iface else None
        ip = iface.ip if iface else None
        top_issues = list(top.issues) if top and top.issues else []
        current_parent = parent_id
        next_visited = visited | {start_name}
        if include_self:
            kind_label = _format_interface_type(raw_type, mode)
            resolution = "Reported" if (iface or top) else "Unresolved"
            current_parent = add(
                start_name,
                kind_label,
                first_relation,
                resolution,
                parent_id,
                evidence=raw_type,
                ip=ip,
                addressing_mode=mode,
                vlan_id=getattr(iface, "vlanid", None) if iface else None,
                issues=top_issues if top_issues else (["Unresolved interface"] if resolution == "Unresolved" else None),
            )
        # Walk direct parent (e.g. VLAN / PPPoE -> physical or aggregate parent).
        direct_parent = (top.parent if top else None) or (iface.interface if iface else None)
        if direct_parent and direct_parent not in next_visited:
            add_interface_ancestry(direct_parent, current_parent, "Physical parent", include_self=True, visited=next_visited)
        # Expand aggregate/redundant members when no parent hides them.
        members = (top.members if top and top.members else None) or (
            tuple(iface.members) if iface and iface.members and (raw_type in {"aggregate", "redundant"}) else ()
        )
        for member_name in members:
            if member_name and member_name not in next_visited:
                add_interface_ancestry(member_name, current_parent, "Aggregate member", include_self=True, visited=next_visited)

    zone_ids = {}
    zone_rows = {}
    zone_member_counts: dict[str, int] = {}
    for zone in sdwan.zones:
        status = "Resolved" if len(sdwan_index.zones_by_name.get(zone.name, ())) == 1 else "Ambiguous"
        identity = add(
            zone.name,
            "Zone",
            "No members",
            status,
            issues=["Duplicate zone definition"] if status == "Ambiguous" else None,
        )
        if status == "Resolved":
            zone_ids[zone.name] = identity
            zone_rows[zone.name] = rows[-1]

    unmatched = None
    for member in sdwan.members:
        values = sdwan_member_values(
            config,
            derived.topology,
            sdwan,
            member,
            topology_context=topology_context,
        )
        effective_zone = values["effective_zone"]
        parent = zone_ids.get(effective_zone)
        if parent is None:
            if unmatched is None:
                unmatched = add("Unresolved membership", "Group", "Review", "Unresolved")
            parent = unmatched
        else:
            zone_member_counts[effective_zone] = zone_member_counts.get(effective_zone, 0) + 1

        iface, top, ambiguous = _resolve_scoped_interface(
            config,
            derived.topology,
            sdwan.vdom,
            member.interface,
            topology_context=topology_context,
        )
        is_vpn = values["link_type"] == "IPsec"
        kind_label = _format_interface_type(
            values["link_type"],
            values["addressing_mode"],
            is_vpn=is_vpn,
        )
        member_issues = []
        if values["zone_resolution"] in {"Ambiguous", "Unresolved"}:
            member_issues.append(f"Zone {values['zone_resolution'].lower()}")
        if values["interface_resolution"] in {"Ambiguous", "Unresolved"}:
            member_issues.append(f"Interface {values['interface_resolution'].lower()}")
        if top and top.issues:
            member_issues.extend(top.issues)

        identity = add(
            f"{member.interface or 'Unreported interface'} (#{member.seq_num})",
            kind_label,
            "Member",
            values["zone_resolution"],
            parent,
            evidence=values["link_type"],
            ip=iface.ip if iface and not ambiguous else None,
            gateway=member.gateway,
            addressing_mode=values["addressing_mode"],
            vlan_id=getattr(iface, "vlanid", None) if iface and not ambiguous else None,
            issues=member_issues,
        )

        visited = {member.interface} if member.interface else set()
        if values["vpn_underlay"]:
            add_interface_ancestry(values["vpn_underlay"], identity, "VPN underlay", include_self=True, visited=visited)
        elif member.interface and not ambiguous:
            add_interface_ancestry(member.interface, identity, "Physical parent", include_self=False, visited=set())

    for zone_name, row in zone_rows.items():
        row["relationship"] = _format_zone_relationship(zone_member_counts.get(zone_name, 0))

    by_parent = {}
    for row in rows:
        by_parent.setdefault(row["parent_id"], []).append(row)

    def flatten(parent, depth=0):
        for row in by_parent.get(parent, ()):
            yield {**row, "depth": depth}
            yield from flatten(row["id"], depth + 1)

    return list(flatten(None))
