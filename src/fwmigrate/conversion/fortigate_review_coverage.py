"""Conservative review annotations for FortiGate source inventory.

These are presentation evidence, never render dispositions or approval states.
Absence of a known consumer is not proof of absence of every consumer.
"""

from collections import defaultdict


_REFERENCE_PATHS = {
    "firewall service category": "Service organization metadata; no traffic-matching object is required.",
    "system np6xlite": "Fortinet-specific hardware acceleration configuration; not a target object.",
    "system np6": "Fortinet-specific hardware acceleration configuration; not a target object.",
    "system np7": "Fortinet-specific hardware acceleration configuration; not a target object.",
    "system federated-upgrade": "Fortinet firmware orchestration; use the target platform's management process.",
    "system federated-upgrade node-list": "Fortinet firmware orchestration inventory; not a target object.",
    "system replacemsg-image": "Source branding asset; retain for optional target customization.",
    "system custom-language": "Source language customization; retain for optional target customization.",
}


def inventory_review_annotation(path, parent_objects=()):
    """Classify only explicitly recognized non-executable inventory paths."""
    if path in _REFERENCE_PATHS:
        return {"review_classification": "REFERENCE_ONLY",
                "review_reason": _REFERENCE_PATHS[path],
                "review_group": {"family": "service_category" if path == "firewall service category" else "system", "name": path}}
    if path.startswith(("waf profile constraint ", "waf profile signature")) and parent_objects:
        return {"review_group": {"family": "waf_profile", "name": str(parent_objects[0])},
                "review_reason": "Review the parent WAF profile and its policy consumers; preserve nested settings as evidence."}
    return {}


def explicitly_disabled_ssl_vpn_scopes(source, inventory):
    """Positive disabled-state evidence, not a claim that every definition is unused."""
    if inventory is None:
        return set()
    native = defaultdict(list)
    for record in inventory:
        if record.source_path == "vpn ssl settings" and record.vdom is not None:
            native[record.vdom].append(record)
    typed = defaultdict(list)
    for settings in getattr(source, "ssl_vpn_settings", ()):
        typed[settings.vdom].append(settings)
    return {
        vdom for vdom, rows in typed.items()
        if vdom is not None and len(rows) == 1 and len(native.get(vdom, ())) == 1
        and rows[0].status == "disable" and "status" in rows[0].explicit_fields
        and not any("status" in key for key in rows[0].raw_extra)
    }


def _names(value):
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (tuple, list)):
        return tuple(name for name in value if isinstance(name, str))
    return ()


def known_consumers(source):
    """Build scoped positive reference evidence once; no negative-use inference."""
    addresses, portals, waf, vips, users = (defaultdict(set) for _ in range(5))
    for family in ("policies", "security_policies", "proxy_policies", "local_in_policies",
                   "multicast_policies", "shaping_policies", "dos_policies", "auth_policies"):
        for item in getattr(source, family, ()):
            vdom = getattr(item, "vdom", None)
            if vdom is None:
                continue
            name = str(getattr(item, "policy_id", None) or getattr(item, "name", None) or "?")
            consumer = f"{family}: {name}"
            for field in ("srcaddr", "dstaddr", "srcaddr6", "dstaddr6"):
                for ref in _names(getattr(item, field, None)):
                    addresses[vdom, ref].add(consumer)
                    vips[vdom, ref].add(consumer)
            for ref in _names(getattr(item, "waf_profile", None)):
                waf[vdom, ref].add(consumer)
            for field in ("groups", "fsso_groups", "users"):
                for ref in _names(getattr(item, field, None)):
                    users[vdom, ref].add(consumer)
    for item in getattr(source, "address_groups", ()):
        for ref in _names(item.members):
            addresses[item.vdom, ref].add(f"address group: {item.name}")
    for item in getattr(source, "vip_groups", ()):
        for ref in _names(getattr(item, "members", None)):
            vips[item.vdom, ref].add(f"VIP group: {item.name}")
    for item in getattr(source, "static_routes", ()):
        for ref in _names(item.dstaddr):
            addresses[item.vdom, ref].add(f"static route: {item.seq_num}")
    for item in getattr(source, "ssl_vpn_portals", ()):
        for ref in _names(item.host_check_policy):
            portals[item.vdom, ref].add(f"SSL VPN portal: {item.name} (host-check={item.host_check or 'unknown'})")
        for ref in _names(item.split_tunneling_routing_address):
            addresses[item.vdom, ref].add(f"SSL VPN portal: {item.name}")
    return {"wildcard_fqdn": addresses, "ssl_vpn_host_check_software": portals,
            "waf_profile": waf, "vip_group": vips, "user_group": users}


def source_review_annotation(source_kind, vdom, name, consumers, *, disabled_ssl_vpn_scopes=()):
    if source_kind == "service_category":
        return inventory_review_annotation("firewall service category")
    if source_kind == 'ssl_vpn_host_check_software' and vdom in disabled_ssl_vpn_scopes:
        return {'review_classification': 'REFERENCE_ONLY', 'review_usage': 'DISABLED_SOURCE_SSL_VPN',
                'review_group': {'family': source_kind, 'name': 'Endpoint compliance catalog'},
                'review_reason': 'SSL VPN is explicitly disabled in this source scope. Preserve the endpoint definition for review if remote access will be enabled on the target.'}
    notes = {
        "wildcard_fqdn": "Wildcard DNS matching requires a consumer-specific equivalent. Consider URL categories only for applicable web traffic; otherwise review dynamic address matching.",
        "ssl_vpn_host_check_software": "Endpoint software compliance definition, not a tunnel or schedule. Review assigned SSL VPN portals and equivalent target endpoint checks.",
        "vip_group": "Review all member VIP translations, port matches, NAT order and dependent policies together.",
        "user_group": "Review target identity provider, group mapping and policy consumers.",
        "session_helper": "Review target protocol inspection/helper behavior and affected traffic; do not assume a one-to-one equivalent.",
        "protocol_options": "Review target protocol inspection and associated security policies.",
        "ips_settings": "Review target intrusion prevention settings and policy attachments.",
    }
    if source_kind not in notes:
        return {}
    found = sorted(consumers.get(source_kind, {}).get((vdom, name), ()))
    out = {"review_reason": notes[source_kind]}
    if source_kind in consumers:
        out["review_usage"] = "REFERENCED" if found else "UNKNOWN"
        out["review_consumers"] = found
        out["review_reason"] += (" Known direct references: " + "; ".join(found[:8]) +
                                 (f"; and {len(found)-8} more." if len(found) > 8 else ".")
                                 if found else " Usage is unverified; no unused classification is inferred.")
    if not found and source_kind in {"ssl_vpn_host_check_software", "wildcard_fqdn"}:
        out["review_group"] = {"family": source_kind, "name": "Endpoint compliance catalog" if source_kind == "ssl_vpn_host_check_software" else "Wildcard FQDNs — usage unverified"}
    return out
