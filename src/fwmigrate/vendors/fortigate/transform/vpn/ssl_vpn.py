"""Conservative SSL VPN configuration observations shared by report transports."""
from collections import defaultdict
from copy import deepcopy
from ipaddress import ip_address
from ...relationships.references.scope import owned_vdom

# Exact-release evidence only; never extrapolate a default to another release.
_SPLIT_REFERENCES = {
    "7.2.11": "https://docs.fortinet.com/document/fortigate/7.2.11/cli-reference/113121765/config-vpn-ssl-web-portal",
    "7.4.3": "https://docs.fortinet.com/document/fortigate/7.4.3/cli-reference/113121765/config-vpn-ssl-web-portal",
}
_LOGIN_REFERENCES = {
    version: f"https://docs.fortinet.com/document/fortigate/{version}/cli-reference/114404382/config-vpn-ssl-settings"
    for version in ("7.2.13", "7.4.11")
}


def _scope(item):
    return owned_vdom(item)


def _index(items):
    result = defaultdict(list)
    for item in items:
        result[_scope(item), item.name].append(item)
    return result


def _reported(value):
    return value if value not in (None, "", []) else "Not specified"


def _omitted(item, field):
    return (getattr(item, field) is None and field not in item.explicit_fields
            and field.replace("_", "-") not in item.explicit_fields)


def _pools(addresses, scope, names, family):
    results = []
    for name in names:
        matches = [item for item in addresses.get((scope, name), ()) if item.address_family == family]
        if len(matches) != 1:
            results.append(f"{name}: {'Ambiguous' if matches else 'Unresolved'}")
            continue
        item = matches[0]
        try:
            start, end = ip_address(item.start_ip), ip_address(item.end_ip)
            if start.version != end.version or start.version != (4 if family == "ipv4" else 6) or int(end) < int(start):
                raise ValueError
        except (ValueError, TypeError):
            results.append(f"{name}: range not established")
        else:
            results.append(f"{name}: {start}–{end} ({int(end) - int(start) + 1} addresses)")
    return results


def build_ssl_vpn_observations(config, version=None, *, context=None):
    """Read-only projections aligned with source order, not live reachability."""
    if context is not None:
        cached = context.memoized(
            "ssl_vpn_observations", version,
            lambda: _build_ssl_vpn_observations(config, version),
        )
        return deepcopy(cached[0]), deepcopy(cached[1])
    return _build_ssl_vpn_observations(config, version)


def _build_ssl_vpn_observations(config, version=None):
    if not config.vpn.ssl_vpn_settings and not config.vpn.ssl_vpn_portals:
        return [], []
    addresses = _index(config.objects.addresses)
    portals = _index(config.vpn.ssl_vpn_portals)
    interfaces = _index(config.network.interfaces)
    groups = _index(config.identity.user_groups)
    zones = _index(config.network.zones)
    policies = defaultdict(list)
    for policy in config.firewall.firewall_policies:
        scope = _scope(policy)
        native = f"ssl.{scope}"
        # Only direct native interface or unambiguous configured zone binding.
        candidates = set(policy.srcintf or ())
        if native in candidates or any(
            len(matches := zones.get((scope, name), ())) == 1 and native in (matches[0].members or ())
            for name in candidates
        ):
            policies[scope].append(policy)
    settings_rows = []
    for settings in config.vpn.ssl_vpn_settings:
        scope = _scope(settings)
        candidates = policies[scope]
        observations = []
        if settings.status == "disable":
            observations.append("SSL VPN explicitly disabled")
        if not settings.source_interface:
            observations.append("No listening interface reported")
        for name in settings.source_interface:
            if len(interfaces.get((scope, name), ())) != 1:
                observations.append(f"Listening interface {name}: unresolved or ambiguous")
        if not settings.authentication_rules:
            observations.append("No authentication rules reported")
        if not candidates:
            observations.append("No native SSL VPN ingress policy identified; sanitized references require review")
        elif not any(p.status != "disable" and p.action == "accept" for p in candidates):
            observations.append("No candidate ingress policy with explicit accept action and no reported disable state")
        if not settings.default_portal:
            observations.append("No default portal reported")
        elif len(portals.get((scope, settings.default_portal), ())) != 1:
            observations.append("Default portal unresolved or ambiguous")
        bindings = []
        for rule in settings.authentication_rules:
            matches = portals.get((scope, rule.portal), ())
            bindings.append({"rule_id": rule.id, "portal": rule.portal,
                             "portal_resolution": "Resolved" if len(matches) == 1 else "Ambiguous" if matches else "Unresolved",
                             "groups": list(rule.groups), "users": list(rule.users),
                             "group_resolution": [f"{name}: {'Resolved' if len(groups.get((scope, name), ())) == 1 else 'Unresolved or ambiguous'}" for name in rule.groups]})
        if any(binding["portal_resolution"] != "Resolved" for binding in bindings):
            observations.append("Authentication portal reference requires review")
        if any(any(not group.endswith(": Resolved") for group in binding["group_resolution"]) for binding in bindings):
            observations.append("Authentication group reference requires review")
        readiness = ("Explicitly disabled" if settings.status == "disable" else
                     "Configuration requires review" if observations else
                     "Configuration evidence present; live status unknown")
        defaults = []
        if version in _LOGIN_REFERENCES:
            for field, value in (("login_attempt_limit", 2), ("login_timeout", 30)):
                if _omitted(settings, field):
                    defaults.append(f"{field}: {value} (FortiOS {version} default)")
        settings_rows.append({
            "configuration_readiness": readiness,
            "reported_listener_port": _reported(settings.port),
            "reported_listener_interfaces": _reported(settings.source_interface),
            "reported_certificate": _reported(settings.servercert),
            "reported_default_portal": _reported(settings.default_portal),
            "authentication_rule_count": len(settings.authentication_rules),
            "direct_ssl_policy_count": len(candidates),
            "direct_ssl_policy_ids": [p.policy_id for p in candidates],
            "resolved_ip_pools": _pools(addresses, scope, settings.tunnel_ip_pools, "ipv4"),
            "resolved_ipv6_pools": _pools(addresses, scope, settings.tunnel_ipv6_pools, "ipv6"),
            "authentication_portal_bindings": bindings,
            "configuration_observations": observations,
            "documented_defaults": defaults,
            "default_reference": _LOGIN_REFERENCES.get(version) if defaults else None,
        })
    portal_rows = []
    for portal in config.vpn.ssl_vpn_portals:
        scope = _scope(portal)
        split, reference = portal.split_tunneling, None
        if portal.tunnel_mode == "disable":
            display = "Not applicable (IPv4 tunnel mode disabled)"
        elif portal.tunnel_mode != "enable":
            display = "Tunnel mode not established"
        elif split is not None:
            display = f"{split} (reported)"
        elif version in _SPLIT_REFERENCES and _omitted(portal, "split_tunneling"):
            split, reference = "enable", _SPLIT_REFERENCES[version]
            display = f"enable (FortiOS {version} default)"
        else:
            display = "Not specified"
        negate = getattr(portal, "split_tunneling_routing_negate", None) or portal.raw_extra.get("split-tunneling-routing-negate") or portal.raw_extra.get("split_tunneling_routing_negate")
        if portal.tunnel_mode != "enable":
            route_mode = "Not established"
        elif split == "disable":
            route_mode = "Full tunnel"
        elif split != "enable":
            route_mode = "Not established"
        elif negate == "enable":
            route_mode = "Exclude listed destinations; verify effective routes"
        elif portal.split_tunneling_routing_address:
            route_mode = "Configured routing addresses; verify routing-negate"
        else:
            route_mode = "No explicit routing addresses; check policy destinations"
        portal_rows.append({
            "resolved_ip_pools": _pools(addresses, scope, portal.ip_pools, "ipv4"),
            "resolved_ipv6_pools": _pools(addresses, scope, portal.ipv6_pools, "ipv6"),
            "split_tunneling_effective": display, "split_route_mode": route_mode,
            "default_reference": reference,
        })
    portal_summaries = defaultdict(list)
    for portal, observation in zip(config.vpn.ssl_vpn_portals, portal_rows, strict=True):
        portal_summaries[_scope(portal)].append({
            "name": portal.name, "tunnel_mode": _reported(portal.tunnel_mode),
            "web_mode": _reported(portal.web_mode), "resolved_ip_pools": observation["resolved_ip_pools"],
            "split_tunneling_effective": observation["split_tunneling_effective"],
        })
    for settings, observation in zip(config.vpn.ssl_vpn_settings, settings_rows, strict=True):
        observation["portal_summary"] = portal_summaries[_scope(settings)]
        observation["portal_count"] = len(observation["portal_summary"])
    return settings_rows, portal_rows
