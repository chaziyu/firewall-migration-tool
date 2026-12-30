"""PAN-OS virtual router and logical router extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.routing.bgp import (
    PANBGPConfig,
    PANBGPPeer,
    PANBGPPeerGroup,
    PANBGPPolicyRule,
    PANBGPPrefixMatch,
)
from fwmigrate.vendors.palo_alto.model.routing.logical_router import PANLogicalRouter, PANVRF
from fwmigrate.vendors.palo_alto.model.routing.ospf import (
    PANOSPFArea,
    PANOSPFAreaRange,
    PANOSPFConfig,
    PANOSPFExportRule,
    PANOSPFInterface,
    PANOSPFv3Config,
)
from fwmigrate.vendors.palo_alto.model.routing.rip import PANRIPConfig
from fwmigrate.vendors.palo_alto.model.routing.static_route import (
    PANRoutePathMonitor,
    PANRoutePathMonitorTarget,
    PANStaticRoute,
)
from fwmigrate.vendors.palo_alto.model.routing.virtual_router import PANRedistributionProfile, PANVirtualRouter

from ..common import common_source_kwargs, raw_extra, source_fields, structured_xml_capture, typed_fields, value, values
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def _structured_dict(node: ET.Element | None) -> dict[str, object] | None:
    if node is None:
        return None
    captured = structured_xml_capture(node)
    return captured if isinstance(captured, dict) else {}


def _extract_ospf_interface(element: ET.Element) -> PANOSPFInterface:
    extra, explicit = typed_fields(
        element,
        {"metric", "cost", "priority", "passive", "link-type", "bfd"},
        {"link-type": "link_type", "bfd": "bfd_profile"},
    )
    return PANOSPFInterface(
        name=element.get("name"),
        metric=value(element, "metric"),
        cost=value(element, "cost"),
        priority=value(element, "priority"),
        passive=value(element, "passive"),
        link_type=value(element, "link-type"),
        bfd_profile=value(element.find("bfd"), "profile"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _extract_ospf(element: ET.Element, *, v3: bool = False) -> PANOSPFConfig:
    extra, explicit = typed_fields(
        element,
        {"enable", "router-id", "area", "reject-default-route", "allow-redist-default-route", "export-rules"},
        {
            "router-id": "router_id",
            "area": "areas",
            "reject-default-route": "reject_default_route",
            "allow-redist-default-route": "allow_redist_default_route",
            "export-rules": "export_rules",
        },
    )
    areas: list[PANOSPFArea] = []
    area_node = element.find("area")
    if area_node is not None:
        for area in area_node:
            interface_node = area.find("interface")
            interfaces = [_extract_ospf_interface(item) for item in interface_node] if interface_node is not None else None
            area_extra, area_explicit = typed_fields(
                area,
                {"type", "interface", "range"},
                {"type": "area_type", "interface": "interfaces", "range": "ranges"},
            )
            type_node = area.find("type")
            type_branch = next(iter(type_node), None) if type_node is not None else None
            area_type = type_branch.tag if type_branch is not None else value(area, "type")
            range_node = area.find("range")
            ranges = []
            for entry in range_node.findall("entry") if range_node is not None else ():
                range_extra, range_explicit = typed_fields(entry, {"advertise"})
                ranges.append(
                    PANOSPFAreaRange(
                        prefix=entry.get("name"),
                        advertise=value(entry, "advertise"),
                        raw_extra=range_extra,
                        explicit_fields=range_explicit,
                    )
                )
            if range_node is not None:
                area_explicit.add("ranges")
            areas.append(
                PANOSPFArea(
                    name=area.get("name"),
                    area_type=area_type,
                    ranges=ranges if range_node is not None else None,
                    interfaces=interfaces,
                    raw_extra=area_extra,
                    explicit_fields=area_explicit,
                )
            )
    export_node = element.find("export-rules")
    export_rules = None
    if export_node is not None:
        export_rules = []
        for entry in export_node.findall("entry"):
            rule_extra, rule_explicit = typed_fields(entry, {"new-path-type"}, {"new-path-type": "new_path_type"})
            if entry.find("new-path-type") is not None:
                rule_explicit.add("new_path_type")
            export_rules.append(
                PANOSPFExportRule(
                    name=entry.get("name"),
                    new_path_type=values(entry, "new-path-type"),
                    raw_extra=rule_extra,
                    explicit_fields=rule_explicit,
                )
            )
    model = PANOSPFv3Config if v3 else PANOSPFConfig
    return model(
        enable=value(element, "enable"),
        router_id=value(element, "router-id"),
        areas=areas if area_node is not None else None,
        reject_default_route=value(element, "reject-default-route"),
        allow_redist_default_route=value(element, "allow-redist-default-route"),
        export_rules=export_rules,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _extract_bgp_peers(group: ET.Element) -> list[PANBGPPeer] | None:
    peer_node = group.find("peer")
    if peer_node is None:
        return None
    peers: list[PANBGPPeer] = []
    for peer in peer_node:
        peer_address = peer.find("peer-address")
        local_address = peer.find("local-address")
        connection_options = peer.find("connection-options")
        extra, explicit = typed_fields(
            peer,
            {"enable", "peer-as", "peer-address", "local-address", "bfd", "connection-options"},
            {"peer-as": "peer_as", "bfd": "bfd_profile", "connection-options": "hold_time"},
        )
        explicit.discard("peer-address")
        explicit.discard("local-address")
        if peer_address is not None and peer_address.find("ip") is not None:
            explicit.add("peer_address")
        if local_address is not None:
            explicit.update(
                field
                for field, child in (("local_interface", "interface"), ("local_ip", "ip"))
                if local_address.find(child) is not None
            )
        peers.append(
            PANBGPPeer(
                name=peer.get("name"),
                enable=value(peer, "enable"),
                peer_as=value(peer, "peer-as"),
                peer_address=value(peer_address, "ip"),
                local_interface=value(local_address, "interface"),
                local_ip=value(local_address, "ip"),
                bfd_profile=value(peer.find("bfd"), "profile"),
                hold_time=value(connection_options, "hold-time"),
                raw_extra=extra,
                explicit_fields=explicit,
            )
        )
    return peers or None


def _extract_bgp_peer_groups(element: ET.Element) -> list[PANBGPPeerGroup] | None:
    group_node = element.find("peer-group")
    if group_node is None:
        return None
    groups: list[PANBGPPeerGroup] = []
    for group in group_node:
        extra, explicit = typed_fields(
            group,
            {"enable", "auth-profile", "peer"},
            {"auth-profile": "auth_profile", "peer": "peers"},
        )
        groups.append(
            PANBGPPeerGroup(
                name=group.get("name"),
                enable=value(group, "enable"),
                auth_profile=value(group, "auth-profile"),
                peers=_extract_bgp_peers(group),
                raw_extra=extra,
                explicit_fields=explicit,
            )
        )
    return groups or None


def _extract_bgp_policy_rules(element: ET.Element, direction: str) -> list[PANBGPPolicyRule] | None:
    container = element.find(f"policy/{direction}")
    if container is None:
        return None
    rules_node = container.find("rules")
    rules: list[PANBGPPolicyRule] = []
    for rule in list(rules_node) if rules_node is not None else ():
        extra, explicit = typed_fields(rule, {"enable", "used-by", "action", "match"})
        explicit.difference_update({"used-by", "match"})
        if rule.find("used-by") is not None:
            explicit.add("peers")
        attributes = extra.get("@attributes", {})
        attributes.pop("name", None)
        if not attributes:
            extra.pop("@attributes", None)
        match = rule.find("match")
        if match is not None and match.find("route-table") is not None:
            explicit.add("route_table")
        prefix_node = match.find("address-prefix") if match is not None else None
        prefixes = []
        if prefix_node is not None:
            for prefix in prefix_node.findall("entry"):
                prefix_extra, prefix_explicit = typed_fields(prefix, {"exact"})
                prefix_extra.get("@attributes", {}).pop("name", None)
                if not prefix_extra.get("@attributes"):
                    prefix_extra.pop("@attributes", None)
                prefix_explicit.add("prefix")
                prefixes.append(
                    PANBGPPrefixMatch(
                        prefix=prefix.get("name"),
                        exact=value(prefix, "exact"),
                        raw_extra=prefix_extra,
                        explicit_fields=prefix_explicit,
                    )
                )
            explicit.add("prefix_matches")
        match_extra = raw_extra(match, {"address-prefix", "route-table"}) if match is not None else {}
        if match_extra:
            extra["match"] = match_extra
        action = rule.find("action")
        if action is not None and len(action):
            extra["action"] = structured_xml_capture(action)
            action_value = None
        else:
            action_value = value(rule, "action")
        rules.append(
            PANBGPPolicyRule(
                name=rule.get("name"),
                enable=value(rule, "enable"),
                peers=values(rule, "used-by"),
                prefix_matches=prefixes if prefix_node is not None else None,
                route_table=values(match, "route-table") if match is not None else None,
                action=action_value,
                raw_extra=extra,
                explicit_fields=explicit,
            )
        )
    return rules


def _extract_bgp(element: ET.Element) -> PANBGPConfig:
    extra, explicit = typed_fields(
        element,
        {"enable", "router-id", "local-as", "bfd", "redist-rules", "peer-group", "policy"},
        {
            "router-id": "router_id",
            "local-as": "local_as",
            "bfd": "bfd_profile",
            "redist-rules": "redistribution_rules",
            "peer-group": "peer_groups",
        },
    )
    redist = element.find("redist-rules")
    redistribution = [item.get("name") for item in redist if item.get("name") is not None] if redist is not None else None
    if redist is not None:
        extra["redist-rules"] = structured_xml_capture(redist)
    policy = element.find("policy")
    if policy is not None:
        policy_extra = raw_extra(policy, {"import", "export"})
        if policy_extra:
            extra["policy"] = policy_extra
    import_rules = _extract_bgp_policy_rules(element, "import")
    export_rules = _extract_bgp_policy_rules(element, "export")
    if element.find("policy/import") is not None:
        explicit.add("import_rules")
    if element.find("policy/export") is not None:
        explicit.add("export_rules")
    for tag, field in (("dampening-profile", "dampening_profiles"), ("routing-options", "routing_options")):
        if element.find(tag) is not None:
            explicit.add(field)
    dampening_profiles = extra.pop("dampening-profile", None) if isinstance(extra.get("dampening-profile"), dict) else None
    routing_options = extra.pop("routing-options", None) if isinstance(extra.get("routing-options"), dict) else None
    return PANBGPConfig(
        enable=value(element, "enable"),
        router_id=value(element, "router-id"),
        local_as=value(element, "local-as"),
        bfd_profile=value(element.find("bfd"), "profile"),
        redistribution_rules=redistribution,
        peer_groups=_extract_bgp_peer_groups(element),
        import_rules=import_rules,
        export_rules=export_rules,
        dampening_profiles=dampening_profiles,
        routing_options=routing_options,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _extract_rip(element: ET.Element) -> PANRIPConfig:
    interface_node = element.find("interface")
    extra, explicit = typed_fields(element, {"enable", "interface"}, {"interface": "interfaces"})
    return PANRIPConfig(
        enable=value(element, "enable"),
        interfaces=[_extract_ospf_interface(item) for item in interface_node] if interface_node is not None else None,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _extract_redistribution_profiles(element: ET.Element) -> list[PANRedistributionProfile] | None:
    profile_node = element.find("redist-profile")
    if profile_node is None:
        profile_node = element.find("protocol/redist-profile")
    if profile_node is None:
        return None
    profiles: list[PANRedistributionProfile] = []
    for profile in profile_node:
        extra, explicit = typed_fields(profile, {"priority", "action", "filter"})
        explicit.discard("filter")
        filter_node = profile.find("filter")
        if filter_node is not None:
            extra["filter"] = structured_xml_capture(filter_node)
        filter_fields = {}
        if filter_node is not None:
            for field, tag in (("filter_type", "type"), ("interfaces", "interface"), ("destinations", "destination")):
                node = filter_node.find(tag)
                if node is not None:
                    filter_fields[field] = values(filter_node, tag)
                    explicit.add(field)
        profiles.append(
            PANRedistributionProfile(
                name=profile.get("name"),
                priority=value(profile, "priority"),
                action=value(profile, "action"),
                **filter_fields,
                raw_extra=extra,
                explicit_fields=explicit,
            )
        )
    return profiles or None


def _extract_path_monitor(element: ET.Element | None) -> PANRoutePathMonitor | None:
    if element is None:
        return None
    extra, explicit = typed_fields(
        element,
        {"enable", "failure-condition", "hold-time", "monitor-destinations"},
        {
            "enable": "enabled",
            "failure-condition": "failure_condition",
            "hold-time": "hold_time",
            "monitor-destinations": "targets",
        },
    )
    targets = []
    for item in element.findall("monitor-destinations/entry"):
        target_extra, target_explicit = typed_fields(
            item,
            {"enable", "source", "destination", "destination-fqdn", "interval", "count"},
            {"enable": "enabled", "destination-fqdn": "destination_fqdn"},
        )
        targets.append(
            PANRoutePathMonitorTarget(
                name=item.get("name"),
                enabled=value(item, "enable"),
                source=value(item, "source"),
                destination=value(item, "destination"),
                destination_fqdn=value(item, "destination-fqdn"),
                interval=value(item, "interval"),
                count=value(item, "count"),
                raw_extra=target_extra,
                explicit_fields=target_explicit,
            )
        )
    return PANRoutePathMonitor(
        enabled=value(element, "enable"),
        failure_condition=value(element, "failure-condition"),
        hold_time=value(element, "hold-time"),
        targets=targets if element.find("monitor-destinations") is not None else None,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _entry_source_order(root: ET.Element, target: ET.Element, base_source_order: int) -> int | None:
    for offset, entry in enumerate(root.iter("entry")):
        if entry is target:
            return base_source_order + offset
    return None


def _extract_static_routes(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    *,
    router_type: str,
    router_name: str | None,
    source_root: ET.Element,
    source_order_base: int,
    vrf_name: str | None = None,
) -> list[PANStaticRoute] | None:
    routing_table = element.find("routing-table")
    if routing_table is None:
        return None
    routes: list[PANStaticRoute] = []
    for family in routing_table:
        if family.tag not in {"ip", "ipv6"}:
            continue
        node = family.find("static-route")
        if node is None:
            continue
        address_family = "ipv4" if family.tag == "ip" else "ipv6"
        for route in node.findall("entry"):
            hop = route.find("nexthop")
            extra, explicit = typed_fields(
                route,
                {"destination", "nexthop", "interface", "metric", "admin-dist", "route-table", "bfd", "path-monitor"},
                {
                    "admin-dist": "admin_distance",
                    "route-table": "route_table",
                    "bfd": "bfd_profile",
                    "path-monitor": "path_monitor",
                },
            )
            branch = next(iter(hop), None) if hop is not None else None
            if branch is not None:
                explicit.update({"nexthop_type", "nexthop"})
                if branch.tag == "ip-address":
                    explicit.add("nexthop_ip_address")
            if hop is not None:
                hop_extra = raw_extra(hop, {branch.tag} if branch is not None else set())
                if branch is not None:
                    branch_extra = raw_extra(branch, set())
                    if branch_extra:
                        hop_extra[branch.tag] = branch_extra
                if hop_extra:
                    extra["nexthop"] = hop_extra
            bfd = route.find("bfd")
            routes.append(
                PANStaticRoute(
                    name=route.get("name"),
                    source_path="/".join(path) + f"/routing-table/{family.tag}/static-route/entry",
                    scope=context.scope,
                    source_order=_entry_source_order(source_root, route, source_order_base),
                    router_type=router_type,
                    router_name=router_name,
                    vrf_name=vrf_name,
                    destination=value(route, "destination"),
                    address_family=address_family,
                    nexthop_type=branch.tag if branch is not None else None,
                    nexthop_ip_address=value(hop, "ip-address"),
                    nexthop=(branch.text or "").strip() if branch is not None else None,
                    interface=value(route, "interface"),
                    metric=value(route, "metric"),
                    admin_distance=value(route, "admin-dist"),
                    route_table=value(route, "route-table"),
                    bfd_profile=value(bfd, "profile"),
                    path_monitor=_extract_path_monitor(route.find("path-monitor")),
                    raw_extra=extra,
                    explicit_fields=explicit,
                )
            )
    return routes or None


def _extract_logical_router_vrfs(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
) -> list[PANVRF] | None:
    node = element.find("vrf")
    if node is None:
        return None
    vrfs: list[PANVRF] = []
    for vrf in node:
        protocol = vrf.find("routing-protocol")
        routes = _extract_static_routes(
            vrf,
            path + ("vrf", "entry"),
            context,
            router_type="logical-router",
            router_name=element.get("name"),
            source_root=element,
            source_order_base=source_order,
            vrf_name=vrf.get("name"),
        )
        interfaces = values(vrf, "interface")
        explicit = {"routing_protocol"} if protocol is not None else set()
        if vrf.find("interface") is not None:
            explicit.add("interfaces")
        if routes is not None:
            explicit.add("static_routes")
        vrfs.append(
            PANVRF(
                name=vrf.get("name"),
                interfaces=interfaces,
                static_routes=routes,
                routing_protocol=_structured_dict(protocol),
                raw_extra=raw_extra(vrf, {"interface", "routing-protocol", "routing-table"}),
                explicit_fields=explicit,
            )
        )
    return vrfs or None


def _extract_virtual_router(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANVirtualRouter:
    extra, explicit = source_fields(element, spec)
    explicit.difference_update({"protocol", "routing-table"})
    protocol = element.find("protocol")
    rip_node = protocol.find("rip") if protocol is not None else None
    bgp = _extract_bgp(protocol.find("bgp")) if protocol is not None and protocol.find("bgp") is not None else None
    ospf = _extract_ospf(protocol.find("ospf")) if protocol is not None and protocol.find("ospf") is not None else None
    ospfv3 = (
        _extract_ospf(protocol.find("ospfv3"), v3=True)
        if protocol is not None and protocol.find("ospfv3") is not None
        else None
    )
    rip = _extract_rip(rip_node) if rip_node is not None else None
    static_routes = _extract_static_routes(
        element,
        path,
        context,
        router_type="virtual-router",
        router_name=element.get("name"),
        source_root=element,
        source_order_base=source_order,
    )
    redistribution_profiles = _extract_redistribution_profiles(element)
    ecmp = _structured_dict(element.find("ecmp"))
    admin_dists = _structured_dict(element.find("admin-dists"))
    explicit.update(
        field
        for field, val in (
            ("bgp", bgp),
            ("ospf", ospf),
            ("ospfv3", ospfv3),
            ("rip", rip),
            ("static_routes", static_routes),
            ("redistribution_profiles", redistribution_profiles),
            ("ecmp", ecmp),
            ("admin_dists", admin_dists),
        )
        if val is not None
    )
    return PANVirtualRouter(
        **common_source_kwargs(element, path, context, source_order),
        interfaces=values(element, "interface"),
        static_routes=static_routes,
        bgp=bgp,
        ospf=ospf,
        ospfv3=ospfv3,
        rip=rip,
        redistribution_profiles=redistribution_profiles,
        ecmp=ecmp,
        admin_dists=admin_dists,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _extract_logical_router(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANLogicalRouter:
    extra, explicit = source_fields(element, spec)
    return PANLogicalRouter(
        **common_source_kwargs(element, path, context, source_order),
        vrfs=_extract_logical_router_vrfs(element, path, context, source_order),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_routing(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> object | None:
    if spec.section_id == "virtual_router":
        return _extract_virtual_router(element, path, context, source_order, spec)
    if spec.section_id == "logical_router":
        return _extract_logical_router(element, path, context, source_order, spec)
    return None
