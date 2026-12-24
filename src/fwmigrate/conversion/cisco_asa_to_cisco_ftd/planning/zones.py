"""Cisco ASA named interfaces -> FMC Security Zones and connected/static egress proof."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Network, ip_network

from ..models import ASAFtdPlanItem
from ..options import ASAFtdMigrationOptions
from .naming import DeterministicNamingRegistry, item_key
from .objects import fmc_operation
from .source_scope import ScopedASAConfig


@dataclass
class ZonePlanResult:
    items: list[ASAFtdPlanItem] = field(default_factory=list)
    by_nameif: dict[str, ASAFtdPlanItem] = field(default_factory=dict)
    by_hw_name: dict[str, ASAFtdPlanItem] = field(default_factory=dict)
    connected_subnets: list[tuple[IPv4Network, str]] = field(default_factory=list)
    static_routes: list[tuple[IPv4Network, str]] = field(default_factory=list)
    management_only_nameifs: set[str] = field(default_factory=set)
    has_dynamic_routing: bool = False


def plan_zones(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    options: ASAFtdMigrationOptions,
    domain_id: str,
) -> ZonePlanResult:
    result = ZonePlanResult(has_dynamic_routing=bool(scoped.dynamic_routing))
    scope_label = scoped.scope_label
    zone_map = dict(options.zone_mapping)

    # Deduplicate by target zone nameif -> one SecurityZone per unique target zone name
    seen_target_zones: dict[str, ASAFtdPlanItem] = {}

    for order, iface in enumerate(
        sorted(scoped.interfaces, key=lambda i: (getattr(i, "source_order", None) or 0, getattr(i, "name", "") or ""))
    ):
        nameif = (getattr(iface, "nameif", None) or "").strip()
        hw_name = (getattr(iface, "name", None) or "").strip()
        if not nameif:
            continue

        if getattr(iface, "management_only", False):
            result.management_only_nameifs.add(nameif)

        mapped_zone = zone_map.get(nameif) or zone_map.get(hw_name) or nameif
        if mapped_zone.casefold() in seen_target_zones:
            zone_item = seen_target_zones[mapped_zone.casefold()]
        else:
            key = item_key(scope_label, "zone", mapped_zone)
            target_name = naming.allocate("zone", mapped_zone, mapped_zone, fallback="zone")
            path = f"/api/fmc_config/v1/domain/{domain_id}/object/securityzones"
            body = {"name": target_name, "interfaceMode": "ROUTED", "type": "SecurityZone"}
            blockers: list[str] = []
            if getattr(iface, "shutdown", False):
                blockers.append("SOURCE_INTERFACE_SHUTDOWN")
            zone_item = ASAFtdPlanItem(
                key=key,
                family="zone",
                source_scope=scope_label,
                source_name=nameif,
                target_name=target_name,
                settings=(fmc_operation(key, path, body, "SecurityZone"), ("fmc_type", "SecurityZone")),
                dependencies=(),
                blockers=tuple(blockers),
                source_order=order,
                source_path=f"interface {hw_name or nameif}",
                source_kind="CiscoInterface",
            )
            seen_target_zones[mapped_zone.casefold()] = zone_item
            result.items.append(zone_item)

        result.by_nameif[nameif] = zone_item
        if hw_name:
            result.by_hw_name[hw_name] = zone_item

        ip_str = getattr(iface, "ip", None)
        mask_str = getattr(iface, "mask", None)
        if ip_str and mask_str and not getattr(iface, "shutdown", False):
            try:
                net = ip_network(f"{ip_str}/{mask_str}", strict=False)
                if isinstance(net, IPv4Network):
                    result.connected_subnets.append((net, nameif))
            except ValueError:
                pass

    for route in scoped.static_routes:
        if (getattr(route, "address_family", "ipv4") or "ipv4").lower() != "ipv4":
            continue
        dst = getattr(route, "destination", None)
        mask = getattr(route, "mask", None)
        if_name = (getattr(route, "interface", None) or "").strip()
        if not dst or not mask or not if_name:
            continue
        try:
            net = ip_network(f"{dst}/{mask}", strict=False)
            if isinstance(net, IPv4Network):
                result.static_routes.append((net, if_name))
        except ValueError:
            pass

    return result


def prove_egress_zone(
    dst_nets: tuple[IPv4Network, ...],
    zones: ZonePlanResult,
    *,
    allow_default_route: bool,
) -> tuple[ASAFtdPlanItem | None, str | None]:
    """Prove a unique egress SecurityZone for IPv4 destination networks using ASA connected/static routes."""
    if not dst_nets:
        return None, "POLICY_EGRESS_ZONE_UNPROVEN"

    all_routes: list[tuple[IPv4Network, str]] = [*zones.connected_subnets, *zones.static_routes]
    if not all_routes:
        return None, "POLICY_EGRESS_ZONE_UNPROVEN"

    matched_nameifs: set[str] = set()
    for net in dst_nets:
        if net == IPv4Network("0.0.0.0/0"):
            if not allow_default_route:
                return None, "POLICY_DEFAULT_ROUTE_EGRESS_DISALLOWED"
            defaults = [if_name for r_net, if_name in zones.static_routes if r_net == IPv4Network("0.0.0.0/0")]
            if len(set(defaults)) == 1:
                matched_nameifs.add(defaults[0])
            else:
                return None, "POLICY_EGRESS_ZONE_AMBIGUOUS_OR_MISSING"
            continue

        # Longest-prefix match over connected + static routes
        candidates = [(r_net.prefixlen, r_net, if_name) for r_net, if_name in all_routes if net.subnet_of(r_net)]
        if not candidates:
            return None, "POLICY_EGRESS_ZONE_UNPROVEN"
        best_len = max(c[0] for c in candidates)
        best_ifs = {if_name for plen, _, if_name in candidates if plen == best_len}
        if best_len == 0 and not allow_default_route:
            return None, "POLICY_DEFAULT_ROUTE_EGRESS_DISALLOWED"
        if len(best_ifs) != 1:
            return None, "POLICY_EGRESS_ZONE_AMBIGUOUS_OR_MISSING"
        matched_nameifs.update(best_ifs)

    if len(matched_nameifs) != 1:
        return None, "POLICY_EGRESS_ZONE_AMBIGUOUS_OR_MISSING"

    egress_nameif = next(iter(matched_nameifs))
    zone_item = zones.by_nameif.get(egress_nameif)
    if zone_item is None or zone_item.blockers:
        return None, "POLICY_EGRESS_ZONE_UNMAPPED_OR_BLOCKED"
    return zone_item, None
