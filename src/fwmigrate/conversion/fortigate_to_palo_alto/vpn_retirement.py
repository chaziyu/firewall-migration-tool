"""Hold forwarding that depends on source VPNs awaiting secure completion."""


from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from collections import Counter, defaultdict
from dataclasses import replace

from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vips
from .models import MigrationSourceRef, PANMigrationStatus
from .planning.vips import vip_policy_consumers


def vpn_interfaces(source):
    """Return scoped source interface identities, including orphan tunnel units."""
    identities = {(item.vdom or "root", item.name) for item in source.vpn.ipsec_phase1}
    identities.update((item.vdom or "root", item.name) for item in source.network.interfaces
                      if (item.type or "").casefold() == "tunnel")
    return identities


def vpn_dependent_names(source):
    names = set(vpn_interfaces(source))
    for sdwan in source.network.sdwan_settings:
        vdom = sdwan.vdom or "root"
        members = [member for member in sdwan.members if (vdom, member.interface) in names]
        names.update((vdom, member.zone) for member in members if member.zone)
        if members:
            names.add((vdom, "virtual-wan-link"))
            names.add((vdom, "sdwan"))
    # Resolve source zones before target mappings can hide membership.
    changed = True
    while changed:
        changed = False
        for zone in source.network.zones:
            vdom = zone.vdom or "root"
            key = (vdom, zone.name)
            if key not in names and any((vdom, member) in names for member in zone.members or ()):
                names.add(key)
                changed = True
    return names


def apply_vpn_retirement(plan, source, derived=None):
    """Hold actual or unresolved VPN forwarding dependencies before rendering.

    A VIP's extintf=any is not itself proof that its consumers traverse a
    VPN. Reuse the existing scoped VIP consumer resolution and require
    explicit non-VPN source and target zone ownership before releasing it.
    """
    names = vpn_dependent_names(source)
    if not names:
        return plan
    affected_vdoms = {vdom for vdom, _ in names}

    def consumes(vdom, values):
        return any((vdom, value) in names or value == "any" and vdom in affected_vdoms
                   for value in values if value)

    policies = {(p.vdom or "root", p.policy_id): p for p in source.firewall.firewall_policies}
    central = {(p.vdom or "root", p.policy_id): p for p in source.nat.central_snat_rules}
    routes = {(r.vdom or "root", r.seq_num): r for r in source.routing.static_routes
              if r.seq_num is not None}
    vips = {(v.vdom or "root", v.name): v for v in ipv4_vips(source)}
    blocked_policies = {key for key, p in policies.items()
                        if consumes(key[0], (*(p.srcintf or ()), *(p.dstintf or ())))}
    consumers_by_vip = vip_policy_consumers(source, derived) if vips else {}
    known_source_names = Counter(
        (row.vdom or "root", row.name)
        for family in ("interfaces", "zones") for row in collection_at(source, (COLLECTION_DOMAINS[family], family))
    )
    target_zones = defaultdict(list)
    target_interfaces = defaultdict(list)
    for row in plan.zones:
        target_zones[(row.target_vsys, row.target_name)].append(row)
    for row in plan.interfaces:
        target_interfaces[row.target_name].append(row)

    def known_independent(vdom, values):
        return bool(values) and all(value and value != "any" and (vdom, value) not in names
                                   and known_source_names[(vdom, value)] == 1 for value in values)

    def target_zone_independent(item, zone):
        if not item.target_vsys or not zone or zone == "any":
            return False
        matches = target_zones[(item.target_vsys, zone)]
        if len(matches) != 1:
            return False
        row = matches[0]
        vdom = item.source_vdom or "root"
        refs = row.source_contributors or (MigrationSourceRef(row.source_vdom, row.source_kind, row.source_name),)
        if (row.source_vdom or "root") != vdom or row.status is not PANMigrationStatus.SUPPORTED:
            return False
        if not row.interfaces or not all((ref.source_vdom or "root") == vdom
                and known_independent(vdom, (ref.source_name,)) for ref in refs):
            return False
        for interface in row.interfaces:
            owners = target_interfaces[interface]
            if len(owners) != 1:
                return False
            owner = owners[0]
            if ((owner.source_vdom or "root") != vdom or owner.target_vsys != item.target_vsys
                    or owner.status is not PANMigrationStatus.SUPPORTED
                    or owner.interface_family not in {"ethernet", "aggregate-ethernet", "loopback"}
                    or not known_independent(vdom, (owner.source_name,))):
                return False
        return True

    def vip_needs_hold(item, vip):
        vdom = item.source_vdom or "root"
        if vdom not in affected_vdoms:
            return False
        if vip.extintf not in (None, "any") and consumes(vdom, (vip.extintf,)):
            return True
        consumers = consumers_by_vip.get((vdom, vip.name), ())
        # Even explicitly non-VPN external interfaces can have VPN consumers.
        if any(consumes(vdom, (*(policy.srcintf or ()), *(policy.dstintf or ())))
               for policy, _ in consumers):
            return True
        if vip.extintf not in (None, "any"):
            return False
        if not consumers or any(warnings or not known_independent(vdom, policy.srcintf)
                or not known_independent(vdom, policy.dstintf) for policy, warnings in consumers):
            return True
        # Missing external-zone mapping is independently non-renderable.
        # Do not claim an actual VPN dependency solely from an unrestricted
        # VIP when the source consumers are proven independent.
        if not item.to_zones and item.status is not PANMigrationStatus.SUPPORTED:
            return False
        zones = (*item.from_zones, *item.to_zones)
        return (not item.from_zones or not item.to_zones
                or not all(target_zone_independent(item, zone) for zone in zones))

    reason = "VPN-dependent forwarding is held until the target VPN is securely completed and verified"

    def block(item):
        status = (PANMigrationStatus.UNSUPPORTED if item.status is PANMigrationStatus.UNSUPPORTED
                  else PANMigrationStatus.MANUAL_REVIEW)
        return replace(item, status=status,
                       warnings=tuple(dict.fromkeys((*item.warnings, reason))))

    def check(item):
        vdom = item.source_vdom or "root"
        key = (vdom, item.source_policy_id)
        if item.source_kind in {"policy", "source_nat"} and key in blocked_policies:
            return block(item)
        if item.source_kind == "central_snat" and key in central:
            row = central[key]
            if consumes(vdom, (*(row.srcintf or ()), *(row.dstintf or ()))):
                return block(item)
        if item.source_kind == "static_route":
            route = routes.get(key)
            if route and consumes(vdom, (route.device, *(route.sdwan_zone or ()))):
                return block(item)
        if item.source_kind == "vip":
            vip = vips.get((vdom, item.source_name))
            if vip and vip_needs_hold(item, vip):
                return block(item)
        if item.source_object_type == "zone":
            contributors = item.source_contributors or (MigrationSourceRef(vdom, item.source_kind, item.source_name),)
            if any((vdom, ref.source_name) in names for ref in contributors):
                return block(item)
        return item

    return replace(plan, zones=tuple(map(check, plan.zones)),
                   static_routes=tuple(map(check, plan.static_routes)),
                   security_rules=tuple(map(check, plan.security_rules)),
                   nat_rules=tuple(map(check, plan.nat_rules)))
