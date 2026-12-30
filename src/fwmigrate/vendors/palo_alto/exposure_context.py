"""Correlate PAN-OS configured management risk; not a packet-path proof."""

from collections import defaultdict
from ipaddress import ip_address, ip_network

from fwmigrate.analysis.security.exposure import is_public_ip
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def _scope(scope):
    return pan_scope_identity(scope) if scope else "<unscoped>"


def _device(scope):
    return (scope.device_serial or scope.device_name) if scope else None


def _enabled(rule):
    return str(rule.disabled or "").lower() not in {"yes", "true", "1"}


def _match_ip(value, ips):
    try:
        network = ip_network(value, strict=False)
        return any(ip_address(ip) in network for ip in ips)
    except (ValueError, TypeError):
        return False


class ExposureContext:
    """Index explicit same-device, imported VSYS associations."""

    def __init__(self, config, derived):
        self.scopes = {_scope(row.scope): row.scope for row in (*config.network.interfaces, *config.network.interface_units)}
        self.vsys = defaultdict(set)
        self.zones = defaultdict(set)
        self.rules = defaultdict(list)
        self.nat = defaultdict(list)
        self.gp = defaultdict(list)
        self.addresses = defaultdict(list)
        self.external = defaultdict(set)
        default_egress = set()
        for router in config.routing.virtual_routers:
            for route in router.static_routes or ():
                if route.destination in {"0.0.0.0/0", "::/0"} and route.interface:
                    default_egress.add((_scope(router.scope), route.interface))
        for router in config.routing.logical_routers:
            for vrf in router.vrfs or ():
                for route in vrf.static_routes or ():
                    if route.destination in {"0.0.0.0/0", "::/0"} and route.interface:
                        default_egress.add((_scope(router.scope), route.interface))
        for row in config.scopes:
            if row.kind == "vsys" and _device(row):
                self.vsys[(_device(row), row.vsys or row.name)].add(_scope(row))
        for zone in config.network.zones:
            if zone.scope and zone.scope.kind == "vsys":
                for member in zone.members or ():
                    self.zones[(_scope(zone.scope), member)].add(zone.name)
        for rule in config.firewall.security_rules:
            if rule.scope and rule.scope.kind == "vsys" and _enabled(rule):
                self.rules[_scope(rule.scope)].append(rule)
        for rule in config.nat.rules:
            if rule.scope and rule.scope.kind == "vsys":
                self.nat[_scope(rule.scope)].append(rule)
        for kind, rows in (("portal", config.vpn.globalprotect_portals), ("gateway", config.vpn.globalprotect_gateways)):
            for row in rows:
                if row.scope and row.scope.kind == "vsys" and row.local_interface:
                    self.gp[(_scope(row.scope), row.local_interface)].append(f"{kind} {row.name or 'unnamed'}")
        for row in config.objects.addresses:
            if row.name:
                self.addresses[(_scope(row.scope), row.name)].append(row.ip_netmask)
        for topo in derived.interface_topology:
            if topo.interface.startswith(("loopback", "tunnel")):
                continue
            if any(str(state or "").lower() == "down" for state in (topo.link_state, topo.parent_link_state)):
                continue
            if not any(is_public_ip(ip) for ip in (*topo.ipv4_addresses, *topo.ipv6_addresses)):
                continue
            for owner, zone in self.owned_zones(topo):
                tokens = str(zone).lower().replace("_", "-").split("-")
                if any(token in {"untrust", "wan", "internet", "outside", "external", "isp"} for token in tokens) or (topo.scope, topo.interface) in default_egress:
                    self.external[owner].add(zone)

    def owners(self, topo):
        scope = self.scopes.get(topo.scope)
        if scope is None or scope.kind != "device" or not _device(scope):
            return ()
        result = set()
        for vsys in topo.imported_vsys:
            owners = self.vsys.get((_device(scope), vsys), ())
            if len(owners) == 1:
                result.update(owners)
        return tuple(sorted(result))

    def owned_zones(self, topo):
        return [(owner, zone) for owner in self.owners(topo)
                for zone in self.zones.get((owner, topo.interface), ()) if zone and zone in topo.zones]

    def matches(self, owner, value, ips):
        if not value:
            return False
        if _match_ip(value, ips):
            return True
        values = self.addresses.get((owner, value), ()) or self.addresses.get(("shared:shared", value), ())
        return len(values) == 1 and values[0] is not None and _match_ip(values[0], ips)

    def public_destination(self, owner, value):
        if is_public_ip(value):
            return True
        values = self.addresses.get((owner, value), ()) or self.addresses.get(("shared:shared", value), ())
        return len(values) == 1 and is_public_ip(values[0])

    def describe(self, topo, ips, protocols):
        bindings = sorted({binding for owner in self.owners(topo)
                           for binding in self.gp.get((owner, topo.interface), ())})
        ports = {"HTTP": 80, "HTTPS": 4443 if bindings else 443, "SSH": 22}
        direct = False
        allows, active_nat, disabled_nat = set(), set(), set()
        for owner, zone in self.owned_zones(topo):
            external = self.external[owner]
            direct |= zone in external and not topo.interface.startswith(("loopback", "tunnel"))
            for rule in self.rules[owner]:
                if rule.action != "allow" or not external.intersection(rule.from_zones or ()) or zone not in (rule.to_zones or ()):
                    continue
                if not all("any" in (values or ()) for values in (rule.source, rule.application, rule.service)):
                    continue
                if any(str(flag or "").lower() in {"yes", "true", "1"} for flag in (rule.negate_source, rule.negate_destination)):
                    continue
                if "any" in (rule.destination or ()) or any(self.matches(owner, value, ips) for value in rule.destination or ()):
                    allows.add(rule.name or "unnamed")
            for rule in self.nat[owner]:
                translation = rule.destination_translation
                if not translation or not self.matches(owner, translation.translated_address, ips):
                    continue
                if not external.intersection(rule.from_zones or ()):
                    continue
                if not _enabled(rule):
                    disabled_nat.add(rule.name or "unnamed")
                    continue
                if str(translation.translated_port or "") in {str(ports[p]) for p in protocols} and any(self.public_destination(owner, v) for v in rule.destination or ()):
                    active_nat.add(rule.name or "unnamed")
        notes = [f"Zone: {', '.join(topo.zones) or 'Unresolved'}"]
        if direct:
            notes.append("WAN/public-zone hint")
        if bindings:
            notes.append("GlobalProtect: " + ", ".join(bindings[:3]))
        if allows:
            notes.append("Candidate inbound allow: " + ", ".join(sorted(allows)[:3]) + " (effective policy unverified)")
        if active_nat:
            notes.append("Candidate admin DNAT: " + ", ".join(sorted(active_nat)[:3]))
        if disabled_nat:
            notes.append("Disabled DNAT: " + ", ".join(sorted(disabled_nat)[:3]))
        notes.append("Internet reachability unverified")
        return direct, bool(bindings), bool(allows), bool(active_nat), ports, " · ".join(notes)
