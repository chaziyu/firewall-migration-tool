"""FortiOS configuration-only exposure context. No runtime reachability inference."""

from collections import defaultdict
from ipaddress import ip_address, ip_network

from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vip_groups
from fwmigrate.analysis.security.exposure import bare_ip
from .relationships.references.models import owned_vdom

MGMT_PROTOCOLS = ("HTTP", "HTTPS", "SSH")


def disabled(value):
    return str(value or "").lower() in {"disable", "disabled", "down"}


def enabled(value):
    return str(value or "").lower() == "enable"


def scope(row):
    return owned_vdom(row)


def all_addresses(values):
    return any(str(value).lower() in {"all", "any"} for value in values or ())


def ip_token(value):
    try:
        addr = ip_address(bare_ip(value))
        return str(addr) if not addr.is_unspecified else None
    except ValueError:
        return None


def port_bounds(value):
    """Single numeric port or contiguous range; no unbounded expansion."""
    parts = str(value or "").strip().split("-")
    if len(parts) not in (1, 2) or not all(x.isascii() and x.isdigit() and len(x) <= 5 for x in parts):
        return None
    start, end = int(parts[0]), int(parts[-1])
    return (start, end) if 1 <= start <= end <= 65535 else None


class ExposureContext:
    def __init__(self, config):
        self.config = config
        self.interfaces = {(scope(i), i.name): i for i in config.network.interfaces if scope(i) is not None}
        self.sdwan = defaultdict(set)
        self.zones = defaultdict(set)
        self.default_devices = set()
        self.local_in = defaultdict(list)
        self.services = defaultdict(list)
        self.groups = defaultdict(list)
        self.vip_groups = defaultdict(list)
        for sdwan in config.network.sdwan_settings:
            if scope(sdwan) is None or disabled(sdwan.status):
                continue
            for member in sdwan.members:
                if member.interface and not disabled(member.status):
                    self.sdwan[scope(sdwan), member.interface].add(member.zone or "virtual-wan-link")
        for zone in config.network.zones:
            if scope(zone) is None:
                continue
            for member in zone.members:
                self.zones[scope(zone), member].add(zone.name)
        for route in config.routing.static_routes:
            if scope(route) is None or disabled(route.status) or enabled(route.blackhole):
                continue
            if route.dst in ("0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0") or (not route.dst and not route.dstaddr):
                if route.device:
                    self.default_devices.add((scope(route), route.device))
                for zone in route.sdwan_zone:
                    self.default_devices.add((scope(route), zone))
        for row in config.firewall.local_in_policies:
            if scope(row) is not None and not disabled(row.status):
                self.local_in[scope(row), row.address_family].append(row)
        for row in config.objects.services:
            if scope(row) is not None:
                self.services[scope(row), row.name].append(row)
        for row in config.objects.service_groups:
            if scope(row) is not None:
                self.groups[scope(row), row.name].append(row)
        for row in ipv4_vip_groups(config):
            if scope(row) is not None:
                self.vip_groups[scope(row), row.name].append(row)

    def inactive_reason(self, iface, visited=frozenset()):
        """Configuration eligibility only, not physical or PPPoE link status."""
        key = (scope(iface), iface.name)
        if key in visited:
            return "Interface dependency cycle"
        if disabled(iface.status):
            return "Administratively disabled"
        if iface.interface:
            parent = self.interfaces.get((scope(iface), iface.interface))
            if parent is not None:
                reason = self.inactive_reason(parent, visited | {key})
                if reason:
                    return f"Parent {parent.name} unavailable: {reason}"
        if iface.members:
            members = [self.interfaces.get((scope(iface), name)) for name in iface.members]
            if all(member is not None for member in members) and not any(self.active(member, visited | {key}) for member in members):
                return "All configured members unavailable"
        return None

    def active(self, iface, visited=frozenset()):
        return self.inactive_reason(iface, visited) is None

    def ingress_reason(self, iface):
        if (iface.type or "").lower() == "zone":
            return "Zone is not an ingress interface"
        return self.inactive_reason(iface)

    def ingress_selection(self, name, vdom=None):
        """Return eligible records and the rejection reason for a named input."""
        named = [i for i in self.config.network.interfaces if i.name == name]
        if not named:
            return [], f"Unknown ingress interface: {name}."
        scoped = [i for i in named if scope(i) is not None and (not vdom or vdom.lower() == "all" or scope(i) == vdom)]
        if not scoped:
            return [], f"Ingress interface {name} is outside the selected VDOM."
        eligible = [i for i in scoped if self.ingress_reason(i) is None]
        if len(eligible) > 1:
            return eligible, f"Ambiguous ingress interface {name}; select a specific VDOM or resolve duplicate records."
        if not eligible:
            reasons = "; ".join(dict.fromkeys(self.ingress_reason(i) or "Unavailable" for i in scoped))
            return [], f"Ingress interface {name}: {reasons}."
        return eligible, None

    def names(self, iface):
        key = (scope(iface), iface.name)
        if key[0] is None:
            return {iface.name}
        return {iface.name, *self.zones[key], *self.sdwan[key]}

    def role(self, iface):
        """Return wan, internal or unknown; do not infer WAN from IP class."""
        role = str(iface.role or "").lower()
        key = (scope(iface), iface.name)
        if str(iface.dedicated_to or "").lower() == "management":
            return "internal"
        route_hint = any((scope(iface), name) in self.default_devices for name in self.names(iface))
        member_hint = bool(self.sdwan[key]) and str(iface.type or "").lower() != "tunnel"
        if role == "lan":
            return "unknown" if route_hint or member_hint else "internal"
        if role == "wan":
            return "wan"
        if str(iface.type or "").lower() in {"tunnel", "loopback"}:
            return "unknown"
        if member_hint or route_hint or (role in {"", "undefined"} and iface.name.lower().startswith("wan")):
            return "wan"
        return "unknown"

    def service_matches(self, vdom, names, port, visited=frozenset()):
        """True/False/None for destination TCP port; unknown is not a restriction."""
        if vdom is None or not names:
            return None
        results = []
        for name in names:
            key = (vdom, name)
            if key in visited or len(visited) >= 32:
                results.append(None)
                continue
            rows, groups = self.services[key], self.groups[key]
            if len(rows) + len(groups) > 1:
                results.append(None)
            elif rows:
                row = rows[0]
                protocol = str(row.protocol or "").upper()
                if protocol in {"IP", "IPV4"}:
                    results.append(True if row.protocol_number in (None, 0, 6) else False)
                elif row.tcp_portrange:
                    bounds = [port_bounds(token.split(":")[0]) for token in row.tcp_portrange.split()]
                    # Source-port restrictions cannot establish an all-source deny.
                    results.append(None if any(":" in token for token in row.tcp_portrange.split()) or None in bounds
                                   else any(lo <= port <= hi for lo, hi in bounds))
                elif row.udp_portrange or row.sctp_portrange or protocol in {"ICMP", "ICMP6", "UDP", "SCTP"}:
                    results.append(False)
                else:
                    results.append(None)
            elif groups:
                results.append(self.service_matches(vdom, groups[0].members, port, visited | {key}))
            else:
                builtin = {"HTTP": 80, "HTTPS": 443, "SSH": 22, "RDP": 3389, "TELNET": 23, "FTP": 21, "SMB": 445}
                upper = name.upper()
                results.append(True if upper in {"ALL", "ANY", "ALL_TCP"} else
                               port == builtin[upper] if upper in builtin else
                               False if upper in {"PING", "ALL_ICMP", "ALL_UDP"} else None)
        return True if True in results else None if None in results else False

    def local_block(self, iface, ip, port):
        if scope(iface) is None:
            return False
        family = "ipv6" if ":" in ip else "ipv4"
        for row in self.local_in[scope(iface), family]:
            if not (self.names(iface).intersection(row.intf) or "any" in row.intf):
                continue
            match = self.service_matches(scope(iface), row.service, port)
            if enabled(row.service_negate):
                match = None if match is None else not match
            if match is False:
                continue
            # A prior possible match defeats proof of a blanket deny. Do not
            # mistake a selective deny or a restricted accept for full coverage.
            if (match is True and str(row.action or "").lower() == "deny"
                    and row.schedule == "always" and all_addresses(row.srcaddr) and all_addresses(row.dstaddr)
                    and not any(enabled(x) for x in (row.srcaddr_negate, row.dstaddr_negate, row.service_negate))
                    and not row.raw_extra):
                return True
            return False
        return False

    def trusthost_restricted(self, ip):
        family = 6 if ":" in ip else 4
        if not self.config.system.administrators:
            return False
        for admin in self.config.system.administrators:
            if any(enabled(x) for x in (admin.remote_auth, admin.wildcard, admin.guest_auth, admin.peer_auth)):
                return False
            values = admin.ip6_trusthosts if family == 6 else admin.trusthosts
            if not values:
                return False
            for value in values:
                try:
                    network = ip_network(value.replace(" ", "/"), strict=False)
                    if network.version != family or network.prefixlen == 0:
                        return False
                except ValueError:
                    return False
        return True

    def endpoints(self, iface):
        if iface.ip:
            yield iface.ip, iface.allowaccess
        if not disabled(iface.secondary_ip):
            for secondary in iface.secondary_ips:
                if secondary.ip:
                    yield secondary.ip, secondary.allowaccess
        if iface.ipv6 and iface.ipv6.ip6_address:
            yield iface.ipv6.ip6_address, iface.ipv6.ip6_allowaccess

    def inbound_names(self, vdom):
        return {name for iface in self.config.network.interfaces if scope(iface) == vdom and self.active(iface)
                and self.role(iface) == "wan" for name in self.names(iface)}

    def vip_matches(self, vdom, name, dst, visited=frozenset()):
        if name in (dst or ()):
            return True
        for member in dst or ():
            key = (vdom, member)
            if key in visited or len(visited) >= 32:
                continue
            groups = self.vip_groups[key]
            if len(groups) == 1 and self.vip_matches(vdom, name, groups[0].members, visited | {key}):
                return True
        return False
