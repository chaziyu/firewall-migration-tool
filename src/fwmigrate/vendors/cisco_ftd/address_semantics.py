"""Project native FTD address definitions onto the shared report vocabulary."""
from ipaddress import ip_address, ip_network

from fwmigrate.analysis.objects.semantics import (
    AddressKind, AddressSemantics, DefinitionStatus, ResolutionStatus, ValueOrigin,
)


def classify_address(item) -> AddressSemantics:
    native = str(item.address_type or "").strip() or None
    kind_name = (native or "").casefold()
    raw = item.value if isinstance(item.value, str) else None
    text = raw.strip() if raw else ""
    origin = ValueOrigin.EXPLICIT if native else ValueOrigin.UNKNOWN
    family = item.address_family

    def result(kind, normalized=None, status=DefinitionStatus.VALID,
               resolution=ResolutionStatus.NOT_APPLICABLE, literal_family=None):
        return AddressSemantics(
            kind, native, normalized, raw, origin, status, resolution,
            literal_ip_family=literal_family or family,
        )

    if kind_name in {"host", "hosts", "network", "networks", "subnet", "ip-netmask", "ip_netmask"}:
        host = kind_name in {"host", "hosts"}
        kind = AddressKind.IP_HOST if host else AddressKind.IP_SUBNET
        if not text:
            return result(kind, status=DefinitionStatus.INCOMPLETE)
        try:
            parts = text.split()
            network = ip_network((parts[0], parts[1]), strict=False) if len(parts) == 2 else ip_network(text, strict=False)
            if host and network.prefixlen != network.max_prefixlen:
                raise ValueError("Host definition is not a single address")
        except ValueError:
            return result(kind, status=DefinitionStatus.INVALID)
        kind = AddressKind.IP_HOST if network.prefixlen == network.max_prefixlen else AddressKind.IP_SUBNET
        return result(kind, network.with_prefixlen, literal_family=f"ipv{network.version}")
    if kind_name in {"range", "ranges", "iprange", "ip_range", "ip-range", "address-range"}:
        if not text:
            return result(AddressKind.IP_RANGE, status=DefinitionStatus.INCOMPLETE)
        try:
            start, end = (ip_address(part.strip()) for part in text.split("-", 1))
            if start.version != end.version or int(start) > int(end):
                raise ValueError("Invalid address range")
        except ValueError:
            return result(AddressKind.IP_RANGE, status=DefinitionStatus.INVALID)
        return result(AddressKind.IP_RANGE, f"{start}-{end}", literal_family=f"ipv{start.version}")
    if kind_name in {"fqdn", "wildcard-fqdn", "wildcard_fqdn"}:
        kind = AddressKind.WILDCARD_FQDN if kind_name != "fqdn" or any(ch in text for ch in "*?[]") else AddressKind.FQDN
        return result(kind, text or None,
                      DefinitionStatus.VALID if text else DefinitionStatus.INCOMPLETE,
                      ResolutionStatus.RUNTIME_DEPENDENT)
    if kind_name in {"wildcard", "wildcardmask", "ip-wildcard", "ip_wildcard"}:
        return result(AddressKind.IP_WILDCARD, text or None,
                      DefinitionStatus.UNVERIFIED if text else DefinitionStatus.INCOMPLETE)
    return result(AddressKind.UNKNOWN, status=DefinitionStatus.UNVERIFIED if native else DefinitionStatus.INCOMPLETE)
