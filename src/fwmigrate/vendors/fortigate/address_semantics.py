"""Evidence-backed FortiGate address presentation semantics."""

from ipaddress import ip_address, ip_network

from fwmigrate.analysis.objects.semantics import (
    AddressKind,
    AddressSemantics,
    DefinitionStatus,
    ResolutionStatus,
    ValueOrigin,
)


# Exact cited versions retain their evidence IDs; IPv4 defaults also apply to unlisted releases.
# See docs/references/semantic/address_semantics.md for the presentation policy.
_DEFAULTS = {
    ("6.4.10", "ipv4"): ("ipmask", "FG-6.4.10-ADDRESS-TYPE-DEFAULT"),
    ("7.2.0", "ipv4"): ("ipmask", "FG-7.2.0-ADDRESS-TYPE-DEFAULT"),
    ("7.4.10", "ipv4"): ("ipmask", "FG-7.4.10-ADDRESS-TYPE-DEFAULT"),
    ("7.6.1", "ipv4"): ("ipmask", "FG-7.6.1-ADDRESS-TYPE-DEFAULT"),
    ("7.6.6", "ipv4"): ("ipmask", "FG-7.6.6-ADDRESS-TYPE-DEFAULT"),
    ("7.6.6", "ipv6"): ("ipprefix", "FG-7.6.6-ADDRESS6-TYPE-DEFAULT"),
    ("7.4.10", "ipv6"): ("ipprefix", "FG-7.4.10-ADDRESS6-TYPE-DEFAULT"),
}
_KNOWN_TYPES = {
    "ipmask", "ipprefix", "iprange", "fqdn", "wildcard", "interface-subnet",
    "dynamic", "geography", "mac", "route-tag", "vip", "ztna-ems-tag",
}


def _network(raw: str | None, family: str):
    if not raw:
        return None
    try:
        if family == "ipv4" and "/" not in raw:
            parts = raw.split()
            if len(parts) == 2:
                return ip_network((parts[0], parts[1]), strict=False)
            address = ip_address(raw)
            return ip_network(f"{address}/{address.max_prefixlen}", strict=False)
        if family == "ipv6" and "/" not in raw:
            address = ip_address(raw)
            return ip_network(f"{address}/{address.max_prefixlen}", strict=False)
        return ip_network(raw, strict=False)
    except ValueError:
        return None


def classify_address(item, *, fortios_version: str | None = None) -> AddressSemantics:
    family = str(item.address_family or "ipv4").lower()
    vendor_type = item.type
    origin = ValueOrigin.EXPLICIT if vendor_type else ValueOrigin.UNKNOWN
    evidence: tuple[str, ...] = ()
    # A selector that conflicts with a default is evidence, not permission
    # to synthesize an unrestricted subnet.
    other_selector = any(value not in (None, "", []) for value in (
        item.ip6, item.start_ip, item.end_ip, item.fqdn, item.wildcard,
        item.wildcard_fqdn, item.interface, item.country, item.macaddr,
        item.sub_type, item.obj_type, item.obj_tag, item.tag_type,
    )) or any(key not in {"uuid", "color", "comment", "allow-routing", "associated-interface", "fabric-object"} for key in item.raw_extra)
    if vendor_type is None and "type" not in item.explicit_fields and not (family == "ipv4" and other_selector):
        default = _DEFAULTS.get((fortios_version or "", family))
        if default is None and family == "ipv4":
            default = ("ipmask", "FG-IPV4-ADDRESS-TYPE-DEFAULT")
        if default:
            vendor_type, evidence_id = default
            evidence = (evidence_id,)
            origin = ValueOrigin.VENDOR_DEFAULT

    selectors = {
        "ipmask": item.subnet,
        "ipprefix": item.ip6,
        "iprange": f"{item.start_ip or ''}-{item.end_ip or ''}" if item.start_ip or item.end_ip else None,
        "fqdn": item.fqdn,
        "wildcard": item.wildcard,
        "interface-subnet": item.interface,
        "dynamic": item.sub_type or item.obj_type or item.obj_tag,
        "geography": item.country,
        "mac": item.macaddr,
        "route-tag": item.raw_extra.get("route-tag"),
    }
    raw_value = selectors.get(vendor_type) if vendor_type else None
    if vendor_type == "ipmask":
        # Source values stay absent when a documented default supplies the value.
        if (item.subnet is None and family == "ipv4" and not other_selector
                and "subnet" not in item.explicit_fields):
            subnet_evidence = (
                f"FG-{fortios_version}-ADDRESS-SUBNET-DEFAULT"
                if (fortios_version or "", "ipv4") in _DEFAULTS
                else "FG-IPV4-ADDRESS-SUBNET-DEFAULT"
            )
            return AddressSemantics(
                AddressKind.IP_SUBNET, vendor_type, "0.0.0.0/0", None, origin,
                DefinitionStatus.VALID,
                ResolutionStatus.RUNTIME_DEPENDENT if item.name.casefold() in {"fabric_device", "firewall_auth_portal_address"} else ResolutionStatus.NOT_APPLICABLE,
                evidence_ids=(*evidence, subnet_evidence),
                literal_ip_family="ipv4",
            )
        network = _network(item.subnet, "ipv4")
        if network is not None and network.version != 4:
            network = None
        if network is None:
            status = DefinitionStatus.INCOMPLETE if not item.subnet else DefinitionStatus.INVALID
            return AddressSemantics(AddressKind.IP_HOST, vendor_type, None, item.subnet, origin, status,
                                    evidence_ids=evidence, literal_ip_family="ipv4")
        kind = AddressKind.IP_HOST if network.prefixlen == network.max_prefixlen else AddressKind.IP_SUBNET
        return AddressSemantics(kind, vendor_type, network.with_prefixlen, item.subnet, origin,
                                DefinitionStatus.VALID, evidence_ids=evidence, literal_ip_family="ipv4")
    if vendor_type == "ipprefix":
        network = _network(item.ip6, "ipv6")
        if network is not None and network.version != 6:
            network = None
        if network is None:
            status = DefinitionStatus.INCOMPLETE if not item.ip6 else DefinitionStatus.INVALID
            return AddressSemantics(AddressKind.IP_HOST, vendor_type, None, item.ip6, origin, status,
                                    evidence_ids=evidence, literal_ip_family="ipv6")
        kind = AddressKind.IP_HOST if network.prefixlen == network.max_prefixlen else AddressKind.IP_SUBNET
        return AddressSemantics(kind, vendor_type, network.with_prefixlen, item.ip6, origin,
                                DefinitionStatus.VALID, evidence_ids=evidence, literal_ip_family="ipv6")
    if vendor_type == "iprange":
        parts = raw_value.split("-", 1) if raw_value else []
        try:
            start, end = (ip_address(value) for value in parts)
            valid = len(parts) == 2 and start.version == end.version and int(start) <= int(end)
        except ValueError:
            valid = False
        return AddressSemantics(AddressKind.IP_RANGE, vendor_type, f"{start}-{end}" if valid else None,
                                raw_value, origin, DefinitionStatus.VALID if valid else
                                (DefinitionStatus.INCOMPLETE if not raw_value else DefinitionStatus.INVALID),
                                evidence_ids=evidence, literal_ip_family=("ipv4" if start.version == 4 else "ipv6") if valid else None)
    if vendor_type == "fqdn":
        kind = AddressKind.WILDCARD_FQDN if isinstance(item.fqdn, str) and any(c in item.fqdn for c in "*?[]") else AddressKind.FQDN
        status = DefinitionStatus.VALID if item.fqdn else DefinitionStatus.INCOMPLETE
        return AddressSemantics(kind, vendor_type, item.fqdn, item.fqdn, origin, status,
                                ResolutionStatus.RUNTIME_DEPENDENT, evidence_ids=evidence)
    if vendor_type == "wildcard":
        return AddressSemantics(AddressKind.IP_WILDCARD, vendor_type, item.wildcard, item.wildcard, origin,
                                DefinitionStatus.VALID if item.wildcard else DefinitionStatus.INCOMPLETE,
                                ResolutionStatus.UNVERIFIED, evidence_ids=evidence)
    mapped = {
        "interface-subnet": AddressKind.INTERFACE_SUBNET, "dynamic": AddressKind.DYNAMIC,
        "geography": AddressKind.GEOGRAPHY, "mac": AddressKind.MAC,
        "route-tag": AddressKind.ROUTE_TAG,
    }
    if vendor_type in mapped:
        status = DefinitionStatus.VALID if raw_value not in (None, "", []) else DefinitionStatus.INCOMPLETE
        resolution = ResolutionStatus.RUNTIME_DEPENDENT if vendor_type in {"interface-subnet", "dynamic", "geography"} else ResolutionStatus.NOT_APPLICABLE
        return AddressSemantics(mapped[vendor_type], vendor_type, str(raw_value) if raw_value is not None else None,
                                str(raw_value) if raw_value is not None else None, origin, status, resolution,
                                evidence_ids=evidence)
    if vendor_type:
        kind = AddressKind.VENDOR_SPECIFIC if vendor_type in _KNOWN_TYPES else AddressKind.UNKNOWN
        status = DefinitionStatus.UNVERIFIED if kind is AddressKind.VENDOR_SPECIFIC else DefinitionStatus.UNSUPPORTED
        return AddressSemantics(kind, vendor_type, str(raw_value) if raw_value is not None else None,
                                str(raw_value) if raw_value is not None else None, origin, status,
                                evidence_ids=evidence)
    present = [name for name, value in (("ipmask", item.subnet), ("ipprefix", item.ip6), ("iprange", selectors["iprange"]),
                                         ("fqdn", item.fqdn), ("wildcard", item.wildcard)) if value is not None]
    if len(present) == 1:
        inferred = item.model_copy(update={"type": present[0]})
        result = classify_address(inferred)
        return AddressSemantics(result.address_kind, result.effective_vendor_type, result.normalized_value,
                                result.source_value, ValueOrigin.INFERRED, result.definition_status,
                                result.resolution_status, result.evidence_ids, result.literal_ip_family)
    return AddressSemantics(AddressKind.UNKNOWN, None, None, None, origin,
                            DefinitionStatus.AMBIGUOUS if len(present) > 1 else DefinitionStatus.INCOMPLETE)
