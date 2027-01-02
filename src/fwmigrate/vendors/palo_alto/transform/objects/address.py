"""PAN-OS address type normalization and semantic classification."""

from __future__ import annotations

from ipaddress import ip_address, ip_network

from fwmigrate.analysis.objects.semantics import (
    AddressKind,
    AddressSemantics,
    DefinitionStatus,
    ResolutionStatus,
    ValueOrigin,
)
from ...identity import source_identity

PAN_ADDRESS_TYPE_MAP = {
    "ip_netmask": "ip-netmask",
    "ip_range": "ip-range",
    "ip_wildcard": "ip-wildcard",
    "fqdn": "fqdn",
}


def classify_address(item) -> AddressSemantics:
    """Classify an explicit PAN-OS address object without mutating source state."""
    populated = [(field, getattr(item, field)) for field in PAN_ADDRESS_TYPE_MAP if getattr(item, field) is not None]
    if len(populated) > 1:
        return AddressSemantics(
            AddressKind.UNKNOWN,
            None,
            None,
            "; ".join(f"{PAN_ADDRESS_TYPE_MAP[key]}={value}" for key, value in populated),
            ValueOrigin.EXPLICIT,
            DefinitionStatus.AMBIGUOUS,
        )
    if not populated:
        return AddressSemantics(
            AddressKind.UNKNOWN, None, None, None, ValueOrigin.UNKNOWN, DefinitionStatus.INCOMPLETE
        )

    field, raw = populated[0]
    vendor_type = PAN_ADDRESS_TYPE_MAP[field]
    if field == "ip_netmask":
        try:
            network = (
                ip_network(raw, strict=False)
                if "/" in raw
                else ip_network(f"{ip_address(raw)}/{ip_address(raw).max_prefixlen}", strict=False)
            )
        except ValueError:
            return AddressSemantics(
                AddressKind.IP_HOST, vendor_type, None, raw, ValueOrigin.EXPLICIT, DefinitionStatus.INVALID
            )
        kind = AddressKind.IP_HOST if network.prefixlen == network.max_prefixlen else AddressKind.IP_SUBNET
        family = "ipv4" if network.version == 4 else "ipv6"
        return AddressSemantics(
            kind,
            vendor_type,
            network.with_prefixlen,
            raw,
            ValueOrigin.EXPLICIT,
            DefinitionStatus.VALID,
            literal_ip_family=family,
        )
    if field == "ip_range":
        parts = raw.split("-", 1)
        try:
            start, end = (ip_address(value) for value in parts)
            valid = len(parts) == 2 and start.version == end.version and int(start) <= int(end)
        except ValueError:
            valid = False
        family = ("ipv4" if start.version == 4 else "ipv6") if valid else None
        return AddressSemantics(
            AddressKind.IP_RANGE,
            vendor_type,
            f"{start}-{end}" if valid else None,
            raw,
            ValueOrigin.EXPLICIT,
            DefinitionStatus.VALID if valid else DefinitionStatus.INVALID,
            literal_ip_family=family,
        )
    if field == "ip_wildcard":
        # PAN-OS wildcard masks are kept verbatim until a tested matcher exists.
        valid = False
        parts = raw.split("/", 1)
        if len(parts) == 2:
            try:
                mask = ip_address(parts[1])
                valid = (
                    ip_address(parts[0]).version == 4
                    and mask.version == 4
                    and int(str(mask).split(".", 1)[0]) < 128
                )
            except ValueError:
                pass
        return AddressSemantics(
            AddressKind.IP_WILDCARD,
            vendor_type,
            None,
            raw,
            ValueOrigin.EXPLICIT,
            DefinitionStatus.UNVERIFIED if valid else DefinitionStatus.INVALID,
            ResolutionStatus.UNVERIFIED,
            literal_ip_family="ipv4" if valid else None,
        )
    return AddressSemantics(
        AddressKind.FQDN,
        vendor_type,
        raw,
        raw,
        ValueOrigin.EXPLICIT,
        DefinitionStatus.VALID if raw else DefinitionStatus.INCOMPLETE,
        ResolutionStatus.RUNTIME_DEPENDENT,
    )


def address_report_values(item, semantics=None):
    """Canonical presentation of every configured variant and stable ownership."""
    from fwmigrate.source_reporting.address_presentation import project_address
    from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

    semantics = semantics or classify_address(item)
    types = [label for field, label in PAN_ADDRESS_TYPE_MAP.items() if getattr(item, field) is not None]
    return {
        **project_address(
            vendor="palo_alto",
            identity=("palo_alto", *source_identity(item)),
            name=item.name or "",
            scope_id=pan_scope_identity(item.scope) if item.scope else "<unscoped>",
            source_section="address",
            source_path=item.source_path,
            source_type=semantics.effective_vendor_type,
            configured_family=None,
            semantics=semantics,
        ),
        "type": ", ".join(types) or None,
        "value": semantics.source_value,
        "address_family": {"ipv4": "IPv4", "ipv6": "IPv6"}.get(semantics.literal_ip_family),
    }


def transform_addresses(addresses) -> dict[tuple, AddressSemantics]:
    """Classify all configured PAN-OS address objects keyed by source identity."""
    return {source_identity(item): classify_address(item) for item in addresses}


__all__ = [
    "PAN_ADDRESS_TYPE_MAP",
    "address_report_values",
    "classify_address",
    "transform_addresses",
]
