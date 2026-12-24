"""Cisco ASA address presentation semantics."""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any

from fwmigrate.analysis.objects.semantics import (
    AddressKind,
    AddressSemantics,
    DefinitionStatus,
    ResolutionStatus,
    ValueOrigin,
)
from fwmigrate.source_reporting.address_presentation import address_object_id
from .model.address import CiscoNameAlias, CiscoNetworkObject


def asa_object_id(section: str, scope: str | None, name: str | None, occurrence: int = 0) -> str:
    """Return a deterministic object_id for a Cisco ASA source object."""
    return address_object_id(("cisco_asa", scope, section, name or "", occurrence))


def _parse_network(raw: str | None):
    if not raw:
        return None
    text = raw.strip()
    try:
        if "/" not in text:
            parts = text.split()
            if len(parts) == 2:
                return ip_network((parts[0], parts[1]), strict=False)
            addr = ip_address(text)
            return ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        return ip_network(text, strict=False)
    except ValueError:
        return None


def classify_address(item: CiscoNetworkObject) -> AddressSemantics:
    """Classify a Cisco ASA `CiscoNetworkObject` into shared AddressSemantics."""
    vendor_type = (item.type or "").strip().lower() or None
    raw_value = item.value
    origin = ValueOrigin.EXPLICIT if vendor_type else ValueOrigin.UNKNOWN

    if vendor_type == "host":
        if not raw_value:
            return AddressSemantics(
                AddressKind.IP_HOST, vendor_type, None, raw_value, origin,
                DefinitionStatus.INCOMPLETE, literal_ip_family=item.address_family,
            )
        try:
            addr = ip_address(raw_value.strip())
            net = ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
            return AddressSemantics(
                AddressKind.IP_HOST, vendor_type, net.with_prefixlen, raw_value, origin,
                DefinitionStatus.VALID, literal_ip_family=f"ipv{addr.version}",
            )
        except ValueError:
            return AddressSemantics(
                AddressKind.IP_HOST, vendor_type, None, raw_value, origin,
                DefinitionStatus.INVALID, literal_ip_family=item.address_family,
            )

    if vendor_type == "subnet":
        network = _parse_network(raw_value)
        if network is None:
            status = DefinitionStatus.INCOMPLETE if not raw_value else DefinitionStatus.INVALID
            return AddressSemantics(
                AddressKind.IP_SUBNET, vendor_type, None, raw_value, origin,
                status, literal_ip_family=item.address_family,
            )
        kind = AddressKind.IP_HOST if network.prefixlen == network.max_prefixlen else AddressKind.IP_SUBNET
        return AddressSemantics(
            kind, vendor_type, network.with_prefixlen, raw_value, origin,
            DefinitionStatus.VALID, literal_ip_family=f"ipv{network.version}",
        )

    if vendor_type == "range":
        parts = [p.strip() for p in raw_value.split("-", 1)] if raw_value else []
        try:
            if len(parts) != 2:
                raise ValueError
            start, end = ip_address(parts[0]), ip_address(parts[1])
            if start.version != end.version or int(start) > int(end):
                raise ValueError
            return AddressSemantics(
                AddressKind.IP_RANGE, vendor_type, f"{start}-{end}", raw_value, origin,
                DefinitionStatus.VALID, literal_ip_family=f"ipv{start.version}",
            )
        except ValueError:
            status = DefinitionStatus.INCOMPLETE if not raw_value else DefinitionStatus.INVALID
            return AddressSemantics(
                AddressKind.IP_RANGE, vendor_type, None, raw_value, origin,
                status, literal_ip_family=item.address_family,
            )

    if vendor_type == "fqdn":
        kind = (
            AddressKind.WILDCARD_FQDN
            if isinstance(raw_value, str) and any(ch in raw_value for ch in "*?[]")
            else AddressKind.FQDN
        )
        status = DefinitionStatus.VALID if raw_value else DefinitionStatus.INCOMPLETE
        return AddressSemantics(
            kind, vendor_type, raw_value, raw_value, origin, status,
            ResolutionStatus.RUNTIME_DEPENDENT, literal_ip_family=item.address_family,
        )

    if vendor_type:
        return AddressSemantics(
            AddressKind.VENDOR_SPECIFIC, vendor_type, raw_value, raw_value, origin,
            DefinitionStatus.UNVERIFIED, literal_ip_family=item.address_family,
        )

    attrs: dict[str, Any] = item.source_attributes or {}
    has_invalid = any(
        key in attrs
        for key in ("invalid_host", "invalid_subnet", "invalid_range", "invalid_definitions", "conflicting_definitions")
    )
    return AddressSemantics(
        AddressKind.UNKNOWN, None, None, raw_value, origin,
        DefinitionStatus.INVALID if has_invalid else DefinitionStatus.INCOMPLETE,
        literal_ip_family=item.address_family,
    )


def classify_name_alias(item: CiscoNameAlias) -> AddressSemantics:
    """Classify a Cisco ASA `name <ip> <alias>` record into AddressSemantics."""
    raw = (item.ip_address or "").strip()
    if not raw:
        return AddressSemantics(
            AddressKind.IP_HOST, "name", None, item.ip_address, ValueOrigin.EXPLICIT,
            DefinitionStatus.INCOMPLETE, literal_ip_family=item.address_family,
        )
    try:
        addr = ip_address(raw)
        net = ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        return AddressSemantics(
            AddressKind.IP_HOST, "name", net.with_prefixlen, raw, ValueOrigin.EXPLICIT,
            DefinitionStatus.VALID, literal_ip_family=f"ipv{addr.version}",
        )
    except ValueError:
        return AddressSemantics(
            AddressKind.IP_HOST, "name", None, raw, ValueOrigin.EXPLICIT,
            DefinitionStatus.INVALID, literal_ip_family=item.address_family,
        )


def classify_inline_endpoint(value: str | None) -> AddressSemantics:
    """Classify an inline ASA ACL/NAT endpoint string into AddressSemantics."""
    raw = (value or "").strip()
    if not raw:
        return AddressSemantics(
            AddressKind.UNKNOWN, None, None, value, ValueOrigin.UNKNOWN, DefinitionStatus.INCOMPLETE,
        )
    low = raw.lower()
    if low in {"any", "any4", "any6"}:
        family = "ipv4" if low == "any4" else "ipv6" if low == "any6" else None
        return AddressSemantics(
            AddressKind.SPECIAL, "any", low, raw, ValueOrigin.EXPLICIT,
            DefinitionStatus.VALID, literal_ip_family=family,
        )
    if "-" in raw and "/" not in raw:
        parts = [p.strip() for p in raw.split("-", 1)]
        try:
            start, end = ip_address(parts[0]), ip_address(parts[1])
            if start.version == end.version and int(start) <= int(end):
                return AddressSemantics(
                    AddressKind.IP_RANGE, "range", f"{start}-{end}", raw, ValueOrigin.INFERRED,
                    DefinitionStatus.VALID, literal_ip_family=f"ipv{start.version}",
                )
        except ValueError:
            pass
    network = _parse_network(raw)
    if network is not None:
        is_host = network.prefixlen == network.max_prefixlen
        return AddressSemantics(
            AddressKind.IP_HOST if is_host else AddressKind.IP_SUBNET,
            "host" if is_host else "subnet",
            network.with_prefixlen,
            raw,
            ValueOrigin.INFERRED,
            DefinitionStatus.VALID,
            literal_ip_family=f"ipv{network.version}",
        )
    return AddressSemantics(
        AddressKind.UNKNOWN, None, raw, raw, ValueOrigin.UNKNOWN, DefinitionStatus.UNVERIFIED,
    )
