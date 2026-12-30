"""Consolidated PAN-OS IPsec tunnel, proxy-ID, and crypto profile extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.palo_alto.model.vpn.ipsec import (
    PANIPsecCryptoProfile,
    PANIPsecProxyID,
    PANIPsecTunnel,
)

from ..common import (
    build_named_model,
    common_source_kwargs,
    non_empty_text,
    optional_value,
    raw_extra,
    read_generic_value,
    scalar_or_member,
    source_fields,
    structured_xml_capture,
    value,
)
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_ipsec_crypto(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANIPsecCryptoProfile:
    item = build_named_model(PANIPsecCryptoProfile, element, path, context, source_order, spec)
    for field, tag in (
        ("esp_encryption", "esp/encryption"),
        ("esp_authentication", "esp/authentication"),
        ("ah_authentication", "ah/authentication"),
    ):
        node = element.find(tag)
        if node is not None:
            setattr(item, field, [non_empty_text(member) or "" for member in node.findall("member")])
            item.explicit_fields.add(field)
    for field, tag in (("dh_group", "dh-group"), ("protocol", "protocol")):
        node = element.find(tag)
        if node is not None and len(node) == 0:
            setattr(item, field, non_empty_text(node))
            item.explicit_fields.add(field)
        elif node is not None:
            item.raw_extra[tag] = sanitize_source_attributes(structured_xml_capture(node))
    lifetime = element.find("lifetime")
    branch = next(iter(lifetime), None) if lifetime is not None else None
    if branch is not None:
        item.lifetime_unit, item.lifetime_value = branch.tag, non_empty_text(branch)
        item.explicit_fields.update({"lifetime_unit", "lifetime_value"})
    return item


def _extract_proxy_protocol(node: ET.Element | None):
    if node is None:
        return None, None, None, None, {}
    branch = next(iter(node), None)
    if branch is None:
        return non_empty_text(node), None, None, None, {}
    if branch.tag in {"tcp", "udp"}:
        branch_extra = raw_extra(branch, {"local-port", "remote-port"})
        extra = {branch.tag: branch_extra} if branch_extra else {}
        return branch.tag, None, optional_value(branch, "local-port"), optional_value(branch, "remote-port"), extra
    if branch.tag == "any":
        return "any", None, None, None, raw_extra(branch, set())
    if branch.tag == "number":
        return None, non_empty_text(branch), None, None, {}
    return None, None, None, None, {branch.tag: structured_xml_capture(branch)}


def _proxy_value(element: ET.Element, tag: str):
    extracted = read_generic_value(element, tag)
    if isinstance(extracted, list):
        return extracted[0] if extracted else None
    return extracted


def extract_ipsec_proxy(element: ET.Element) -> PANIPsecProxyID:
    protocol, protocol_number, nested_local_port, nested_remote_port, protocol_extra = _extract_proxy_protocol(
        element.find("protocol")
    )
    known = {"address-family", "local", "remote", "protocol", "protocol-number", "local-port", "remote-port"}
    extra = raw_extra(element, known)
    if protocol_extra:
        extra["protocol"] = protocol_extra
    explicit = {child.tag.replace("-", "_") for child in element if child.tag in known}
    if protocol_number is not None:
        explicit.add("protocol_number")
    if nested_local_port is not None:
        explicit.add("local_port")
    if nested_remote_port is not None:
        explicit.add("remote_port")
    proto_node = element.find("protocol")
    return PANIPsecProxyID(
        name=element.get("name"),
        address_family=optional_value(element, "address-family"),
        local=_proxy_value(element, "local"),
        remote=_proxy_value(element, "remote"),
        protocol=protocol if proto_node is not None and len(proto_node) else _proxy_value(element, "protocol"),
        protocol_number=protocol_number or _proxy_value(element, "protocol-number"),
        local_port=nested_local_port or _proxy_value(element, "local-port"),
        remote_port=nested_remote_port or _proxy_value(element, "remote-port"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_ipsec_tunnel(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANIPsecTunnel:
    extra, explicit = source_fields(element, spec)
    manual_key = element.find("manual-key")
    manual_local = manual_key.find("local-address") if manual_key is not None else None
    manual_interface = value(manual_local, "interface")
    manual_local_ip = value(manual_local, "ip")
    manual_floating_ip = value(manual_local, "floating-ip")
    for field, node in (
        ("manual_key_interface", "interface"),
        ("manual_key_local_ip", "ip"),
        ("manual_key_local_floating_ip", "floating-ip"),
    ):
        if manual_local is not None and manual_local.find(node) is not None:
            explicit.add(field)
    if manual_local is not None:
        unknown = raw_extra(manual_local, {"interface", "ip", "floating-ip"})
        if unknown:
            extra["manual-key"] = {"local-address": unknown}
    auto_key = element.find("auto-key")
    key_type = (
        "manual"
        if manual_key is not None and auto_key is None
        else "auto" if auto_key is not None and manual_key is None else None
    )
    if key_type is not None:
        explicit.add("key_type")
    gateways = auto_key.find("ike-gateway") if auto_key is not None else None
    gateway_names = (
        [
            child.get("name") if child.tag == "entry" else (child.text or "").strip()
            for child in gateways
            if child.tag in {"entry", "member"}
        ]
        if gateways is not None
        else None
    )
    if gateways is not None:
        explicit.add("ike_gateways")
    monitor = element.find("tunnel-monitor")
    monitor_fields = {
        "enable": "tunnel_monitor",
        "destination-ip": "tunnel_monitor_destination_ip",
        "tunnel-monitor-profile": "tunnel_monitor_profile",
        "proxy-id": "tunnel_monitor_proxy_id",
    }
    monitor_values = {}
    if monitor is not None and len(monitor):
        explicit.discard("tunnel_monitor")
        for tag, field in monitor_fields.items():
            monitor_values[field] = value(monitor, tag)
            if monitor.find(tag) is not None:
                explicit.add(field)
        monitor_extra = raw_extra(monitor, set(monitor_fields))
        if monitor_extra:
            extra["tunnel-monitor"] = monitor_extra
    else:
        monitor_values["tunnel_monitor"] = value(element, "tunnel-monitor")
    crypto_profile = scalar_or_member(auto_key, "ipsec-crypto-profile") if auto_key is not None else None
    crypto_profile = crypto_profile or value(element, "ipsec-crypto-profile")
    if auto_key is not None and auto_key.find("ipsec-crypto-profile") is not None:
        explicit.add("ipsec_crypto_profile")

    manual_key_configured = None
    if manual_key is not None and any(node.tag == "key" for node in manual_key.iter()):
        manual_key_configured = True
        explicit.add("manual_key_configured")

    proxy_ids: list[PANIPsecProxyID] = []
    for family, tag in (("ipv4", "proxy-id"), ("ipv6", "proxy-id-v6")):
        for entry in auto_key.findall(f"{tag}/entry") if auto_key is not None else ():
            proxy = extract_ipsec_proxy(entry)
            if proxy.address_family is None:
                proxy.address_family = family
            proxy_ids.append(proxy)

    return PANIPsecTunnel(
        **common_source_kwargs(element, path, context, source_order),
        tunnel_interface=scalar_or_member(element, "tunnel-interface"),
        disabled=value(element, "disabled"),
        key_type=key_type,
        manual_key_interface=manual_interface,
        manual_key_local_ip=manual_local_ip,
        manual_key_local_floating_ip=manual_floating_ip,
        manual_key_configured=manual_key_configured,
        ipsec_crypto_profile=crypto_profile,
        **monitor_values,
        globalprotect_satellite=value(element, "global-protect-satellite"),
        ike_gateways=gateway_names,
        proxy_ids=proxy_ids or None,
        raw_extra=extra,
        explicit_fields=explicit,
    )
