"""PAN-OS interface and interface-import extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.network.interface import (
    PANInterface,
    PANInterfaceIPv6Address,
    PANInterfaceImport,
    PANInterfaceUnit,
    PANLACPSettings,
)

from ...sanitization import sanitize_panos_attributes
from ..common import (
    common_source_kwargs,
    raw_extra,
    scalar_or_member,
    source_fields,
    structured_xml_capture,
    take_leaf,
    value,
)
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def _router_advertisement(element, extra, explicit):
    present, enabled = take_leaf(element, extra, "ipv6/neighbor-discovery/router-advertisement/enable")
    if present:
        explicit.add("ipv6_router_advertisement_enable")
    return enabled


def _lacp(element, extra, explicit):
    fields = {}
    for path, field in (
        ("lacp/enable", "enable"),
        ("lacp/transmission-rate", "transmission_rate"),
        ("lacp/high-availability/passive-pre-negotiation", "passive_pre_negotiation"),
    ):
        present, setting = take_leaf(element, extra, path)
        if present:
            fields[field] = setting
    if fields:
        explicit.add("lacp")
        return PANLACPSettings(**fields)
    return None


def _ipv6(element: ET.Element | None):
    node = element.find("ipv6/address") if element is not None else None
    if node is None:
        return None
    return [
        PANInterfaceIPv6Address(
            address=item.get("name"),
            enable=value(item, "enable"),
            raw_extra=raw_extra(item, {"enable"}),
            explicit_fields={child.tag for child in item if child.tag == "enable"},
        )
        for item in node
    ]


def _ipv4(element: ET.Element | None):
    node = element.find("ip") if element is not None else None
    return [item.get("name") for item in node if item.tag == "entry"] if node is not None else None


def _sdwan_link_settings(element: ET.Element | None) -> tuple[str | None, str | None, str | None, str | None, set[str]]:
    settings = element.find("sdwan-link-settings") if element is not None else None
    if settings is None and element is not None:
        settings = element.find("layer3/sdwan-link-settings")
    if settings is None:
        return None, None, None, None, set()
    upstream = settings.find("upstream-nat")
    upstream_nat = (
        scalar_or_member(upstream, "enable")
        if upstream is not None and len(upstream)
        else scalar_or_member(settings, "upstream-nat")
    )
    if upstream is not None and upstream_nat is None and all(child.tag == "member" for child in upstream):
        upstream_nat = scalar_or_member(settings, "upstream-nat")
    present = {
        field
        for field, tag in (
            ("sdwan_enabled", "enable"),
            ("ipv6_sdwan_enabled", "ipv6-enable"),
            ("sdwan_interface_profile", "sdwan-interface-profile"),
            ("upstream_nat", "upstream-nat"),
        )
        if settings.find(tag) is not None
    }
    return value(settings, "enable"), value(settings, "ipv6-enable"), value(settings, "sdwan-interface-profile"), upstream_nat, present


def _interface_options(node: ET.Element | None, explicit: set[str]) -> dict:
    fields = {}
    if node is None:
        return fields

    def leaf(parent, tag):
        matches = parent.findall(tag)
        return matches[0] if len(matches) == 1 and not matches[0].attrib and not len(matches[0]) else None

    for tag, child_tag, field in (
        ("ndp-proxy", "enabled", "ndp_proxy_enabled"),
        ("lldp", "enable", "lldp_enable"),
    ):
        wrappers = node.findall(tag)
        if len(wrappers) != 1 or wrappers[0].attrib:
            continue
        wrapper = wrappers[0]
        child = leaf(wrapper, child_tag)
        if child is None:
            continue
        fields[field] = value(wrapper, child_tag)
        explicit.add(field)
    wrappers = node.findall("sdwan-link-settings")
    if len(wrappers) == 1 and not wrappers[0].attrib:
        settings = wrappers[0]
        upstream = settings.findall("upstream-nat")
        if len(upstream) == 1 and not upstream[0].attrib:
            branch = upstream[0]
            static_ip = leaf(branch, "static-ip")
            if static_ip is not None:
                fields["upstream_nat_static_ip"] = value(branch, "static-ip")
                explicit.add("upstream_nat_static_ip")
    return fields


def _adjust_tcp_mss(element: ET.Element | None) -> dict[str, object] | None:
    node = element.find("adjust-tcp-mss") if element is not None else None
    if node is None:
        return None
    captured = sanitize_panos_attributes(structured_xml_capture(node))
    return captured if isinstance(captured, dict) else {}


def _sdwan_extra(node: ET.Element | None) -> dict[str, object]:
    settings = node.find("sdwan-link-settings") if node is not None else None
    if settings is None:
        return {}
    extra = raw_extra(settings, {"enable", "ipv6-enable", "sdwan-interface-profile", "upstream-nat"})
    upstream = settings.find("upstream-nat")
    if upstream is not None and len(upstream):
        up_extra = raw_extra(upstream, {"enable", "static-ip"})
        if up_extra:
            extra["upstream-nat"] = up_extra
    return extra


def _ipv6_extra(element: ET.Element) -> dict[str, object]:
    node = element.find("ipv6")
    if node is None:
        return {}
    extra = raw_extra(node, {"address"})
    addresses = node.find("address")
    if addresses is not None:
        address_extra = raw_extra(addresses, {"entry"})
        if address_extra:
            extra["address"] = address_extra
    return extra


def _mode_extra(element: ET.Element, modes: set[str]) -> dict[str, object]:
    known = {
        "layer3": {"interface-management-profile", "mtu", "ip", "ipv6", "units", "aggregate-group", "adjust-tcp-mss"},
        "layer2": {"units", "vlan", "aggregate-group"},
        "virtual-wire": {"virtual-wire"},
        "tap": set(),
        "ha": set(),
        "decrypt-mirror": set(),
    }
    result = {}
    for mode in modes:
        node = element.find(mode)
        extra = raw_extra(node, known[mode])
        ipv6_extra = _ipv6_extra(node) if mode == "layer3" else {}
        if ipv6_extra:
            extra["ipv6"] = ipv6_extra
        if extra:
            result[mode] = extra
    return result


def extract_interface(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> object | None:
    common = common_source_kwargs(element, path, context, source_order, include_name=False)
    if spec.section_id in {"interface_import", "virtual_router_import"}:
        interfaces = [child.text.strip() for child in element if child.tag == "member" and child.text]
        extra, explicit = source_fields(element, spec)
        return PANInterfaceImport(
            scope=context.scope,
            interfaces=interfaces if spec.section_id == "interface_import" else None,
            virtual_routers=interfaces if spec.section_id == "virtual_router_import" else None,
            source_path="/".join(path),
            source_order=source_order,
            raw_extra=extra,
            explicit_fields=explicit,
        )
    if spec.section_id == "interface_unit":
        extra, explicit = source_fields(element, spec)
        ipv6_extra = _ipv6_extra(element)
        if ipv6_extra:
            extra["ipv6"] = ipv6_extra
        ra_enable = _router_advertisement(element, extra, explicit)
        sdwan_enabled, ipv6_sdwan_enabled, sdwan_profile, upstream_nat, sdwan_fields = _sdwan_link_settings(element)
        explicit.update(sdwan_fields)
        netflow = element.find("netflow-profile")
        if netflow is not None and not netflow.attrib and not len(netflow):
            explicit.add("netflow_profile")
            extra.pop("netflow-profile", None)
        adjust_mss = _adjust_tcp_mss(element)
        if adjust_mss is not None:
            explicit.add("adjust_tcp_mss")
            extra.pop("adjust-tcp-mss", None)
        options = _interface_options(element, explicit)
        if "ndp_proxy_enabled" in options and not raw_extra(element.find("ndp-proxy"), {"enabled"}):
            extra.pop("ndp-proxy", None)
        if "lldp_enable" in options and not raw_extra(element.find("lldp"), {"enable"}):
            extra.pop("lldp", None)
        if sdwan_fields:
            if (sdwan_rem := _sdwan_extra(element)):
                extra["sdwan-link-settings"] = sdwan_rem
            else:
                extra.pop("sdwan-link-settings", None)
        return PANInterfaceUnit(
            name=element.get("name"),
            parent=context.interface_name,
            interface_family=context.interface_family,
            **common,
            tag=value(element, "tag"),
            comment=value(element, "comment"),
            ipv4_addresses=_ipv4(element),
            ipv6_addresses=_ipv6(element),
            ipv6_router_advertisement_enable=ra_enable,
            management_profile=value(element, "interface-management-profile"),
            netflow_profile=value(element, "netflow-profile") if netflow is not None and not netflow.attrib and not len(netflow) else None,
            adjust_tcp_mss=adjust_mss,
            sdwan_enabled=sdwan_enabled,
            ipv6_sdwan_enabled=ipv6_sdwan_enabled,
            sdwan_interface_profile=sdwan_profile,
            upstream_nat=upstream_nat,
            raw_extra=extra,
            explicit_fields=explicit,
            **options,
        )
    if not spec.section_id.startswith("interface_") or not context.interface_family:
        return None
    modes = {child.tag for child in element if child.tag in {"layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror"}}
    extra, explicit = source_fields(element, spec)
    explicit.difference_update(modes | {"layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror"})
    if modes:
        explicit.add("mode")
    layer3 = element.find("layer3")
    netflow = layer3.find("netflow-profile") if layer3 is not None else None
    layer_extra_clean_netflow = netflow is not None and not netflow.attrib and not len(netflow)
    if layer_extra_clean_netflow:
        explicit.add("netflow_profile")
    if layer3 is not None:
        explicit.update(
            field
            for field in ("management_profile", "mtu", "ipv4_addresses", "ipv6_addresses")
            if layer3.find(
                {
                    "management_profile": "interface-management-profile",
                    "mtu": "mtu",
                    "ipv4_addresses": "ip",
                    "ipv6_addresses": "ipv6",
                }[field]
            )
            is not None
        )
    mgmt_profile = value(layer3, "interface-management-profile")
    if mgmt_profile is None:
        mgmt_profile = value(element, "interface-management-profile")
        if mgmt_profile is not None:
            explicit.add("management_profile")
    extra.update(_mode_extra(element, modes))
    layer_extra = extra.get("layer3", {})
    if layer_extra_clean_netflow:
        layer_extra.pop("netflow-profile", None)
    options = _interface_options(layer3, explicit)
    if "ndp_proxy_enabled" in options and layer3 is not None and not raw_extra(layer3.find("ndp-proxy"), {"enabled"}):
        layer_extra.pop("ndp-proxy", None)
    top_lldp = value(element.find("lldp"), "enable")
    if top_lldp is not None and "lldp_enable" in options and top_lldp != options["lldp_enable"]:
        extra["lldp"] = sanitize_panos_attributes(structured_xml_capture(element.find("lldp")))
        layer_extra["lldp"] = sanitize_panos_attributes(structured_xml_capture(layer3.find("lldp")))
        options["lldp_enable"] = None
    elif top_lldp is not None and "lldp_enable" not in options:
        options["lldp_enable"] = top_lldp
    elif "lldp_enable" in options and layer3 is not None and not raw_extra(layer3.find("lldp"), {"enable"}):
        layer_extra.pop("lldp", None)
    sdwan_enabled, ipv6_sdwan_enabled, sdwan_profile, upstream_nat, sdwan_fields = _sdwan_link_settings(element)
    explicit.update(sdwan_fields)
    if sdwan_fields and layer3 is not None and layer3.find("sdwan-link-settings") is not None:
        if (sdwan_rem := _sdwan_extra(layer3)):
            layer_extra["sdwan-link-settings"] = sdwan_rem
        else:
            layer_extra.pop("sdwan-link-settings", None)
    ra_enable = _router_advertisement(layer3, layer_extra, explicit)
    lacp = None
    if context.interface_family == "aggregate-ethernet" and len(modes) == 1:
        mode = next(iter(modes))
        if mode in {"layer2", "layer3"} and isinstance(extra.get(mode), dict):
            lacp = _lacp(element.find(mode), extra[mode], explicit)
            if not extra[mode]:
                extra.pop(mode)
    wire_lldp = value(element, "virtual-wire/lldp/enable")
    if wire_lldp is not None and options.get("lldp_enable") in (None, wire_lldp):
        present, enabled = take_leaf(element, extra, "virtual-wire/lldp/enable")
        if present:
            options["lldp_enable"] = enabled
            explicit.add("lldp_enable")
    if layer_extra:
        extra["layer3"] = layer_extra
    else:
        extra.pop("layer3", None)
    aggregate = (
        scalar_or_member(element, "aggregate-group")
        or scalar_or_member(layer3, "aggregate-group")
        or scalar_or_member(element.find("layer2"), "aggregate-group")
    )
    if aggregate:
        explicit.add("aggregate-group")
    adjust_mss = _adjust_tcp_mss(layer3)
    if adjust_mss is not None:
        explicit.add("adjust_tcp_mss")
    return PANInterface(
        name=element.get("name"),
        **common,
        interface_family=context.interface_family,
        aggregate_group=aggregate,
        mode=next(iter(modes)) if len(modes) == 1 else sorted(modes) if modes else None,
        comment=value(element, "comment"),
        link_state=value(element, "link-state"),
        speed=value(element, "speed"),
        duplex=value(element, "duplex"),
        management_profile=mgmt_profile,
        netflow_profile=value(layer3, "netflow-profile") if layer_extra_clean_netflow else None,
        adjust_tcp_mss=adjust_mss,
        mtu=value(layer3, "mtu"),
        ipv4_addresses=_ipv4(layer3),
        ipv6_addresses=_ipv6(layer3),
        ipv6_router_advertisement_enable=ra_enable,
        lacp=lacp,
        vlan=value(element, "vlan"),
        sdwan_enabled=sdwan_enabled,
        ipv6_sdwan_enabled=ipv6_sdwan_enabled,
        sdwan_interface_profile=sdwan_profile,
        upstream_nat=upstream_nat,
        raw_extra=extra,
        explicit_fields=explicit,
        **options,
    )
