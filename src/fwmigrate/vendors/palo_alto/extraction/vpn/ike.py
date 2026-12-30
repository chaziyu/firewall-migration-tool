"""PAN-OS IKE gateway and crypto profile extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.vpn.ike import PANIKECryptoProfile, PANIKEGateway

from ..common import build_named_model, non_empty_text, raw_extra, read_generic_value, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_ike_gateway(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANIKEGateway:
    item = build_named_model(
        PANIKEGateway,
        element,
        path,
        context,
        source_order,
        spec,
        secret_fields=("pre_shared_key_configured",),
    )
    item.explicit_fields.discard("authentication")
    paths = {
        "local_interface": ("local-address/interface",),
        "local_ip": ("local-address/ip",),
        "ike_version": ("protocol/version",),
        "ikev1_exchange_mode": ("protocol/ikev1/exchange-mode",),
        "ikev1_crypto_profile": ("protocol/ikev1/ike-crypto-profile",),
        "ikev2_crypto_profile": ("protocol/ikev2/ike-crypto-profile",),
        "ikev2_require_cookie": ("protocol/ikev2/require-cookie",),
        "ikev1_dpd_enabled": ("protocol/ikev1/dpd/enable",),
        "ikev1_dpd_interval": ("protocol/ikev1/dpd/interval",),
        "ikev1_dpd_retry": ("protocol/ikev1/dpd/retry",),
        "ikev2_dpd_enabled": ("protocol/ikev2/dpd/enable",),
        "ikev2_dpd_interval": ("protocol/ikev2/dpd/interval",),
        "nat_traversal": ("protocol-common/nat-traversal/enable",),
        "nat_traversal_keepalive": ("protocol-common/nat-traversal/keep-alive-interval",),
        "nat_traversal_udp_checksum": ("protocol-common/nat-traversal/udp-checksum-enable",),
        "passive_mode": ("protocol-common/passive-mode",),
        "fragmentation": ("protocol-common/fragmentation/enable",),
    }
    for field, alternatives in paths.items():
        for source_path in alternatives:
            if element.find(source_path) is not None:
                setattr(item, field, read_generic_value(element, source_path))
                item.explicit_fields.add(field)
                break
    for container_tag, known_children in (("local-address", {"interface", "ip"}),):
        item.raw_extra.pop(container_tag, None)
        if (node := element.find(container_tag)) is not None and (extra := raw_extra(node, known_children)):
            item.raw_extra[container_tag] = extra
    item.raw_extra.pop("protocol", None)
    if (proto := element.find("protocol")) is not None:
        proto_extra = raw_extra(proto, {"version", "ikev1", "ikev2"})
        for ver_tag, known_ver in (
            ("ikev1", {"exchange-mode", "ike-crypto-profile", "dpd"}),
            ("ikev2", {"ike-crypto-profile", "require-cookie", "dpd"}),
        ):
            if (ver_node := proto.find(ver_tag)) is not None:
                ver_extra = raw_extra(ver_node, known_ver)
                dpd_known = {"enable", "interval", "retry"} if ver_tag == "ikev1" else {"enable", "interval"}
                if (dpd := ver_node.find("dpd")) is not None and (dpd_extra := raw_extra(dpd, dpd_known)):
                    ver_extra["dpd"] = dpd_extra
                if ver_extra:
                    proto_extra[ver_tag] = ver_extra
        if proto_extra:
            item.raw_extra["protocol"] = proto_extra
    item.raw_extra.pop("protocol-common", None)
    if (pcommon := element.find("protocol-common")) is not None:
        pcommon_extra = raw_extra(pcommon, {"nat-traversal", "passive-mode", "fragmentation"})
        if (nat_t := pcommon.find("nat-traversal")) is not None and (
            nat_t_extra := raw_extra(nat_t, {"enable", "keep-alive-interval", "udp-checksum-enable"})
        ):
            pcommon_extra["nat-traversal"] = nat_t_extra
        if (frag := pcommon.find("fragmentation")) is not None and (frag_extra := raw_extra(frag, {"enable"})):
            pcommon_extra["fragmentation"] = frag_extra
        if pcommon_extra:
            item.raw_extra["protocol-common"] = pcommon_extra
    peer = element.find("peer-address")
    if peer is not None:
        branch = next(iter(peer), None)
        if branch is not None:
            item.peer_address_type = branch.tag
            item.peer_address = non_empty_text(branch)
            item.explicit_fields.update({"peer_address_type", "peer_address"})
    authentication = element.find("authentication")
    if authentication is not None:
        branch = next(iter(authentication), None)
        if branch is not None:
            item.authentication_method = branch.tag
            item.explicit_fields.add("authentication_method")
        auth_extra = raw_extra(authentication, {"pre-shared-key"})
        if auth_extra:
            item.raw_extra["authentication"] = auth_extra
    for field, tag in (("local_id", "local-id"), ("peer_id", "peer-id")):
        node = element.find(tag)
        if node is not None:
            if len(node) == 0:
                setattr(item, field, non_empty_text(node))
                item.explicit_fields.add(field)
            else:
                value_node = node.find("id")
                type_node = node.find("type")
                if value_node is not None:
                    setattr(item, field, non_empty_text(value_node))
                    item.explicit_fields.add(field)
                if type_node is not None:
                    type_field = f"{field}_type"
                    setattr(item, type_field, non_empty_text(type_node))
                    item.explicit_fields.add(type_field)
                unknown = raw_extra(node, {"id", "type"})
                if unknown:
                    item.raw_extra[tag] = unknown
    if any(
        element.find(source_path) is not None
        for source_path in ("pre-shared-key", "authentication/pre-shared-key", "authentication/pre-shared-key/key")
    ):
        item.pre_shared_key_configured = True
        item.explicit_fields.add("pre_shared_key_configured")
    return item


def extract_ike_crypto(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANIKECryptoProfile:
    item = build_named_model(PANIKECryptoProfile, element, path, context, source_order, spec)
    authentication = element.find("authentication")
    hash_node = element.find("hash")
    for field, tag in (
        ("encryption_algorithms", "encryption"),
        ("authentication_algorithms", "authentication"),
        ("dh_groups", "dh-group"),
    ):
        node = element.find(tag)
        if field == "authentication_algorithms" and node is None:
            node = hash_node
        if node is not None:
            setattr(item, field, [non_empty_text(member) or "" for member in node.findall("member")])
            item.explicit_fields.add(field)
    if authentication is not None and hash_node is not None:
        auth_values = [non_empty_text(member) or "" for member in authentication.findall("member")]
        hash_values = [non_empty_text(member) or "" for member in hash_node.findall("member")]
        if auth_values != hash_values:
            item.raw_extra["hash"] = structured_xml_capture(hash_node)
    lifetime = element.find("lifetime")
    branch = next(iter(lifetime), None) if lifetime is not None else None
    if branch is not None:
        item.lifetime_unit, item.lifetime_value = branch.tag, non_empty_text(branch)
        item.explicit_fields.update({"lifetime_unit", "lifetime_value"})
    if element.find("authentication-multiple") is not None:
        item.authentication_multiple = read_generic_value(element, "authentication-multiple")
        item.explicit_fields.add("authentication_multiple")
    return item
