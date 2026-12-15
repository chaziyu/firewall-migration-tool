"""PAN-OS extended section extractors (vpn)."""

from __future__ import annotations


from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...model import (
    PANIKECryptoProfile, PANIKEGateway, PANIPsecCryptoProfile,
)
from ..common import raw_extra, structured_xml_capture
from ..vpn import extract_ipsec_tunnel
from ...model.vpn import PANIPsecProxyID


from .shared import (
    _named,
    _text,
    _value,
)


def extract_ike_gateway(element, path, context, source_order, spec):
    item = _named(PANIKEGateway, element, path, context, source_order, spec, secret_fields=("pre_shared_key_configured",))
    item.explicit_fields.discard("authentication")
    paths = {
        "local_interface": ("local-address/interface",), "local_ip": ("local-address/ip",),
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
                setattr(item, field, _value(element, source_path))
                item.explicit_fields.add(field)
                break
    for container_tag, known_children in (("local-address", {"interface", "ip"}),):
        item.raw_extra.pop(container_tag, None)
        if (node := element.find(container_tag)) is not None and (extra := raw_extra(node, known_children)):
            item.raw_extra[container_tag] = extra
    item.raw_extra.pop("protocol", None)
    if (proto := element.find("protocol")) is not None:
        proto_extra = raw_extra(proto, {"version", "ikev1", "ikev2"})
        for ver_tag, known_ver in (("ikev1", {"exchange-mode", "ike-crypto-profile", "dpd"}), ("ikev2", {"ike-crypto-profile", "require-cookie", "dpd"})):
            if (ver_node := proto.find(ver_tag)) is not None:
                ver_extra = raw_extra(ver_node, known_ver)
                if (dpd := ver_node.find("dpd")) is not None and (dpd_extra := raw_extra(dpd, {"enable", "interval", "retry"} if ver_tag == "ikev1" else {"enable", "interval"})):
                    ver_extra["dpd"] = dpd_extra
                if ver_extra:
                    proto_extra[ver_tag] = ver_extra
        if proto_extra:
            item.raw_extra["protocol"] = proto_extra
    item.raw_extra.pop("protocol-common", None)
    if (pcommon := element.find("protocol-common")) is not None:
        pcommon_extra = raw_extra(pcommon, {"nat-traversal", "passive-mode", "fragmentation"})
        if (nat_t := pcommon.find("nat-traversal")) is not None and (nat_t_extra := raw_extra(nat_t, {"enable", "keep-alive-interval", "udp-checksum-enable"})):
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
            item.peer_address = _text(branch)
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
                setattr(item, field, _text(node))
                item.explicit_fields.add(field)
            else:
                value_node = node.find("id")
                type_node = node.find("type")
                if value_node is not None:
                    setattr(item, field, _text(value_node))
                    item.explicit_fields.add(field)
                if type_node is not None:
                    type_field = f"{field}_type"
                    setattr(item, type_field, _text(type_node))
                    item.explicit_fields.add(type_field)
                unknown = raw_extra(node, {"id", "type"})
                if unknown:
                    item.raw_extra[tag] = unknown
    if any(element.find(source_path) is not None for source_path in ("pre-shared-key", "authentication/pre-shared-key", "authentication/pre-shared-key/key")):
        item.pre_shared_key_configured = True
        item.explicit_fields.add("pre_shared_key_configured")
    return item

def extract_ike_crypto(element, path, context, source_order, spec):
    item = _named(PANIKECryptoProfile, element, path, context, source_order, spec)
    authentication = element.find("authentication")
    hash_node = element.find("hash")
    for field, tag in (("encryption_algorithms", "encryption"), ("authentication_algorithms", "authentication"), ("dh_groups", "dh-group")):
        node = element.find(tag)
        if field == "authentication_algorithms" and node is None:
            node = hash_node
        if node is not None:
            setattr(item, field, [_text(member) or "" for member in node.findall("member")])
            item.explicit_fields.add(field)
    if authentication is not None and hash_node is not None:
        auth_values = [_text(member) or "" for member in authentication.findall("member")]
        hash_values = [_text(member) or "" for member in hash_node.findall("member")]
        if auth_values != hash_values:
            item.raw_extra["hash"] = structured_xml_capture(hash_node)
    lifetime = element.find("lifetime")
    branch = next(iter(lifetime), None) if lifetime is not None else None
    if branch is not None:
        item.lifetime_unit, item.lifetime_value = branch.tag, _text(branch)
        item.explicit_fields.update({"lifetime_unit", "lifetime_value"})
    if element.find("authentication-multiple") is not None:
        item.authentication_multiple = _value(element, "authentication-multiple")
        item.explicit_fields.add("authentication_multiple")
    return item

def extract_ipsec_crypto(element, path, context, source_order, spec):
    item = _named(PANIPsecCryptoProfile, element, path, context, source_order, spec)
    for field, tag in (("esp_encryption", "esp/encryption"), ("esp_authentication", "esp/authentication"), ("ah_authentication", "ah/authentication")):
        node = element.find(tag)
        if node is not None:
            setattr(item, field, [_text(member) or "" for member in node.findall("member")])
            item.explicit_fields.add(field)
    for field, tag in (("dh_group", "dh-group"), ("protocol", "protocol")):
        node = element.find(tag)
        if node is not None and len(node) == 0:
            setattr(item, field, _text(node))
            item.explicit_fields.add(field)
        elif node is not None:
            item.raw_extra[tag] = sanitize_source_attributes(structured_xml_capture(node))
    lifetime = element.find("lifetime")
    branch = next(iter(lifetime), None) if lifetime is not None else None
    if branch is not None:
        item.lifetime_unit, item.lifetime_value = branch.tag, _text(branch)
        item.explicit_fields.update({"lifetime_unit", "lifetime_value"})
    return item

def extract_ipsec_proxy(element):
    protocol, protocol_number, nested_local_port, nested_remote_port, protocol_extra = _extract_proxy_protocol(element.find("protocol"))
    extra = raw_extra(element, {"address-family", "local", "remote", "protocol", "protocol-number", "local-port", "remote-port"})
    if protocol_extra:
        extra["protocol"] = protocol_extra
    explicit = {child.tag.replace("-", "_") for child in element if child.tag in {"address-family", "local", "remote", "protocol", "protocol-number", "local-port", "remote-port"}}
    if protocol_number is not None:
        explicit.add("protocol_number")
    if nested_local_port is not None:
        explicit.add("local_port")
    if nested_remote_port is not None:
        explicit.add("remote_port")
    return PANIPsecProxyID(
        name=element.get("name"), address_family=_value(element, "address-family"),
        local=_proxy_value(element, "local"), remote=_proxy_value(element, "remote"),
        protocol=protocol if element.find("protocol") is not None and len(element.find("protocol")) else _proxy_value(element, "protocol"),
        protocol_number=protocol_number or _proxy_value(element, "protocol-number"),
        local_port=nested_local_port or _proxy_value(element, "local-port"), remote_port=nested_remote_port or _proxy_value(element, "remote-port"),
        raw_extra=extra,
        explicit_fields=explicit,
    )

def _extract_proxy_protocol(node):
    if node is None:
        return None, None, None, None, {}
    branch = next(iter(node), None)
    if branch is None:
        return _text(node), None, None, None, {}
    if branch.tag in {"tcp", "udp"}:
        branch_extra = raw_extra(branch, {"local-port", "remote-port"})
        extra = {branch.tag: branch_extra} if branch_extra else {}
        return branch.tag, None, _value(branch, "local-port"), _value(branch, "remote-port"), extra
    if branch.tag == "any":
        return "any", None, None, None, raw_extra(branch, set())
    if branch.tag == "number":
        return None, _text(branch), None, None, {}
    return None, None, None, None, {branch.tag: structured_xml_capture(branch)}

def _proxy_value(element, tag):
    value = _value(element, tag)
    if isinstance(value, list):
        return value[0] if value else None
    return value

def extract_ipsec(element, path, context, source_order, spec):
    item = extract_ipsec_tunnel(element, path, context, source_order, spec)
    manual = element.find("manual-key")
    if manual is not None and any(node.tag == "key" for node in manual.iter()):
        item.manual_key_configured = True
        item.explicit_fields.add("manual_key_configured")
    auto_key = element.find("auto-key")
    proxy_ids = []
    for family, tag in (("ipv4", "proxy-id"), ("ipv6", "proxy-id-v6")):
        for entry in auto_key.findall(f"{tag}/entry") if auto_key is not None else ():
            proxy = extract_ipsec_proxy(entry)
            if proxy.address_family is None:
                proxy.address_family = family
            proxy_ids.append(proxy)
    item.proxy_ids = proxy_ids or None
    return item
