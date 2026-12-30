"""Verified static IPv4 VIP translation shared by address and NAT planning."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from ipaddress import IPv4Address

from fwmigrate.vendors.fortigate.relationships.references import ReferenceIndex, ReferenceKind
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value


def _port_range(value):
    if not isinstance(value, str):
        return None
    parts = value.split('-')
    if len(parts) not in {1, 2} or not all(part.isascii() and part.isdecimal() and len(part) <= 5 for part in parts):
        return None
    first, last = int(parts[0]), int(parts[-1])
    return (first, last) if 1 <= first <= last <= 65535 else None


def vip_port_translation(vip, derived=None):
    protocol = vip.protocol if vip.protocol is not None else effective_value(derived, vip.vdom, 'vip', vip.name, 'protocol')
    if vip.portforward != 'enable' or protocol not in {'tcp', 'udp'}:
        return None
    typed = getattr(vip, 'portmapping_type', None)
    raw = vip.raw_extra.get('portmapping-type')
    if typed is not None and raw is not None and typed != raw:
        return None
    mapping = typed if typed is not None else raw
    if mapping not in {None, '1-to-1'}:
        return None
    external, mapped = _port_range(vip.extport), _port_range(vip.mappedport)
    if external is None or mapped is None:
        return None
    if external[0] == external[1] and mapped[0] == mapped[1]:
        return protocol, str(external[0]), str(mapped[0])
    # PAN-OS translated-port takes one port. Identical ranges preserve the
    # original destination port by omitting the translated-port leaf.
    if external == mapped:
        return protocol, f'{external[0]}-{external[1]}', None
    return None


def vip_ports_disjoint(left, right):
    if not left or not right:
        return False
    if left[0] != right[0]:
        return True
    a, b = _port_range(left[1]), _port_range(right[1])
    return bool(a and b and (a[1] < b[0] or b[1] < a[0]))


def vip_service_name(vip, derived=None):
    ports = vip_port_translation(vip, derived)
    return f'FG-VIP-{vip.name}-{ports[0] if ports else vip.protocol}-{vip.extport}'


def vip_policy_consumers(source, derived):
    """Resolve scoped VIP consumers without treating invalid groups as partial matches."""
    index = getattr(derived, "references", None)
    if index is None:
        index = ReferenceIndex()
        for family, kind in (("vips", ReferenceKind.VIP), ("vip_groups", ReferenceKind.VIP_GROUP),
                             ("addresses", ReferenceKind.ADDRESS), ("address_groups", ReferenceKind.ADDRESS_GROUP)):
            for item in collection_at(source, (COLLECTION_DOMAINS[family], family)):
                if getattr(item, "address_family", "ipv4") == "ipv4":
                    index.add(kind, vdom=item.vdom or "root", name=item.name, target=item)
    consumers = {}
    kinds = (ReferenceKind.VIP, ReferenceKind.VIP_GROUP)
    for policy in source.firewall.firewall_policies:
        vdom = policy.vdom or "root"
        found, warnings, groups = {}, [], {}
        pending = [(name, ()) for name in policy.dstaddr or ()]
        visited = set()
        while pending:
            name, path = pending.pop()
            if name in path:
                warnings.append(f"circular VIP-group reference {name!r}")
                continue
            if any(
                index.has_duplicate(kind, scope=source_scope("vdom", vdom), name=name)
                for kind in kinds
            ) or all(index.get(kind, vdom=vdom, name=name) is not None for kind in kinds):
                warnings.append(f"ambiguous VIP reference {name!r}")
            reference = index.resolve_any(vdom=vdom, name=name, kinds=kinds)
            if reference is None:
                if path:
                    warnings.append(f"unresolved VIP-group member {name!r} in VDOM {vdom!r}")
                continue
            if any(index.get(kind, vdom=vdom, name=name) is not None
                   for kind in (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)):
                warnings.append(f"ambiguous VIP/address reference {name!r}")
            if reference.kind is ReferenceKind.VIP:
                found.setdefault(name, set()).update(path)
                continue
            if path:
                warnings.append(f"nested VIP-group reference {name!r} is unsupported")
            if name in visited:
                continue
            visited.add(name)
            group = reference.target
            groups[name] = group
            if not group.members:
                warnings.append(f"VIP group {name!r} has no explicit members")
            for key in group.raw_extra:
                if key not in {"color"}:
                    warnings.append(f"unclassified VIP-group setting {key!r} requires manual review")
            pending.extend((member, (*path, name)) for member in group.members)
        for name in found:
            vip = index.get(ReferenceKind.VIP, vdom=vdom, name=name)
            group_warnings = [f"VIP-group interface {group.interface!r} is not verified for VIP {name!r}"
                              for group_name in found[name] if (group := groups[group_name]).interface not in {None, "any", vip.extintf}]
            consumers.setdefault((vdom, name), []).append((policy, tuple(dict.fromkeys([*warnings, *group_warnings]))))
    return consumers


def vip_translation(vip, derived=None):
    warnings = []
    ext = vip.extip
    mapped = vip.mappedip[0] if len(vip.mappedip) == 1 else None
    try:
        IPv4Address(ext)
        IPv4Address(mapped)
        if ext == "0.0.0.0" or mapped == "0.0.0.0":
            raise ValueError("interface-dependent VIP address")
    except (ValueError, TypeError):
        warnings.append("VIP requires one explicit external and mapped IPv4 host address")
    if vip.extaddr or vip.mapped_addr:
        warnings.append("VIP address-object translation requires manual resolution")
    vip_type = vip.type if vip.type is not None else effective_value(derived, vip.vdom, 'vip', vip.name, 'type')
    if vip.realservers or vip.ldb_method or vip.service or vip_type != "static-nat":
        warnings.append("VIP type or load-balancing/service semantics are unsupported")
    if vip.status not in {None, "enable"}:
        warnings.append("VIP state is unsupported")
    for field in ("arp_reply", "server_type"):
        if getattr(vip, field, None) is not None:
            warnings.append(f"VIP {field} requires manual target semantics")
    for field in ("nat_source_vip", "monitor"):
        if getattr(vip, field, None) not in (None, [], "disable"):
            warnings.append(f"VIP {field} requires manual target semantics")
    for key in vip.raw_extra:
        if key == 'portmapping-type' and vip_port_translation(vip, derived) is not None:
            continue
        warnings.append(f"unclassified VIP setting {key!r} requires manual review")
    if (vip.portforward not in {None, "disable", "no", "0"} or any(
        getattr(vip, field, None) for field in ("protocol", "extport", "mappedport")
    )) and vip_port_translation(vip, derived) is None:
        warnings.append("VIP port-forwarding requires TCP/UDP single-port mapping or identical 1-to-1 ranges; shifted ranges and many-to-many mappings require manual target design")
    return ext, mapped, warnings
