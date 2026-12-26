"""Check Point R81 address objects and groups to FortiOS 7.4.6 firewall address/addrgrp."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
import re
from typing import Any

from ..models import CPFGPlanItem
from .naming import DeterministicNamingRegistry, item_key
from ...checkpoint_source_scope import ScopedCheckPointConfig
from ...checkpoint_static_match import ambiguous_names, resolve_index
from ...checkpoint_address_sets import StaticAddressSets, StaticAddressError


def ref_uid_name(ref: Any) -> tuple[str | None, str | None]:
    if isinstance(ref, str):
        return None, ref
    if isinstance(ref, dict):
        return ref.get("uid"), ref.get("name")
    return getattr(ref, "uid", None), getattr(ref, "name", None)


@dataclass
class ObjectPlanResult:
    items: list[CPFGPlanItem] = field(default_factory=list)
    by_uid: dict[str, CPFGPlanItem] = field(default_factory=dict)
    by_name: dict[str, CPFGPlanItem] = field(default_factory=dict)
    ambiguous_names: set[str] = field(default_factory=set)
    single_host_ip: dict[str, str] = field(default_factory=dict)
    ip_range_bounds: dict[str, tuple[str, str]] = field(default_factory=dict)

    def register(
        self,
        row: CPFGPlanItem,
        uid: str | None,
        name: str,
        *,
        host_ip: str | None = None,
        bounds: tuple[str, str] | None = None,
    ) -> None:
        self.items.append(row)
        if uid:
            self.by_uid[uid] = row
        if name.casefold() not in self.ambiguous_names:
            self.by_name[name.casefold()] = row
        if host_ip:
            self.single_host_ip[row.key] = host_ip
        if bounds:
            self.ip_range_bounds[row.key] = bounds


def _host_settings(obj: Any) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], str | None, tuple[str, str] | None, str | None]:
    if getattr(obj, "ipv6_address", None):
        return (), None, None, "IPV6_ADDRESS_UNSUPPORTED"
    raw = getattr(obj, "ipv4_address", None) or getattr(obj, "ip_address", None)
    if not raw:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        addr = ip_address(str(raw).strip())
    except ValueError:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(addr, IPv4Address):
        return (), None, None, "IPV6_ADDRESS_UNSUPPORTED"
    s = str(addr)
    return (("type", ("ipmask",)), ("subnet", (s, "255.255.255.255"))), s, (s, s), None


def _network_settings(obj: Any) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], str | None, tuple[str, str] | None, str | None]:
    if getattr(obj, "subnet6", None) or getattr(obj, "mask_length6", None) is not None:
        return (), None, None, "IPV6_ADDRESS_UNSUPPORTED"
    sub = getattr(obj, "subnet4", None) or getattr(obj, "network", None)
    plen = getattr(obj, "mask_length4", None)
    if not sub:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        net = ip_network(f"{sub}/{plen}", strict=False) if plen is not None else ip_network(str(sub).strip(), strict=False)
    except ValueError:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(net, IPv4Network):
        return (), None, None, "IPV6_ADDRESS_UNSUPPORTED"
    host_ip = str(net.network_address) if net.prefixlen == 32 else None
    bounds = (str(net.network_address), str(net.broadcast_address))
    return (("type", ("ipmask",)), ("subnet", (str(net.network_address), str(net.netmask)))), host_ip, bounds, None


def _range_settings(obj: Any) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], str | None, tuple[str, str] | None, str | None]:
    raw_extra = getattr(obj, "raw_extra", {}) or {}
    first = getattr(obj, "ipv4_address_first", None) or raw_extra.get("ipv4-address-first")
    last = getattr(obj, "ipv4_address_last", None) or raw_extra.get("ipv4-address-last")
    if not first or not last:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        a, b = ip_address(str(first).strip()), ip_address(str(last).strip())
    except ValueError:
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(a, IPv4Address) or not isinstance(b, IPv4Address):
        return (), None, None, "IPV6_ADDRESS_UNSUPPORTED"
    if int(a) > int(b):
        return (), None, None, "ADDRESS_VALUE_UNSUPPORTED"
    host_ip = str(a) if a == b else None
    return (("type", ("iprange",)), ("start-ip", (str(a),)), ("end-ip", (str(b),))), host_ip, (str(a), str(b)), None


def _fqdn_settings(obj: Any) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], str | None, tuple[str, str] | None, str | None]:
    raw_extra = getattr(obj, "raw_extra", {}) or {}
    if getattr(obj, "is_sub_domain", None) or raw_extra.get("is-sub-domain"):
        return (), None, None, "DNS_SUBDOMAIN_WILDCARD_UNSUPPORTED"
    domain = (getattr(obj, "domain_name", None) or getattr(obj, "fqdn", None) or getattr(obj, "name", None) or "").strip().lstrip(".")
    if not domain or "*" in domain or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", domain):
        return (), None, None, "FQDN_VALUE_UNSUPPORTED"
    return (("type", ("fqdn",)), ("fqdn", (domain,))), None, None, None


def plan_objects(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    target_vdom: str,
) -> ObjectPlanResult:
    result = ObjectPlanResult(ambiguous_names=ambiguous_names((*scoped.hosts, *scoped.networks, *scoped.address_ranges, *scoped.dns_domains,
        *scoped.wildcard_addresses, *scoped.dynamic_addresses, *scoped.updatable_objects, *scoped.groups_with_exclusion, *scoped.groups)))
    scope_label = scoped.scope_label
    order_counter = 0

    for kind, records, parser_fn in (
        ("host", scoped.hosts, _host_settings),
        ("network", scoped.networks, _network_settings),
        ("range", scoped.address_ranges, _range_settings),
        ("fqdn", scoped.dns_domains, _fqdn_settings),
    ):
        for obj in sorted(records, key=lambda o: getattr(o, "name", "") or ""):
            name = getattr(obj, "name", None) or "(unnamed)"
            uid = getattr(obj, "uid", None)
            key = item_key(scope_label, "address", uid or f"{kind}:{name}")
            target_name = naming.allocate("address", uid or f"{kind}:{name}", name, fallback="addr")
            settings, host_ip, bounds, err = parser_fn(obj)
            blockers = [err] if err else []
            if settings and getattr(obj, "comments", None):
                settings = (*settings, ("comment", (str(obj.comments)[:255],)))
            row = CPFGPlanItem(
                key=key,
                family="address",
                section="firewall address",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                target_vdom=target_vdom,
                settings=settings,
                blockers=tuple(blockers),
                source_order=order_counter,
                source_path=f"{kind}/{name}",
                source_kind=type(obj).__name__,
            )
            result.register(row, uid, name, host_ip=host_ip, bounds=bounds)
            order_counter += 1

    for kind, records, code in (
        ("wildcard", scoped.wildcard_addresses, "WILDCARD_ADDRESS_UNSUPPORTED"),
        ("dynamic", scoped.dynamic_addresses, "DYNAMIC_ADDRESS_UNSUPPORTED"),
        ("updatable", scoped.updatable_objects, "UPDATABLE_OBJECT_UNSUPPORTED"),
    ):
        for obj in sorted(records, key=lambda o: getattr(o, "name", "") or ""):
            name = getattr(obj, "name", None) or "(unnamed)"
            uid = getattr(obj, "uid", None)
            key = item_key(scope_label, "address", uid or f"{kind}:{name}")
            row = CPFGPlanItem(
                key=key,
                family="address",
                section="firewall address",
                source_scope=scope_label,
                source_name=name,
                target_name=naming.allocate("address", uid or f"{kind}:{name}", name, fallback="addr"),
                target_vdom=target_vdom,
                blockers=(code,),
                source_order=order_counter,
                source_path=f"{kind}/{name}",
                source_kind=type(obj).__name__,
            )
            result.register(row, uid, name)
            order_counter += 1

    # Materialize exact static exclusion sets before ordinary group recursion.
    # Synthetic children have their own namespace and never enter source lookup.
    static_sets = StaticAddressSets(scoped) if scoped.groups_with_exclusion else None
    remaining_members = 2048
    for obj in sorted(scoped.groups_with_exclusion, key=lambda o: (o.name or "", o.uid or "")):
        name = obj.name or "(unnamed)"
        uid = obj.uid
        token = uid or name
        key = item_key(scope_label, "address_group", uid or f"exclusion:{name}")
        target_name = naming.allocate("address_group", uid or f"exclusion:{name}", name, fallback="addrgrp")
        blockers, dependencies, names = [], [], []
        try:
            intervals = static_sets.resolve(obj)
            if len(intervals) > remaining_members:
                raise StaticAddressError("EXCLUSION_GENERATED_OBJECT_LIMIT")
        except StaticAddressError as exc:
            blockers.append(str(exc))
            intervals = ()
        remaining_members -= len(intervals)
        for lo, hi in intervals:
            first, last = str(IPv4Address(lo)), str(IPv4Address(hi))
            member_key = item_key(scope_label, "exclusion_member", f"{token}:{lo}-{hi}")
            member_name = naming.allocate("exclusion_member", member_key, f"cp-ex-{member_key.split(':')[-1]}", fallback="cp-ex")
            settings = (("type", ("ipmask",)), ("subnet", (first, "255.255.255.255"))) if lo == hi else (
                ("type", ("iprange",)), ("start-ip", (first,)), ("end-ip", (last,)))
            member = CPFGPlanItem(key=member_key, family="address", section="firewall address", source_scope=scope_label,
                source_name=name, target_name=member_name, target_vdom=target_vdom, settings=settings,
                source_order=order_counter, source_path=f"group-with-exclusion/{name}/{first}-{last}",
                source_kind="CPGroupWithExclusionMember")
            result.items.append(member)
            dependencies.append(member_key)
            names.append(member_name)
            order_counter += 1
        group = CPFGPlanItem(key=key, family="address_group", section="firewall addrgrp", source_scope=scope_label,
            source_name=name, target_name=target_name, target_vdom=target_vdom,
            settings=(("member", tuple(names)),) if names else (),
            dependencies=tuple(dependencies), blockers=tuple(blockers),
            source_order=order_counter, source_path=f"group-with-exclusion/{name}", source_kind="CPGroupWithExclusion")
        result.register(group, uid, name)
        order_counter += 1

    by_uid_raw = {getattr(g, "uid", None): g for g in scoped.groups if getattr(g, "uid", None)}
    by_name_raw = {(getattr(g, "name", "") or "").casefold(): g for g in scoped.groups if getattr(g, "name", None) and g.name.casefold() not in result.ambiguous_names}
    visiting: set[str] = set()

    def _resolve_group(grp: Any) -> CPFGPlanItem:
        name = getattr(grp, "name", None) or "(unnamed)"
        uid = getattr(grp, "uid", None)
        id_token = uid or name.casefold()
        existing = resolve_index(result, uid, name)
        if existing is not None:
            return existing

        key = item_key(scope_label, "address_group", uid or name)
        target_name = naming.allocate("address_group", uid or f"grp:{name}", name, fallback="addrgrp")
        if id_token in visiting or len(visiting) >= 64:
            row = CPFGPlanItem(
                key=key,
                family="address_group",
                section="firewall addrgrp",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                target_vdom=target_vdom,
                blockers=("GROUP_DEPENDENCY_CYCLE",),
                source_order=order_counter,
                source_path=f"group/{name}",
                source_kind="CPGroup",
            )
            return row

        visiting.add(id_token)
        deps: list[str] = []
        member_names: list[str] = []
        blockers: list[str] = []
        members = list(getattr(grp, "members", ()) or ())
        if not members:
            blockers.append("GROUP_EMPTY_UNSUPPORTED")

        for m in members:
            m_uid, m_name = ref_uid_name(m)
            dep_item = resolve_index(result, m_uid, m_name)
            if dep_item is None:
                nested_raw = by_uid_raw.get(m_uid) if m_uid else (
                    by_uid_raw.get(m_name) or by_name_raw.get(m_name.casefold()) if m_name and m_name.casefold() not in result.ambiguous_names else None
                )
                if nested_raw is not None:
                    dep_item = _resolve_group(nested_raw)
            if dep_item is None:
                blockers.append("GROUP_MEMBER_UNRESOLVED")
            elif dep_item.blockers:
                blockers.append("GROUP_MEMBER_BLOCKED")
            else:
                deps.append(dep_item.key)
                member_names.append(dep_item.target_name)

        visiting.discard(id_token)
        settings: list[tuple[str, tuple[str, ...]]] = []
        if member_names:
            settings.append(("member", tuple(dict.fromkeys(member_names))))
        if getattr(grp, "comments", None):
            settings.append(("comment", (str(grp.comments)[:255],)))

        row = CPFGPlanItem(
            key=key,
            family="address_group",
            section="firewall addrgrp",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            target_vdom=target_vdom,
            settings=tuple(settings),
            dependencies=tuple(dict.fromkeys(deps)),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=order_counter,
            source_path=f"group/{name}",
            source_kind="CPGroup",
        )
        result.register(row, uid, name)
        return row

    for grp in sorted(scoped.groups, key=lambda g: getattr(g, "name", "") or ""):
        _resolve_group(grp)
        order_counter += 1

    return result
