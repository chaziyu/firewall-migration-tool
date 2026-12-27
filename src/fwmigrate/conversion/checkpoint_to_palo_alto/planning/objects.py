"""Check Point R81 address objects and groups to PAN-OS 11.1 addresses and address-groups."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
import re
from typing import Any

from ..models import CPPANPlanItem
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
    items: list[CPPANPlanItem] = field(default_factory=list)
    by_uid: dict[str, CPPANPlanItem] = field(default_factory=dict)
    by_name: dict[str, CPPANPlanItem] = field(default_factory=dict)
    ambiguous_names: set[str] = field(default_factory=set)

    def register(self, row: CPPANPlanItem, uid: str | None, name: str) -> None:
        self.items.append(row)
        if uid:
            self.by_uid[uid] = row
        if name.casefold() not in self.ambiguous_names:
            self.by_name[name.casefold()] = row


def _ip_netmask_host(obj: Any) -> tuple[str | None, str | None]:
    raw_v6 = getattr(obj, "ipv6_address", None)
    if raw_v6:
        return None, "IPV6_ADDRESS_UNSUPPORTED"
    raw = getattr(obj, "ipv4_address", None) or getattr(obj, "ip_address", None)
    if not raw:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        addr = ip_address(str(raw).strip())
    except ValueError:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(addr, IPv4Address):
        return None, "IPV6_ADDRESS_UNSUPPORTED"
    return f"{addr}/32", None


def _ip_netmask_network(obj: Any) -> tuple[str | None, str | None]:
    if getattr(obj, "subnet6", None) or getattr(obj, "mask_length6", None) is not None:
        return None, "IPV6_ADDRESS_UNSUPPORTED"
    sub = getattr(obj, "subnet4", None) or getattr(obj, "network", None)
    plen = getattr(obj, "mask_length4", None)
    if not sub:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        if plen is not None:
            net = ip_network(f"{sub}/{plen}", strict=False)
        else:
            net = ip_network(str(sub).strip(), strict=False)
    except ValueError:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(net, IPv4Network):
        return None, "IPV6_ADDRESS_UNSUPPORTED"
    return str(net), None


def _ip_range(obj: Any) -> tuple[str | None, str | None]:
    raw_extra = getattr(obj, "raw_extra", {}) or {}
    first = getattr(obj, "ipv4_address_first", None) or raw_extra.get("ipv4-address-first")
    last = getattr(obj, "ipv4_address_last", None) or raw_extra.get("ipv4-address-last")
    if not first or not last:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    try:
        a, b = ip_address(str(first).strip()), ip_address(str(last).strip())
    except ValueError:
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    if not isinstance(a, IPv4Address) or not isinstance(b, IPv4Address):
        return None, "IPV6_ADDRESS_UNSUPPORTED"
    if int(a) > int(b):
        return None, "ADDRESS_VALUE_UNSUPPORTED"
    return f"{a}-{b}", None


def _fqdn_value(obj: Any) -> tuple[str | None, str | None]:
    raw_extra = getattr(obj, "raw_extra", {}) or {}
    if getattr(obj, "is_sub_domain", None) or raw_extra.get("is-sub-domain"):
        return None, "DNS_SUBDOMAIN_WILDCARD_UNSUPPORTED"
    domain = (getattr(obj, "domain_name", None) or getattr(obj, "fqdn", None) or getattr(obj, "name", None) or "").strip().lstrip(".")
    if not domain or "*" in domain or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", domain):
        return None, "FQDN_VALUE_UNSUPPORTED"
    return domain, None


def plan_objects(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    target_vsys: str,
) -> ObjectPlanResult:
    result = ObjectPlanResult(ambiguous_names=ambiguous_names((*scoped.hosts, *scoped.networks, *scoped.address_ranges, *scoped.dns_domains,
        *scoped.wildcard_addresses, *scoped.dynamic_addresses, *scoped.updatable_objects, *scoped.groups_with_exclusion, *scoped.groups)))
    scope_label = scoped.scope_label

    # 1. Hosts, Networks, Ranges, DNS domains
    base_collections = (
        ("host", scoped.hosts, _ip_netmask_host, "ip-netmask"),
        ("network", scoped.networks, _ip_netmask_network, "ip-netmask"),
        ("range", scoped.address_ranges, _ip_range, "ip-range"),
        ("fqdn", scoped.dns_domains, _fqdn_value, "fqdn"),
    )
    order_counter = 0
    for kind, records, extractor, pan_field in base_collections:
        for obj in sorted(records, key=lambda o: getattr(o, "name", "") or ""):
            name = getattr(obj, "name", None) or "(unnamed)"
            uid = getattr(obj, "uid", None)
            key = item_key(scope_label, "address", uid or f"{kind}:{name}")
            target_name = naming.allocate("address", uid or f"{kind}:{name}", name, fallback="addr")
            value, err = extractor(obj)
            blockers = [err] if err else []
            set_paths: tuple[tuple[str, ...], ...] = ()
            settings: tuple[tuple[str, Any], ...] = ()
            if value:
                paths = [("address", target_name, pan_field, value)]
                if getattr(obj, "comments", None):
                    paths.append(("address", target_name, "description", str(obj.comments)[:255]))
                set_paths = tuple(paths)
                settings = ((pan_field, value),)
            row = CPPANPlanItem(
                key=key,
                family="address",
                section="address",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                target_vsys=target_vsys,
                set_paths=set_paths,
                settings=settings,
                dependencies=(),
                blockers=tuple(blockers),
                source_order=order_counter,
                source_path=f"{kind}/{name}",
                source_kind=type(obj).__name__,
            )
            result.register(row, uid, name)
            order_counter += 1

    # 2. Unsupported address families (fail-closed)
    for kind, records, code in (
        ("wildcard", scoped.wildcard_addresses, "WILDCARD_ADDRESS_UNSUPPORTED"),
        ("dynamic", scoped.dynamic_addresses, "DYNAMIC_ADDRESS_UNSUPPORTED"),
        ("updatable", scoped.updatable_objects, "UPDATABLE_OBJECT_UNSUPPORTED"),
    ):
        for obj in sorted(records, key=lambda o: getattr(o, "name", "") or ""):
            name = getattr(obj, "name", None) or "(unnamed)"
            uid = getattr(obj, "uid", None)
            key = item_key(scope_label, "address", uid or f"{kind}:{name}")
            row = CPPANPlanItem(
                key=key,
                family="address",
                section="address",
                source_scope=scope_label,
                source_name=name,
                target_name=naming.allocate("address", uid or f"{kind}:{name}", name, fallback="addr"),
                target_vsys=target_vsys,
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
            field, value = ("ip-netmask", first + "/32") if lo == hi else ("ip-range", first + "-" + last)
            member = CPPANPlanItem(key=member_key, family="address", section="address", source_scope=scope_label,
                source_name=name, target_name=member_name, target_vsys=target_vsys, settings=((field, value),),
                set_paths=(("address", member_name, field, value),),
                source_order=order_counter, source_path=f"group-with-exclusion/{name}/{first}-{last}",
                source_kind="CPGroupWithExclusionMember")
            result.items.append(member)
            dependencies.append(member_key)
            names.append(member_name)
            order_counter += 1
        group = CPPANPlanItem(key=key, family="address_group", section="address-group", source_scope=scope_label,
            source_name=name, target_name=target_name, target_vsys=target_vsys,
            settings=(("static", tuple(names)),) if names else (),
            set_paths=tuple(("address-group", target_name, "static", member) for member in names),
            dependencies=tuple(dependencies), blockers=tuple(blockers),
            source_order=order_counter, source_path=f"group-with-exclusion/{name}", source_kind="CPGroupWithExclusion")
        result.register(group, uid, name)
        order_counter += 1

    # 3. Address groups (static, recursive cycle check)
    by_uid_raw = {getattr(g, "uid", None): g for g in scoped.groups if getattr(g, "uid", None)}
    by_name_raw = {(getattr(g, "name", "") or "").casefold(): g for g in scoped.groups if getattr(g, "name", None) and g.name.casefold() not in result.ambiguous_names}
    visiting: set[str] = set()

    def _resolve_group(grp: Any) -> CPPANPlanItem:
        name = getattr(grp, "name", None) or "(unnamed)"
        uid = getattr(grp, "uid", None)
        id_token = uid or name.casefold()
        existing = resolve_index(result, uid, name)
        if existing is not None:
            return existing

        key = item_key(scope_label, "address_group", uid or name)
        target_name = naming.allocate("address_group", uid or f"grp:{name}", name, fallback="addrgrp")

        if id_token in visiting or len(visiting) >= 64:
            row = CPPANPlanItem(
                key=key,
                family="address_group",
                section="address-group",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                target_vsys=target_vsys,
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
        paths = [("address-group", target_name, "static", m) for m in dict.fromkeys(member_names)]
        if getattr(grp, "comments", None):
            paths.append(("address-group", target_name, "description", str(grp.comments)[:255]))

        row = CPPANPlanItem(
            key=key,
            family="address_group",
            section="address-group",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            target_vsys=target_vsys,
            set_paths=tuple(paths),
            settings=(("static", tuple(dict.fromkeys(member_names))),),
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
