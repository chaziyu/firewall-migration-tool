"""Cisco ASA network objects and groups to Cisco FMC REST API creation requests."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Any

from ..models import ASAFtdPlanItem
from .naming import DeterministicNamingRegistry, item_key
from .source_scope import ScopedASAConfig


def fmc_operation(key: str, path: str, body: dict[str, Any], value_type: str = "object_id") -> tuple[str, dict[str, Any]]:
    return (
        "fmc_operation",
        {
            "path": path,
            "request_body_template": body,
            "response_binding": {
                "binding_id": f"{key}.id",
                "json_pointer": "/id",
                "value_type": value_type,
            },
        },
    )


def binding(key: str, fmc_type: str) -> dict[str, Any]:
    return {"id": {"$response_binding": f"{key}.id"}, "type": fmc_type}


@dataclass
class ObjectPlanResult:
    items: list[ASAFtdPlanItem] = field(default_factory=list)
    by_source_key: dict[tuple[str, str], ASAFtdPlanItem] = field(default_factory=dict)
    networks_by_item: dict[str, tuple[IPv4Network, ...]] = field(default_factory=dict)

    def add_item(self, kind: str, source_name: str, row: ASAFtdPlanItem, nets: tuple[IPv4Network, ...] = ()) -> None:
        self.items.append(row)
        self.by_source_key[(kind, source_name)] = row
        self.networks_by_item[row.key] = nets


def _normalize_ipv4_object(obj: Any) -> tuple[str | None, str | None, str | None, tuple[IPv4Network, ...], str | None]:
    """Return (endpoint_suffix, fmc_type, fmc_value, networks, blocker_code)."""
    kind = (getattr(obj, "type", None) or "").strip().lower()
    raw_val = (getattr(obj, "value", None) or "").strip()
    family = (getattr(obj, "address_family", None) or "").strip().lower()
    if family == "ipv6":
        return None, None, None, (), "IPV6_ADDRESS_UNSUPPORTED"

    if kind == "host":
        try:
            addr = ip_address(raw_val)
        except ValueError:
            return None, None, None, (), "ADDRESS_VALUE_UNSUPPORTED"
        if addr.version != 4:
            return None, None, None, (), "IPV6_ADDRESS_UNSUPPORTED"
        net = IPv4Network(f"{addr}/32")
        return "hosts", "Host", str(addr), (net,), None

    if kind in {"subnet", "network"}:
        try:
            net = ip_network(raw_val, strict=False)
        except ValueError:
            return None, None, None, (), "ADDRESS_VALUE_UNSUPPORTED"
        if net.version != 4:
            return None, None, None, (), "IPV6_ADDRESS_UNSUPPORTED"
        if net.prefixlen == 32:
            return "hosts", "Host", str(net.network_address), (net,), None
        return "networks", "Network", str(net), (net,), None

    if kind == "range":
        if "-" not in raw_val:
            return None, None, None, (), "ADDRESS_VALUE_UNSUPPORTED"
        start_s, end_s = (part.strip() for part in raw_val.split("-", 1))
        try:
            low, high = ip_address(start_s), ip_address(end_s)
        except ValueError:
            return None, None, None, (), "ADDRESS_VALUE_UNSUPPORTED"
        if low.version != 4 or high.version != 4:
            return None, None, None, (), "IPV6_ADDRESS_UNSUPPORTED"
        if int(low) > int(high):
            return None, None, None, (), "ADDRESS_VALUE_UNSUPPORTED"
        if low == high:
            return "hosts", "Host", str(low), (IPv4Network(f"{low}/32"),), None
        return "ranges", "Range", f"{low}-{high}", (IPv4Network(f"{low}/32"), IPv4Network(f"{high}/32")), None

    if kind == "fqdn":
        return None, None, None, (), "FQDN_ADDRESS_UNSUPPORTED"

    return None, None, None, (), "ADDRESS_REPRESENTATION_UNSUPPORTED"


def _parse_inline_ipv4_literal(kind: str, raw_value: str) -> tuple[dict[str, str] | None, tuple[IPv4Network, ...], str | None]:
    val = (raw_value or "").strip()
    if kind == "host":
        try:
            addr = IPv4Address(val)
        except ValueError:
            return None, (), "ADDRESS_VALUE_UNSUPPORTED"
        return {"type": "Host", "value": str(addr)}, (IPv4Network(f"{addr}/32"),), None
    if kind in {"inline_network", "inline", "subnet"}:
        try:
            net = IPv4Network(val, strict=False)
        except ValueError:
            return None, (), "ADDRESS_VALUE_UNSUPPORTED"
        if net.prefixlen == 32:
            return {"type": "Host", "value": str(net.network_address)}, (net,), None
        return {"type": "Network", "value": str(net)}, (net,), None
    return None, (), "ADDRESS_REPRESENTATION_UNSUPPORTED"


def plan_addresses(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    domain_id: str,
) -> ObjectPlanResult:
    result = ObjectPlanResult()
    scope_label = scoped.scope_label

    # 1. Named network objects
    for order, obj in enumerate(
        sorted(scoped.network_objects, key=lambda o: (getattr(o, "source_order", None) or 0, getattr(o, "name", "") or ""))
    ):
        name = obj.name or "(unnamed)"
        key = item_key(scope_label, "address", name)
        target_name = naming.allocate("address", name, name, fallback="net_obj")

        endpoint, fmc_type, fmc_value, nets, err = _normalize_ipv4_object(obj)
        blockers: list[str] = []
        if err:
            blockers.append(err)
        if getattr(obj, "requires_manual_review", False) and getattr(obj, "extraction_status", "EXTRACTED") == "UNSUPPORTED":
            blockers.append("SOURCE_EXTRACTION_INCOMPLETE")

        settings: list[tuple[str, Any]] = []
        if endpoint and fmc_type and fmc_value:
            path = f"/api/fmc_config/v1/domain/{domain_id}/object/{endpoint}"
            body: dict[str, Any] = {"name": target_name, "value": fmc_value, "type": fmc_type}
            if getattr(obj, "description", None):
                body["description"] = str(obj.description)[:255]
            settings.append(fmc_operation(key, path, body, fmc_type))
            settings.append(("fmc_type", fmc_type))

        row = ASAFtdPlanItem(
            key=key,
            family="address",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            settings=tuple(settings),
            dependencies=(),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=order,
            source_path=f"object network {name}",
            source_kind="CiscoNetworkObject",
        )
        result.add_item("network_object", name, row, nets)

    # 2. Network object-groups (with cycle detection)
    raw_groups = {grp.name: grp for grp in scoped.network_groups}
    order_index = {grp.name: idx for idx, grp in enumerate(sorted(scoped.network_groups, key=lambda g: g.name))}
    visiting: set[str] = set()

    def _resolve_group(name: str) -> ASAFtdPlanItem:
        existing = result.by_source_key.get(("network_group", name))
        if existing is not None:
            return existing

        grp = raw_groups[name]
        key = item_key(scope_label, "address_group", name)
        target_name = naming.allocate("address_group", name, name, fallback="net_grp")
        order = order_index.get(name, 0)

        if name in visiting:
            row = ASAFtdPlanItem(
                key=key,
                family="address_group",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                dependencies=(),
                blockers=("GROUP_DEPENDENCY_CYCLE",),
                source_order=order,
                source_path=f"object-group network {name}",
                source_kind="CiscoNetworkGroup",
            )
            result.add_item("network_group", name, row)
            return row

        visiting.add(name)
        deps: list[str] = []
        member_bindings: list[dict[str, Any]] = []
        literals: list[dict[str, str]] = []
        blockers: list[str] = []
        nets: list[IPv4Network] = []

        if (getattr(grp, "address_family", None) or "").lower() == "ipv6":
            blockers.append("IPV6_ADDRESS_UNSUPPORTED")

        entries = list(getattr(grp, "member_entries", ()) or ())
        if not entries and getattr(grp, "members", ()):
            blockers.append("GROUP_MEMBERSHIP_MUST_BE_STATIC_AND_EXPLICIT")
        elif not entries:
            blockers.append("GROUP_EMPTY_UNSUPPORTED")

        for entry in entries:
            mtype = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", "")
            mval = str(entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", "") or "")
            mfam = (entry.get("address_family") if isinstance(entry, dict) else getattr(entry, "address_family", None)) or ""

            if mfam.lower() == "ipv6":
                blockers.append("IPV6_ADDRESS_UNSUPPORTED")
                continue

            if mtype == "network_object":
                dep_item = result.by_source_key.get(("network_object", mval))
                if dep_item is None:
                    blockers.append("GROUP_MEMBER_UNRESOLVED_OR_AMBIGUOUS")
                else:
                    deps.append(dep_item.key)
                    dep_type = dict(dep_item.settings).get("fmc_type", "Network")
                    member_bindings.append(binding(dep_item.key, dep_type))
                    nets.extend(result.networks_by_item.get(dep_item.key, ()))
            elif mtype in {"network_group", "nested_group"}:
                if mval not in raw_groups:
                    blockers.append("GROUP_MEMBER_UNRESOLVED_OR_AMBIGUOUS")
                elif mval in visiting or mval == name:
                    blockers.append("GROUP_DEPENDENCY_CYCLE")
                else:
                    nested = _resolve_group(mval)
                    deps.append(nested.key)
                    member_bindings.append(binding(nested.key, "NetworkGroup"))
                    nets.extend(result.networks_by_item.get(nested.key, ()))
            elif mtype in {"host", "inline_network", "inline"}:
                lit, lit_nets, lit_err = _parse_inline_ipv4_literal(mtype, mval)
                if lit_err or lit is None:
                    blockers.append(lit_err or "ADDRESS_VALUE_UNSUPPORTED")
                else:
                    literals.append(lit)
                    nets.extend(lit_nets)
            else:
                blockers.append("GROUP_MEMBER_UNSUPPORTED")

        visiting.discard(name)

        path = f"/api/fmc_config/v1/domain/{domain_id}/object/networkgroups"
        body: dict[str, Any] = {"name": target_name, "type": "NetworkGroup"}
        if member_bindings:
            body["objects"] = member_bindings
        if literals:
            body["literals"] = literals
        if getattr(grp, "description", None):
            body["description"] = str(grp.description)[:255]

        settings = (
            fmc_operation(key, path, body, "NetworkGroup"),
            ("fmc_type", "NetworkGroup"),
        )
        row = ASAFtdPlanItem(
            key=key,
            family="address_group",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            settings=settings,
            dependencies=tuple(dict.fromkeys(deps)),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=order,
            source_path=f"object-group network {name}",
            source_kind="CiscoNetworkGroup",
        )
        result.add_item("network_group", name, row, tuple(nets))
        return row

    for grp in sorted(scoped.network_groups, key=lambda g: g.name):
        _resolve_group(grp.name)

    return result


def resolve_endpoint_to_fmc(
    endpoint: Any,
    objects: ObjectPlanResult,
) -> tuple[dict[str, Any] | None, tuple[str, ...], tuple[IPv4Network, ...], str | None]:
    """Resolve an ASA CiscoACLEndpoint into FMC AccessRule network payload + dependencies."""
    if endpoint is None:
        return None, (), (), "POLICY_ENDPOINT_MISSING"
    if not getattr(endpoint, "valid", True):
        return None, (), (), "POLICY_ENDPOINT_INVALID"

    etype = (getattr(endpoint, "type", None) or "").strip().lower()
    evalue = (getattr(endpoint, "value", None) or "").strip()
    efam = (getattr(endpoint, "address_family", None) or "").strip().lower()

    if etype == "any":
        if evalue == "any6" or efam == "ipv6":
            return None, (), (), "IPV6_ADDRESS_UNSUPPORTED"
        return None, (), (IPv4Network("0.0.0.0/0"),), None

    if efam == "ipv6":
        return None, (), (), "IPV6_ADDRESS_UNSUPPORTED"

    if etype == "host":
        try:
            addr = IPv4Address(evalue)
        except ValueError:
            return None, (), (), "ADDRESS_VALUE_UNSUPPORTED"
        return {"literals": [{"type": "Host", "value": str(addr)}]}, (), (IPv4Network(f"{addr}/32"),), None

    if etype in {"inline", "inline_network", "subnet"}:
        try:
            net = IPv4Network(evalue, strict=False)
        except ValueError:
            return None, (), (), "ADDRESS_VALUE_UNSUPPORTED"
        lit_type = "Host" if net.prefixlen == 32 else "Network"
        lit_val = str(net.network_address) if net.prefixlen == 32 else str(net)
        return {"literals": [{"type": lit_type, "value": lit_val}]}, (), (net,), None

    if etype == "object":
        item = objects.by_source_key.get(("network_object", evalue))
        if item is None:
            return None, (), (), "POLICY_OBJECT_UNRESOLVED_OR_UNSUPPORTED"
        if item.blockers:
            return None, (), (), "POLICY_OBJECT_UNRESOLVED_OR_UNSUPPORTED"
        fmc_type = dict(item.settings).get("fmc_type", "Network")
        return {"objects": [binding(item.key, fmc_type)]}, (item.key,), objects.networks_by_item.get(item.key, ()), None

    if etype == "object-group":
        item = objects.by_source_key.get(("network_group", evalue))
        if item is None:
            item = objects.by_source_key.get(("network_object", evalue))
        if item is None or item.blockers:
            return None, (), (), "POLICY_OBJECT_UNRESOLVED_OR_UNSUPPORTED"
        fmc_type = dict(item.settings).get("fmc_type", "NetworkGroup")
        return {"objects": [binding(item.key, fmc_type)]}, (item.key,), objects.networks_by_item.get(item.key, ()), None

    if etype == "interface":
        return None, (), (), "POLICY_INTERFACE_ENDPOINT_UNSUPPORTED"

    return None, (), (), "POLICY_ENDPOINT_UNSUPPORTED"
