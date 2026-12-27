"""Cisco ASA Network Objects and Groups -> PAN-OS 11.1 address / address-group."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..semantics.address_space import AddressSpace
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig


def canonical_pan_fingerprint(section: str, fields: dict[str, Any]) -> tuple[Any, ...]:
    norm: list[tuple[str, Any]] = []
    for k in sorted(fields):
        if k in {"description", "tag", "name", "uuid"}:
            continue
        v = fields[k]
        if k == "ip-netmask" and isinstance(v, str):
            try:
                v = str(ip_network(v, strict=False))
            except ValueError:
                pass
        elif isinstance(v, (list, tuple, set)):
            v = tuple(sorted(str(x) for x in v)) if k in {"static-members", "members", "interfaces"} else tuple(str(x) for x in v)
        norm.append((k, v))
    return (section, tuple(norm))


@dataclass
class ObjectPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    by_source_key: dict[tuple[str | None, str, str], PlannedItem] = field(default_factory=dict)
    address_spaces: dict[str, AddressSpace] = field(default_factory=dict)
    address_families: dict[str, str] = field(default_factory=dict)


def _normalize_pan_address(obj: Any) -> tuple[dict[str, Any], AddressSpace, str, str | None]:
    kind = (getattr(obj, "type", None) or "").lower()
    val = (getattr(obj, "value", None) or "").strip()
    fam = (getattr(obj, "address_family", None) or "").lower()

    if kind == "host":
        try:
            addr = ip_address(val)
        except ValueError:
            return {}, AddressSpace.unknown("unknown", f"Malformed host '{val}'"), "unknown", f"Malformed host '{val}'"
        cidr = f"{addr}/128" if addr.version == 6 else f"{addr}/32"
        f = "ipv6" if addr.version == 6 else "ipv4"
        return {"ip-netmask": cidr}, AddressSpace.from_host(str(addr)), f, None

    if kind in {"subnet", "network"}:
        try:
            net = ip_network(val, strict=False)
        except ValueError:
            return {}, AddressSpace.unknown("unknown", f"Malformed subnet '{val}'"), "unknown", f"Malformed subnet '{val}'"
        f = "ipv6" if net.version == 6 else "ipv4"
        return {"ip-netmask": str(net)}, AddressSpace.from_cidr(str(net)), f, None

    if kind == "range":
        if "-" not in val:
            return {}, AddressSpace.unknown("unknown", f"Malformed range '{val}'"), "unknown", f"Malformed range '{val}'"
        a_s, b_s = [p.strip() for p in val.split("-", 1)]
        try:
            a, b = ip_address(a_s), ip_address(b_s)
            if a.version != b.version or int(a) > int(b):
                raise ValueError
        except ValueError:
            return {}, AddressSpace.unknown("unknown", f"Malformed range '{val}'"), "unknown", f"Malformed range '{val}'"
        f = "ipv6" if a.version == 6 else "ipv4"
        return {"ip-range": f"{a}-{b}"}, AddressSpace.from_range(str(a), str(b)), f, None

    if kind == "fqdn":
        if not val:
            return {}, AddressSpace.unknown("unknown", "Empty FQDN"), "unknown", "Empty FQDN"
        return {"fqdn": val}, AddressSpace.unknown(fam or "ipv4", f"FQDN '{val}'"), fam or "ipv4", None

    return {}, AddressSpace.unknown("unknown", f"Unsupported type '{kind}'"), "unknown", f"Unsupported network object type '{kind}'"


def ensure_inline_address(
    result: ObjectPlanResult,
    naming: DeterministicNamingRegistry,
    *,
    ctx: str | None,
    target_vsys: str,
    kind: str,
    value: str,
) -> tuple[PlannedItem | None, str | None]:
    try:
        if kind == "host":
            addr = ip_address(value.strip())
            cidr = f"{addr}/128" if addr.version == 6 else f"{addr}/32"
            space = AddressSpace.from_host(str(addr))
            fam = "ipv6" if addr.version == 6 else "ipv4"
            canon = f"host_{addr}"
        else:
            net = ip_network(value.strip(), strict=False)
            cidr = str(net)
            space = AddressSpace.from_cidr(cidr)
            fam = "ipv6" if net.version == 6 else "ipv4"
            canon = f"net_{net.network_address}_{net.prefixlen}"
    except ValueError:
        return None, f"Invalid inline address '{value}'"

    fields = {"ip-netmask": cidr}
    fp = canonical_pan_fingerprint("address", fields)
    alloc = naming.allocate_inline(
        source_context=ctx,
        prefix="asa_inline",
        canonical_value=canon,
        object_type="address",
        semantic_fingerprint=fp,
    )
    key = (ctx, "inline_address", alloc.raw_name)
    if key in result.by_source_key:
        return result.by_source_key[key], None

    iid = stable_id("pan_addr", ctx, "inline", alloc.target_name)
    item = PlannedItem(
        item_id=iid,
        family="address",
        section="address",
        source_references=(f"inline:{value}",),
        source_context=ctx,
        target_name=alloc.target_name,
        target_vsys=target_vsys,
        set_paths=(("address", alloc.target_name, "ip-netmask", cidr),),
        canonical_fields=(("ip-netmask", cidr),),
        planning_status=PlanningStatus.SUPPORTED,
        target_action=TargetAction.CREATE,
        validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
    )
    result.items.append(item)
    result.by_source_key[key] = item
    result.address_spaces[iid] = space
    result.address_families[iid] = fam
    return item, None


def plan_objects(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    target_vsys: str,
) -> ObjectPlanResult:
    result = ObjectPlanResult()
    ctx = scoped.scope.selected_context

    for obj in sorted(scoped.network_objects, key=lambda o: o.name):
        fields, space, fam, err = _normalize_pan_address(obj)
        iid = stable_id("pan_addr", ctx, obj.name)
        if err is not None:
            item = PlannedItem(
                item_id=iid,
                family="address",
                section="address",
                source_references=(obj.name,),
                source_context=ctx,
                target_name=None,
                target_vsys=target_vsys,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(err,),
            )
            result.items.append(item)
            result.by_source_key[(ctx, "network_object", obj.name)] = item
            result.address_spaces[iid] = space
            result.address_families[iid] = "unknown"
            continue

        fp = canonical_pan_fingerprint("address", fields)
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="network_object",
            raw_name=obj.name,
            object_type="address",
            semantic_fingerprint=fp,
        )
        paths: list[tuple[str, ...]] = []
        for k, v in fields.items():
            paths.append(("address", alloc.target_name, k, str(v)))
        if getattr(obj, "description", None):
            paths.append(("address", alloc.target_name, "description", str(obj.description)[:255]))

        item = PlannedItem(
            item_id=iid,
            family="address",
            section="address",
            source_references=(obj.name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vsys=target_vsys,
            set_paths=tuple(paths),
            canonical_fields=tuple(sorted(fields.items())),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
            decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        )
        result.items.append(item)
        result.by_source_key[(ctx, "network_object", obj.name)] = item
        result.address_spaces[iid] = space
        result.address_families[iid] = fam

    raw_groups = {g.name: g for g in scoped.network_groups}
    visiting: set[str] = set()
    visited: set[str] = set()

    def _resolve_group(name: str) -> PlannedItem:
        key = (ctx, "network_group", name)
        if key in result.by_source_key:
            return result.by_source_key[key]
        grp = raw_groups[name]
        gid = stable_id("pan_grp", ctx, name)
        if name in visiting:
            msg = f"Cyclic network-group '{name}'"
            it = PlannedItem(
                item_id=gid,
                family="address_group",
                section="address-group",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vsys=target_vsys,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNRESOLVED_REFERENCE",),
                reasons=(msg,),
            )
            result.items.append(it)
            result.by_source_key[key] = it
            result.address_spaces[gid] = AddressSpace.unknown("unknown", msg)
            result.address_families[gid] = "unknown"
            return it

        visiting.add(name)
        members: list[PlannedItem] = []
        errs: list[str] = []
        fams: set[str] = set()
        sp_acc: AddressSpace | None = None

        for entry in getattr(grp, "member_entries", ()) or ():
            mtype = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", "")
            mval = entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", "")
            if mtype == "network_object":
                t = result.by_source_key.get((ctx, "network_object", str(mval)))
                if t is None:
                    errs.append(f"Unresolved network_object '{mval}' in '{name}'")
                else:
                    members.append(t)
                    fams.add(result.address_families.get(t.item_id, "unknown"))
                    sp = result.address_spaces.get(t.item_id, AddressSpace.unknown())
                    sp_acc = sp if sp_acc is None else sp_acc.union(sp)
            elif mtype in {"network_group", "nested_group"}:
                if str(mval) not in raw_groups:
                    errs.append(f"Unresolved network_group '{mval}' in '{name}'")
                elif str(mval) in visiting or str(mval) == name:
                    errs.append(f"Cyclic network_group '{name} -> {mval}'")
                else:
                    t = _resolve_group(str(mval))
                    members.append(t)
                    fams.add(result.address_families.get(t.item_id, "unknown"))
                    sp = result.address_spaces.get(t.item_id, AddressSpace.unknown())
                    sp_acc = sp if sp_acc is None else sp_acc.union(sp)
            elif mtype in {"host", "inline_network"}:
                t, i_err = ensure_inline_address(result, naming, ctx=ctx, target_vsys=target_vsys, kind=mtype, value=str(mval))
                if i_err or t is None:
                    errs.append(i_err or f"Invalid inline '{mval}'")
                else:
                    members.append(t)
                    fams.add(result.address_families.get(t.item_id, "unknown"))
                    sp = result.address_spaces.get(t.item_id, AddressSpace.unknown())
                    sp_acc = sp if sp_acc is None else sp_acc.union(sp)
            else:
                errs.append(f"Unsupported member type '{mtype}' in '{name}'")

        visiting.discard(name)
        visited.add(name)
        resolved_fam = "mixed" if len(fams) > 1 else next(iter(fams), "unknown")
        if resolved_fam == "mixed":
            errs.append(f"Network group '{name}' mixes IPv4 and IPv6 members; split into single-family groups.")

        if errs or not members or any(m.planning_status is not PlanningStatus.SUPPORTED for m in members):
            reason = "; ".join(dict.fromkeys(errs)) or f"Group '{name}' has blocked members."
            it = PlannedItem(
                item_id=gid,
                family="address_group",
                section="address-group",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vsys=target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(m.item_id for m in members),
                decision_codes=("UNRESOLVED_REFERENCE",),
                reasons=(reason,),
            )
            result.items.append(it)
            result.by_source_key[key] = it
            result.address_spaces[gid] = AddressSpace.unknown(resolved_fam, reason)
            result.address_families[gid] = resolved_fam
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-grp", ctx, name),
                    code="UNRESOLVED_REFERENCE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=name,
                    affected_items=(gid,),
                    reason=reason,
                    required_action="Fix unresolved/cyclic group members on ASA.",
                )
            )
            return it

        mnames = tuple(m.target_name for m in members if m.target_name)
        fields = {"static-members": mnames}
        fp = canonical_pan_fingerprint("address-group", fields)
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="network_group",
            raw_name=name,
            object_type="address_group",
            semantic_fingerprint=fp,
        )
        paths = tuple(("address-group", alloc.target_name, "static", mn) for mn in mnames)
        it = PlannedItem(
            item_id=gid,
            family="address_group",
            section="address-group",
            source_references=(name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vsys=target_vsys,
            set_paths=paths,
            canonical_fields=(("static-members", mnames),),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
            dependencies=tuple(m.item_id for m in members),
            decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        )
        result.items.append(it)
        result.by_source_key[key] = it
        result.address_spaces[gid] = sp_acc or AddressSpace.unknown(resolved_fam)
        result.address_families[gid] = resolved_fam
        return it

    for gname in sorted(raw_groups):
        if gname not in visited:
            _resolve_group(gname)

    result.decisions.extend(naming.decisions)
    return result


def resolve_endpoint_to_pan(
    endpoint: Any,
    obj_plan: ObjectPlanResult,
    naming: DeterministicNamingRegistry,
    *,
    ctx: str | None,
    target_vsys: str,
) -> tuple[str | None, str | None, AddressSpace, str, str | None]:
    if endpoint is None or not getattr(endpoint, "valid", True):
        return None, None, AddressSpace.unknown("unknown", "Missing endpoint"), "unknown", "Endpoint missing or invalid"
    etype = (getattr(endpoint, "type", "") or "").lower()
    eval_s = getattr(endpoint, "value", None) or ""
    if etype == "any":
        if eval_s.lower() == "any6":
            return "any", None, AddressSpace.any_v6(), "ipv6", None
        return "any", None, AddressSpace.any_v4(), "ipv4" if eval_s.lower() == "any4" else "any", None
    if etype in {"object", "object-group"}:
        kind = "network_object" if etype == "object" else "network_group"
        it = obj_plan.by_source_key.get((ctx, kind, eval_s))
        if it is None:
            return None, None, AddressSpace.unknown("unknown", f"Unresolved {kind} '{eval_s}'"), "unknown", f"Unresolved {kind} '{eval_s}'"
        sp = obj_plan.address_spaces.get(it.item_id, AddressSpace.unknown())
        fam = obj_plan.address_families.get(it.item_id, "unknown")
        if it.planning_status is not PlanningStatus.SUPPORTED or it.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT}:
            return it.target_name, it.item_id, sp, fam, "; ".join(it.reasons) or f"{kind} '{eval_s}' blocked"
        return it.target_name, it.item_id, sp, fam, None
    if etype in {"host", "inline"}:
        it, err = ensure_inline_address(obj_plan, naming, ctx=ctx, target_vsys=target_vsys, kind="host" if etype == "host" else "inline_network", value=eval_s)
        if err or it is None:
            return None, None, AddressSpace.unknown("unknown", err or "Invalid inline"), "unknown", err
        return it.target_name, it.item_id, obj_plan.address_spaces[it.item_id], obj_plan.address_families[it.item_id], None
    return None, None, AddressSpace.unknown("unknown", f"Unsupported endpoint '{etype}'"), "unknown", f"Unsupported endpoint '{etype}'"
