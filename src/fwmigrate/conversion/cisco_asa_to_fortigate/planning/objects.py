"""Cisco ASA Network Object and Network Group planning for FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..semantics.address_space import AddressSpace
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig


def canonical_semantic_fingerprint(section: str, settings: dict[str, tuple[str, ...]]) -> tuple[Any, ...]:
    """Build a canonical semantic fingerprint ignoring comments/UUIDs."""
    normalized: list[tuple[str, tuple[str, ...]]] = []
    for k in sorted(settings):
        if k in {"uuid", "comment", "comments", "name", "status"}:
            continue
        vals = tuple(str(x) for x in settings[k])
        if k in {"subnet", "dst"} and len(vals) == 2:
            try:
                net = ip_network(f"{vals[0]}/{vals[1]}", strict=False)
                vals = (str(net.network_address), str(net.netmask))
            except ValueError:
                pass
        elif k in {"ip6"} and len(vals) == 1:
            try:
                vals = (str(ip_network(vals[0], strict=False)),)
            except ValueError:
                pass
        elif k in {"start-ip", "end-ip", "startip", "endip", "extip", "mappedip"} and len(vals) == 1:
            try:
                vals = (str(ip_address(vals[0])),)
            except ValueError:
                pass
        elif k in {"member"}:
            vals = tuple(sorted(vals))
        normalized.append((k, vals))
    return (section, tuple(normalized))


@dataclass
class ObjectPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    # (source_context, kind, raw_name) -> PlannedItem
    by_source_key: dict[tuple[str | None, str, str], PlannedItem] = field(default_factory=dict)
    # item_id -> AddressSpace (or unknown)
    address_spaces: dict[str, AddressSpace] = field(default_factory=dict)
    # item_id -> address family ("ipv4" | "ipv6" | "mixed" | "unknown")
    address_families: dict[str, str] = field(default_factory=dict)


def _normalize_network_object(obj: Any) -> tuple[str, tuple[tuple[str, tuple[str, ...]], ...], AddressSpace, str | None]:
    """Return (section, settings, AddressSpace, error_reason)."""
    kind = (getattr(obj, "type", None) or "").lower()
    raw_val = (getattr(obj, "value", None) or "").strip()
    family = (getattr(obj, "address_family", None) or "").lower()

    if kind == "host":
        try:
            addr = ip_address(raw_val)
        except ValueError:
            return "firewall address", (), AddressSpace.unknown("unknown", f"Malformed host IP '{raw_val}'"), f"Malformed host IP '{raw_val}'"
        if addr.version == 6:
            return (
                "firewall address6",
                (("ip6", (f"{addr}/128",)),),
                AddressSpace.from_host(str(addr)),
                None,
            )
        return (
            "firewall address",
            (("type", ("ipmask",)), ("subnet", (str(addr), "255.255.255.255"))),
            AddressSpace.from_host(str(addr)),
            None,
        )

    if kind in {"subnet", "network"}:
        try:
            net = ip_network(raw_val, strict=False)
        except ValueError:
            return "firewall address", (), AddressSpace.unknown("unknown", f"Malformed subnet '{raw_val}'"), f"Malformed subnet '{raw_val}'"
        # Check for non-contiguous or unusual netmask stored in source_attributes if any
        if net.version == 6:
            return (
                "firewall address6",
                (("ip6", (str(net),)),),
                AddressSpace.from_cidr(str(net)),
                None,
            )
        return (
            "firewall address",
            (("type", ("ipmask",)), ("subnet", (str(net.network_address), str(net.netmask)))),
            AddressSpace.from_cidr(str(net)),
            None,
        )

    if kind == "range":
        if "-" not in raw_val:
            return "firewall address", (), AddressSpace.unknown("unknown", f"Malformed range '{raw_val}'"), f"Malformed range '{raw_val}'"
        start_s, end_s = [p.strip() for p in raw_val.split("-", 1)]
        try:
            a, b = ip_address(start_s), ip_address(end_s)
            if a.version != b.version or int(a) > int(b):
                raise ValueError("Range bounds invalid")
        except ValueError:
            return "firewall address", (), AddressSpace.unknown("unknown", f"Malformed range '{raw_val}'"), f"Malformed range '{raw_val}'"
        space = AddressSpace.from_range(str(a), str(b))
        if a.version == 6:
            return (
                "firewall address6",
                (("type", ("iprange",)), ("start-ip", (str(a),)), ("end-ip", (str(b),))),
                space,
                None,
            )
        return (
            "firewall address",
            (("type", ("iprange",)), ("start-ip", (str(a),)), ("end-ip", (str(b),))),
            space,
            None,
        )

    if kind == "fqdn":
        if not raw_val:
            return "firewall address", (), AddressSpace.unknown("unknown", "Empty FQDN"), "FQDN value is empty"
        sec = "firewall address6" if family == "ipv6" else "firewall address"
        return (
            sec,
            (("type", ("fqdn",)), ("fqdn", (raw_val,))),
            AddressSpace.unknown(family or "ipv4", f"Dynamic FQDN '{raw_val}'"),
            None,
        )

    return "firewall address", (), AddressSpace.unknown("unknown", f"Unsupported network object type '{kind}'"), f"Unsupported network object type '{kind}'"


def _ensure_inline_object(
    result: ObjectPlanResult,
    naming: DeterministicNamingRegistry,
    *,
    source_context: str | None,
    target_vdom: str,
    kind: str,
    value: str,
    address_family: str | None,
) -> tuple[PlannedItem | None, str | None]:
    """Create or reuse a deterministic synthetic address object for an inline literal."""
    if kind == "host":
        try:
            addr = ip_address(value.strip())
            sec = "firewall address6" if addr.version == 6 else "firewall address"
            obj_type = "address6" if addr.version == 6 else "address"
            settings = (
                (("ip6", (f"{addr}/128",)),)
                if addr.version == 6
                else (("type", ("ipmask",)), ("subnet", (str(addr), "255.255.255.255")))
            )
            space = AddressSpace.from_host(str(addr))
            fam = "ipv6" if addr.version == 6 else "ipv4"
            canon = f"host_{addr}"
        except ValueError:
            return None, f"Malformed inline host '{value}'"
    elif kind in {"inline_network", "inline", "subnet"}:
        try:
            net = ip_network(value.strip(), strict=False)
            sec = "firewall address6" if net.version == 6 else "firewall address"
            obj_type = "address6" if net.version == 6 else "address"
            settings = (
                (("ip6", (str(net),)),)
                if net.version == 6
                else (("type", ("ipmask",)), ("subnet", (str(net.network_address), str(net.netmask))))
            )
            space = AddressSpace.from_cidr(str(net))
            fam = "ipv6" if net.version == 6 else "ipv4"
            canon = f"net_{net.network_address}_{net.prefixlen}"
        except ValueError:
            return None, f"Malformed inline network '{value}'"
    else:
        return None, f"Unsupported inline endpoint type '{kind}'"

    fp = canonical_semantic_fingerprint(sec, dict(settings))
    alloc = naming.allocate_inline(
        source_context=source_context,
        prefix="asa_inline",
        canonical_value=canon,
        object_type=obj_type,
        semantic_fingerprint=fp,
    )
    key = (source_context, "inline_address", alloc.raw_name)
    if key in result.by_source_key:
        return result.by_source_key[key], None

    item_id = stable_id("addr", source_context, "inline", alloc.target_name)
    vstatus = ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED
    item = PlannedItem(
        item_id=item_id,
        family="address6" if fam == "ipv6" else "address",
        section=sec,
        source_references=(f"inline:{value}",),
        source_context=source_context,
        target_name=alloc.target_name,
        target_vdom=target_vdom,
        settings=settings,
        planning_status=PlanningStatus.SUPPORTED,
        target_action=TargetAction.CREATE,
        validation_status=vstatus,
        decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        reasons=(f"Target {sec} '{alloc.target_name}' conflicts.",) if alloc.target_conflict else (),
    )
    result.items.append(item)
    result.by_source_key[key] = item
    result.address_spaces[item.item_id] = space
    result.address_families[item.item_id] = fam
    return item, None


def plan_network_objects_and_groups(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    target_vdom: str,
) -> ObjectPlanResult:
    """Plan ASA network objects and nested network object-groups for FortiOS 7.4.6."""
    result = ObjectPlanResult()
    ctx = scoped.scope.selected_context

    # 1. Base network objects
    for obj in sorted(scoped.network_objects, key=lambda o: o.name):
        sec, settings, space, err = _normalize_network_object(obj)
        obj_type = "address6" if sec == "firewall address6" else "address"
        fam = "ipv6" if sec == "firewall address6" else "ipv4"

        if err is not None:
            item_id = stable_id("addr", ctx, obj.name)
            item = PlannedItem(
                item_id=item_id,
                family=obj_type,
                section=sec,
                source_references=(obj.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(err,),
            )
            result.items.append(item)
            result.by_source_key[(ctx, "network_object", obj.name)] = item
            result.address_spaces[item_id] = space
            result.address_families[item_id] = "unknown"
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "obj-err", ctx, obj.name),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=obj.name,
                    affected_items=(item_id,),
                    reason=err,
                    required_action="Correct or manually migrate this network object.",
                )
            )
            continue

        fp = canonical_semantic_fingerprint(sec, dict(settings))
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="network_object",
            raw_name=obj.name,
            object_type=obj_type,
            semantic_fingerprint=fp,
        )
        item_id = stable_id("addr", ctx, obj.name)
        notes: list[str] = []
        codes: list[str] = []
        vstatus = ValidationStatus.VERIFIED
        if alloc.target_conflict:
            vstatus = ValidationStatus.CONFLICT
            codes.append("TARGET_NAME_CONFLICT")
            notes.append(f"Target {sec} '{alloc.target_name}' conflicts with existing target object.")
        if getattr(obj, "type", "").lower() == "fqdn":
            notes.append("FQDN DNS resolution timing differs between ASA and FortiOS; verify DNS parity.")
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "fqdn-dns", ctx, obj.name),
                    code="FQDN_RESOLUTION_SEMANTICS",
                    severity="info",
                    source_context=ctx,
                    source_reference=obj.name,
                    affected_items=(item_id,),
                    reason=notes[-1],
                    required_action="Confirm target FortiGate uses equivalent DNS servers for FQDN resolution.",
                    resolved=True,
                )
            )

        if getattr(obj, "description", None):
            settings = (*settings, ("comment", (str(obj.description)[:255],)))

        item = PlannedItem(
            item_id=item_id,
            family=obj_type,
            section=sec,
            source_references=(obj.name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vdom=target_vdom,
            settings=settings,
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=vstatus,
            decision_codes=tuple(codes),
            reasons=tuple(notes),
        )
        result.items.append(item)
        result.by_source_key[(ctx, "network_object", obj.name)] = item
        result.address_spaces[item_id] = space
        result.address_families[item_id] = fam

    # 2. Network object-groups (recursive cycle + family validation)
    raw_groups = {grp.name: grp for grp in scoped.network_groups}
    visiting: set[str] = set()
    visited: set[str] = set()

    def _resolve_group(name: str, trail: tuple[str, ...] = ()) -> PlannedItem:
        key = (ctx, "network_group", name)
        if key in result.by_source_key:
            return result.by_source_key[key]

        grp = raw_groups[name]
        item_id = stable_id("addrgrp", ctx, name)

        if name in visiting:
            cycle_msg = f"Cyclic network object-group reference detected: {' -> '.join((*trail, name))}"
            item = PlannedItem(
                item_id=item_id,
                family="addrgrp",
                section="firewall addrgrp",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNRESOLVED_REFERENCE",),
                reasons=(cycle_msg,),
            )
            result.items.append(item)
            result.by_source_key[key] = item
            result.address_spaces[item_id] = AddressSpace.unknown("unknown", cycle_msg)
            result.address_families[item_id] = "unknown"
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "cycle-grp", ctx, name),
                    code="UNRESOLVED_REFERENCE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=name,
                    affected_items=(item_id,),
                    reason=cycle_msg,
                    required_action="Break cyclic object-group membership in source ASA configuration.",
                )
            )
            return item

        visiting.add(name)
        member_items: list[PlannedItem] = []
        member_errors: list[str] = []
        families: set[str] = set()
        combined_space: AddressSpace | None = None

        entries = list(getattr(grp, "member_entries", ()) or ())
        if not entries and getattr(grp, "members", ()):
            # Fallback if group only populated legacy members list
            for m in grp.members:
                member_errors.append(f"Unstructured network-group member '{m}' lacks typed metadata")

        for entry in entries:
            mtype = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", "")
            mval = entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", "")
            mfam = entry.get("address_family") if isinstance(entry, dict) else getattr(entry, "address_family", None)

            if mtype == "network_object":
                target_item = result.by_source_key.get((ctx, "network_object", str(mval)))
                if target_item is None:
                    member_errors.append(f"Unresolved network-object member '{mval}' in group '{name}'")
                else:
                    member_items.append(target_item)
                    families.add(result.address_families.get(target_item.item_id, "unknown"))
                    sp = result.address_spaces.get(target_item.item_id, AddressSpace.unknown())
                    combined_space = sp if combined_space is None else combined_space.union(sp)
            elif mtype in {"network_group", "nested_group"}:
                if str(mval) not in raw_groups:
                    member_errors.append(f"Unresolved nested network-group '{mval}' in group '{name}'")
                elif str(mval) in visiting or str(mval) == name:
                    member_errors.append(f"Cyclic network-group reference '{name} -> {mval}'")
                else:
                    nested_item = _resolve_group(str(mval), (*trail, name))
                    member_items.append(nested_item)
                    families.add(result.address_families.get(nested_item.item_id, "unknown"))
                    sp = result.address_spaces.get(nested_item.item_id, AddressSpace.unknown())
                    combined_space = sp if combined_space is None else combined_space.union(sp)
            elif mtype in {"host", "inline_network"}:
                inline_item, i_err = _ensure_inline_object(
                    result,
                    naming,
                    source_context=ctx,
                    target_vdom=target_vdom,
                    kind=mtype,
                    value=str(mval),
                    address_family=mfam,
                )
                if i_err or inline_item is None:
                    member_errors.append(i_err or f"Invalid inline member '{mval}'")
                else:
                    member_items.append(inline_item)
                    families.add(result.address_families.get(inline_item.item_id, "unknown"))
                    sp = result.address_spaces.get(inline_item.item_id, AddressSpace.unknown())
                    combined_space = sp if combined_space is None else combined_space.union(sp)
            else:
                member_errors.append(f"Unsupported network-group member type '{mtype}' ({mval}) in '{name}'")

        visiting.discard(name)
        visited.add(name)

        if "unknown" in families:
            resolved_family = "unknown"
        elif families == {"ipv4"}:
            resolved_family = "ipv4"
        elif families == {"ipv6"}:
            resolved_family = "ipv6"
        elif len(families) > 1:
            resolved_family = "mixed"
            member_errors.append(
                f"Network group '{name}' mixes IPv4 and IPv6 members; FortiOS firewall addrgrp requires single address family."
            )
        else:
            resolved_family = "unknown"
            member_errors.append(f"Network group '{name}' has no resolvable members.")

        if member_errors or any(m.planning_status is not PlanningStatus.SUPPORTED for m in member_items):
            # Never drop unsupported members and pretend equivalence
            reason = "; ".join(dict.fromkeys(member_errors)) or f"Group '{name}' contains blocked/unsupported member(s)."
            item = PlannedItem(
                item_id=item_id,
                family="addrgrp6" if resolved_family == "ipv6" else "addrgrp",
                section="firewall addrgrp6" if resolved_family == "ipv6" else "firewall addrgrp",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED if resolved_family == "mixed" else PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(m.item_id for m in member_items),
                decision_codes=("UNRESOLVED_REFERENCE",) if "Unresolved" in reason or "Cyclic" in reason else ("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_key[key] = item
            result.address_spaces[item_id] = AddressSpace.unknown(resolved_family, reason)
            result.address_families[item_id] = resolved_family
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "grp-err", ctx, name),
                    code=item.decision_codes[0],
                    severity="blocker",
                    source_context=ctx,
                    source_reference=name,
                    affected_items=(item_id,),
                    reason=reason,
                    required_action="Split mixed-family group or fix unresolved/cyclic members on source ASA.",
                )
            )
            return item

        sec = "firewall addrgrp6" if resolved_family == "ipv6" else "firewall addrgrp"
        obj_type = "addrgrp6" if resolved_family == "ipv6" else "addrgrp"
        member_names = tuple(m.target_name for m in member_items if m.target_name)
        settings: tuple[tuple[str, tuple[str, ...]], ...] = (("member", member_names),)
        fp = canonical_semantic_fingerprint(sec, dict(settings))
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="network_group",
            raw_name=name,
            object_type=obj_type,
            semantic_fingerprint=fp,
        )
        if getattr(grp, "description", None):
            settings = (*settings, ("comment", (str(grp.description)[:255],)))

        vstatus = ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED
        item = PlannedItem(
            item_id=item_id,
            family=obj_type,
            section=sec,
            source_references=(name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vdom=target_vdom,
            settings=settings,
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=vstatus,
            dependencies=tuple(m.item_id for m in member_items),
            decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
            reasons=(f"Target {sec} '{alloc.target_name}' conflicts with existing target group.",) if alloc.target_conflict else (),
        )
        result.items.append(item)
        result.by_source_key[key] = item
        result.address_spaces[item_id] = combined_space or AddressSpace.unknown(resolved_family)
        result.address_families[item_id] = resolved_family
        return item

    for grp_name in sorted(raw_groups):
        if grp_name not in visited:
            _resolve_group(grp_name)

    result.decisions.extend(naming.decisions)
    return result


def resolve_endpoint_to_target(
    endpoint: Any,
    obj_plan: ObjectPlanResult,
    naming: DeterministicNamingRegistry,
    *,
    source_context: str | None,
    target_vdom: str,
) -> tuple[str | None, str | None, AddressSpace, str, str | None]:
    """Resolve an ASA ACL endpoint to (target_name, dependency_item_id, AddressSpace, family, blocker_reason)."""
    if endpoint is None or not getattr(endpoint, "valid", True):
        return None, None, AddressSpace.unknown("unknown", "Missing or invalid endpoint"), "unknown", "Endpoint is missing or invalid"

    etype = (getattr(endpoint, "type", "") or "").lower()
    eval_str = getattr(endpoint, "value", None) or ""
    efam = (getattr(endpoint, "address_family", None) or "").lower()

    if etype == "any":
        lower = eval_str.lower()
        if lower == "any6":
            return "all", None, AddressSpace.any_v6(), "ipv6", None
        if lower == "any4":
            return "all", None, AddressSpace.any_v4(), "ipv4", None
        # Plain 'any': dual-stack in ASA; flag explicit ipv4 scope by default unless IPv6 ACL
        return "all", None, AddressSpace.any_v4(), "any", None

    if etype == "object":
        item = obj_plan.by_source_key.get((source_context, "network_object", eval_str))
        if item is None:
            return None, None, AddressSpace.unknown("unknown", f"Unresolved network object '{eval_str}'"), "unknown", f"Unresolved network object '{eval_str}'"
        sp = obj_plan.address_spaces.get(item.item_id, AddressSpace.unknown())
        fam = obj_plan.address_families.get(item.item_id, "unknown")
        if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT}:
            return item.target_name, item.item_id, sp, fam, "; ".join(item.reasons) or f"Object '{eval_str}' is blocked"
        return item.target_name, item.item_id, sp, fam, None

    if etype == "object-group":
        item = obj_plan.by_source_key.get((source_context, "network_group", eval_str))
        if item is None:
            return None, None, AddressSpace.unknown("unknown", f"Unresolved network group '{eval_str}'"), "unknown", f"Unresolved network group '{eval_str}'"
        sp = obj_plan.address_spaces.get(item.item_id, AddressSpace.unknown())
        fam = obj_plan.address_families.get(item.item_id, "unknown")
        if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT}:
            return item.target_name, item.item_id, sp, fam, "; ".join(item.reasons) or f"Group '{eval_str}' is blocked"
        return item.target_name, item.item_id, sp, fam, None

    if etype in {"host", "inline"}:
        kind = "host" if etype == "host" else "inline_network"
        item, err = _ensure_inline_object(
            obj_plan,
            naming,
            source_context=source_context,
            target_vdom=target_vdom,
            kind=kind,
            value=eval_str,
            address_family=efam or None,
        )
        if err or item is None:
            return None, None, AddressSpace.unknown("unknown", err or "Invalid inline endpoint"), "unknown", err
        sp = obj_plan.address_spaces.get(item.item_id, AddressSpace.unknown())
        fam = obj_plan.address_families.get(item.item_id, "unknown")
        return item.target_name, item.item_id, sp, fam, None

    return None, None, AddressSpace.unknown("unknown", f"Unsupported endpoint type '{etype}'"), "unknown", f"Unsupported endpoint type '{etype}' ({eval_str})"
