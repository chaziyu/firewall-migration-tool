"""Shared scoped unit helpers for Cisco ASA -> FortiGate / PAN-OS.

Each pair runs real scoped handlers:
  - addresses: network objects & groups only
  - services: service objects & groups only
  - policies (atomic traffic unit): schedules, topology, routes, NAT, VPN,
    policies, and reconciliation â€” reusing upstream cached addresses & services.

The finalizer combines actual unit results directly and never invokes a full
pair planner fallback.
"""

from __future__ import annotations

import copy
import re
from dataclasses import replace
from typing import Any, Callable, Mapping

from .contracts import (
    AssembledOutput,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    UnitResult,
)

_READY = frozenset({"CREATE", "CONFIGURE"})


def _item_disposition(item: Any) -> str:
    planning = getattr(item.planning_status, "value", str(item.planning_status))
    action = getattr(item.target_action, "value", str(item.target_action))
    if planning != "supported" or not item.is_candidate_renderable:
        return "BLOCK"
    if action == "create":
        return "CREATE"
    if action == "configure":
        return "CONFIGURE"
    if action == "reuse":
        return "REUSE"
    return "OMIT"


def describe_plan_items(plan: Any, *, target_scope_attr: str) -> list[dict[str, Any]]:
    """Build compact, deterministic item rows keyed by PlannedItem.item_id."""
    blocked_decision_codes = {d.code for d in plan.decisions if d.severity == "blocker" and not d.resolved}
    warning_decision_codes = {d.code for d in plan.decisions if d.severity == "warning"}
    rows: list[dict[str, Any]] = []
    for item in plan.items:
        disposition = _item_disposition(item)
        blockers: list[str] = []
        warnings: list[str] = []
        if disposition == "BLOCK":
            for code in item.decision_codes:
                if code in blocked_decision_codes or item.validation_status.value in {
                    "blocked", "conflict", "dependency_blocked", "semantic_blocked",
                }:
                    blockers.append(code)
            if not blockers and item.reasons:
                blockers.append(item.validation_status.value.upper())
            if not blockers:
                blockers.append(item.planning_status.value.upper())
        for code in item.decision_codes:
            if code in warning_decision_codes and code not in blockers:
                warnings.append(code)
        meta = item.metadata_dict()
        if meta.get("missing_secret") and "MANUAL_PSK_REQUIRED" not in warnings:
            warnings.append("MANUAL_PSK_REQUIRED")
        rows.append({
            "key": item.item_id,
            "item_id": item.item_id,
            "family": item.family,
            "section": item.section,
            "source_references": list(item.source_references),
            "source_context": item.source_context,
            "target_name": item.target_name,
            "target_scope": getattr(item, target_scope_attr),
            "render_disposition": disposition,
            "planning_status": item.planning_status.value,
            "target_action": item.target_action.value,
            "validation_status": item.validation_status.value,
            "dependencies": list(item.dependencies),
            "semantic_dependencies": list(item.semantic_dependencies),
            "decision_codes": list(item.decision_codes),
            "reasons": list(item.reasons),
            "blockers": list(dict.fromkeys(blockers)),
            "warnings": list(dict.fromkeys(warnings)),
            "source_order": item.source_order,
            "missing_secret": bool(meta.get("missing_secret")),
        })
    return rows


def coerce_options(options_cls: Any, options: Mapping[str, Any]) -> Any:
    try:
        return options_cls(**options)
    except TypeError as exc:
        raise ValueError("Invalid Cisco ASA conversion options") from exc


def resolve_asa_interfaces(options, scoped, *, pan_target: bool):
    """Propose corresponding port numbers only for explicit chassis/port names."""
    if scoped is None:
        return options
    mappings = dict(options.interface_mapping)
    used = set(mappings.values())
    candidates = {}
    for iface in scoped.interfaces:
        name = getattr(iface, "name", "") or ""
        match = re.fullmatch(r"(?:GigabitEthernet|TenGigabitEthernet)1/([1-9][0-9]*)", name, re.I)
        if (not match or getattr(iface, "parent_interface", None) or getattr(iface, "vlan_id", None) is not None
                or name in mappings or getattr(iface, "nameif", None) in mappings):
            continue
        target = f"ethernet1/{match[1]}" if pan_target else f"port{match[1]}"
        if len(target) <= 15:
            candidates.setdefault(target, []).append(name)
    for target, names in candidates.items():
        if target not in used and len(names) == 1:
            mappings[names[0]] = target
    return replace(options, interface_mapping=mappings)


def merge_asa_naming(target_naming: Any, *sources: Any) -> Any:
    """Seed an atomic traffic naming registry with immutable upstream allocations."""
    for src in sources:
        if src is None:
            continue
        target_naming.source_to_target.update(src.source_to_target)
        target_naming.target_to_source.update(src.target_to_source)
        target_naming._inline_dedup.update(src._inline_dedup)
        existing_attr = "_existing_target_names" if hasattr(src, "_existing_target_names") else "_existing_target"
        existing_map = getattr(src, existing_attr, None)
        if isinstance(existing_map, dict):
            dst_map = getattr(target_naming, existing_attr, None)
            if isinstance(dst_map, dict):
                for ns_key, entries in existing_map.items():
                    if isinstance(entries, dict):
                        dst_map.setdefault(ns_key, {}).update(entries)
                    else:
                        dst_map[ns_key] = entries
        target_naming.decisions.extend(src.decisions)
    return target_naming


def clone_asa_object_result(obj_result: Any) -> Any:
    """Copy list/dict container fields so downstream units never mutate L3 cache."""
    if obj_result is None:
        return None
    cloned = copy.copy(obj_result)
    for attr in dir(cloned):
        if attr.startswith("__"):
            continue
        try:
            val = getattr(cloned, attr)
        except Exception:
            continue
        if isinstance(val, list):
            setattr(cloned, attr, list(val))
        elif isinstance(val, dict):
            setattr(cloned, attr, dict(val))
    return cloned


def finalize_asa_units(
    unit_results: Mapping[str, UnitResult],
    *,
    scope: str,
    options: Mapping[str, Any],
    requested_options: Mapping[str, Any],
    plan: Any,
    validate_schema_fn: Callable[[Any], list[Any]],
    validate_refs_fn: Callable[[Any], Any],
    validate_order_fn: Callable[[Any], Any] | None,
    render_fn: Callable[..., tuple[str, ...]],
    target_scope_attr: str,
) -> AssembledOutput:
    """Validate and render an assembled ASA migration plan built from unit results."""
    schema_errs = list(validate_schema_fn(plan))
    if validate_order_fn is not None:
        ref_errs = list(validate_refs_fn(plan))
        order_errs = list(validate_order_fn(plan))
    else:
        ref_raw, order_raw = validate_refs_fn(plan)
        ref_errs, order_errs = list(ref_raw), list(order_raw)

    all_errs = [*schema_errs, *ref_errs, *order_errs]
    if all_errs:
        plan = replace(
            plan,
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys((*plan.deployment_blockers, *all_errs))),
        )

    rows = describe_plan_items(plan, target_scope_attr=target_scope_attr)
    items: list[ConversionItem] = []
    ready_keys: set[str] = set()
    for row in rows:
        disp = row.get("render_disposition", "")
        blockers = row.get("blockers") or ()
        if disp in _READY and not blockers:
            st = ConversionItemStatus.CONVERTED
            ready_keys.add(row["key"])
        elif any("missing" in str(b).lower() or "mapping" in str(b).lower() for b in blockers):
            st = ConversionItemStatus.NEEDS_INPUT
        elif disp == "EXCLUDE":
            st = ConversionItemStatus.EXCLUDED
        else:
            st = ConversionItemStatus.BLOCKED
        items.append(ConversionItem(
            key=row["key"],
            family=str(row.get("family", row.get("source_kind", "general"))),
            source_scope=str(row.get("source_scope", "")),
            source_kind=str(row.get("source_kind", "")),
            source_name=str(row.get("source_name", row["key"])),
            target_kind=str(row.get("target_kind", "")),
            target_name=str(row.get("target_name", "")),
            status=st,
            reason="; ".join(str(b) for b in blockers) or None,
            dependencies=tuple(row.get("dependencies") or ()),
        ))

    mapping_fields: dict[str, ConversionMappingField] = {}
    target_value = getattr(plan, target_scope_attr, options.get(target_scope_attr))
    mapping_fields[target_scope_attr] = ConversionMappingField.project(
        key=target_scope_attr, label="Target VDOM" if target_scope_attr == "target_vdom" else "Target VSYS",
        value=target_value, resolved=bool(target_value),
        provenance="override" if target_scope_attr in options else "assumption",
    )
    if target_scope_attr == "target_vsys" and scope == "full":
        value = getattr(plan, "virtual_router", options.get("virtual_router"))
        mapping_fields["virtual_router"] = ConversionMappingField.project(
            key="virtual_router", label="Virtual router", value=value,
            resolved=bool(value), provenance="override" if "virtual_router" in options else "assumption",
        )
    scope_info = getattr(plan, "scope", None)
    contexts = tuple(getattr(scope_info, "available_contexts", ()) or ())
    if contexts:
        value = getattr(scope_info, "selected_context", None) or options.get("source_context")
        mapping_fields["source_context"] = ConversionMappingField.project(
            key="source_context", label="Source security context", value=value,
            choices=contexts, resolved=bool(value), provenance="override" if "source_context" in requested_options else "source" if value else None,
        )
    if scope == "full":
        def add_mapping(family, name, value=None, reason=None):
            key = f"{family}:{name}"
            mapping_fields[key] = ConversionMappingField.project(
                key=key, label=f"{name} â€” {'target interface' if family == 'interface_mapping' else 'target zone'}",
                family="interfaces" if family == "interface_mapping" else "zones",
                value=value, resolved=value is not None, source_name=name,
                provenance=("override" if name in (requested_options.get(family) or {}) else "assumption") if value is not None else None,
                reason=reason, mapping_path=(family, name),
            )

        for family in ("interface_mapping", "zone_mapping"):
            for name, value in (options.get(family) or {}).items():
                add_mapping(family, name, value)
        for decision in getattr(plan, "decisions", ()):
            if getattr(decision, "code", "") != "MISSING_INTERFACE_MAPPING" or getattr(decision, "resolved", False):
                continue
            name = getattr(decision, "source_reference", None)
            if not name:
                continue
            for family in (("interface_mapping", "zone_mapping") if target_scope_attr == "target_vsys" else ("interface_mapping",)):
                value = (options.get(family) or {}).get(name)
                if family == "zone_mapping" and value is None:
                    add_mapping(family, name, name, "Explicit source interface name used as zone name")
                    mapping_fields[f"{family}:{name}"] = replace(mapping_fields[f"{family}:{name}"], provenance="source")
                else:
                    add_mapping(family, name, value, getattr(decision, "reason", None))

    if ready_keys and not getattr(plan, "deployment_blockers", ()):
        projected = replace(plan, items=tuple(item for item in plan.items if item.item_id in ready_keys))
        commands = render_fn(projected, mode="candidate")
    else:
        commands = ()

    diagnostics = (
        [ConversionDiagnostic("SCHEMA_ERROR", "error", str(e), "general") for e in schema_errs]
        + [ConversionDiagnostic("REFERENCE_ERROR", "error", str(e), "general") for e in ref_errs]
        + [ConversionDiagnostic("ORDERING_ERROR", "error", str(e), "general") for e in order_errs]
        + [ConversionDiagnostic("FINDING", "warning", str(f), "general") for f in getattr(plan, "findings", ()) or ()]
    )

    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    has_needs_input = any(i.status is ConversionItemStatus.NEEDS_INPUT for i in items)
    has_unresolved_blocker = any(
        getattr(d, "severity", None) == "blocker" and not getattr(d, "resolved", False)
        for d in getattr(plan, "decisions", ()) or ()
    )
    if not commands and not ready_keys:
        status = ConversionStatus.NEEDS_INPUT if any(m.required and m.status != "resolved" for m in mapping_fields.values()) else ConversionStatus.BLOCKED
    elif has_blocked or has_needs_input or has_unresolved_blocker:
        status = ConversionStatus.PARTIAL
    else:
        status = ConversionStatus.READY

    return AssembledOutput(
        status=status,
        commands=tuple(commands),
        items=tuple(items),
        mappings=tuple(mapping_fields.values()),
        diagnostics=tuple(diagnostics),
        report={
            "command_count": len(commands),
            "selected_count": len(ready_keys),
            "total_plan_items": len(rows),
            "findings": list(getattr(plan, "findings", ()) or ()),
            "unit_summaries": {fam: res.report_fragment for fam, res in unit_results.items()},
        },
        is_partial=status is not ConversionStatus.READY,
    )


__all__ = [
    "clone_asa_object_result",
    "coerce_options",
    "finalize_asa_units",
    "merge_asa_naming",
]
