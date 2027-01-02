"""Shared Panorama rulebase ordering primitives and reporting index helpers."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from ..scopes import (
    PANDeviceGroupHierarchy,
    assigned_device_group_identity,
    device_group_chain,
)


@dataclass(frozen=True, slots=True)
class PANPolicyOrderEntry:
    rule_name: str | None
    source_scope: PANSourceScope | None
    rulebase_position: str | None
    source_order: int | None
    target_scope: str
    effective_order: int | None
    rule_kind: str
    complete: bool = True
    reason: str | None = None


def ordered_rules(items):
    return sorted(items, key=lambda item: item[1].source_order or 0)


def _effective_default_rules(scopes: tuple[str, ...], defaults_by_scope):
    """Select the highest-precedence explicit default override per rule name."""
    selected = {}
    duplicates = []
    for scope in scopes:
        by_name = defaultdict(list)
        for item in defaults_by_scope.get(scope, ()):
            by_name[item[1].name].append(item)
        for name, candidates in by_name.items():
            if name in selected:
                continue
            if len(candidates) > 1:
                duplicates.extend(candidates)
            else:
                selected[name] = candidates[0]
    return [*selected.values(), *duplicates]


def _rule_target_applies(rule, target: PANSourceScope) -> bool | None:
    """Return known applicability, or None when source evidence is incomplete."""
    rule_target = getattr(rule, "target", None)
    if rule_target is None:
        return True
    devices = rule_target.devices or ()
    if not devices or rule_target.raw_extra or any(device.raw_extra for device in devices):
        return None
    device_id = target.device_serial or target.device_name
    vsys = target.vsys or (target.name if target.kind == "vsys" else None)
    if device_id is None or target.kind != "vsys":
        return None
    matches = False
    for device in devices:
        if not device.name:
            return None
        if device.name != device_id:
            continue
        if device.vsys and vsys not in device.vsys:
            continue
        matches = True
        break
    if (rule_target.negate or "no").lower() in {"yes", "true", "1"}:
        matches = not matches
    elif (rule_target.negate or "no").lower() not in {"no", "false", "0"}:
        return None
    return matches


def build_rule_order(config, hierarchy: PANDeviceGroupHierarchy, primary, defaults) -> tuple[PANPolicyOrderEntry, ...]:
    """Order Panorama pre/local/post/default rulebases using explicit scope context."""
    rules = [*primary, *defaults]
    primary_by_scope: dict[str, list[tuple[str, object]]] = defaultdict(list)
    primary_by_scope_position: dict[tuple[str, str | None], list[tuple[str, object]]] = defaultdict(list)
    defaults_by_scope: dict[str, list[tuple[str, object]]] = defaultdict(list)
    for item in primary:
        rule = item[1]
        if rule.scope is None:
            continue
        identity = pan_scope_identity(rule.scope)
        primary_by_scope[identity].append(item)
        primary_by_scope_position[(identity, rule.rulebase_position)].append(item)
    for item in defaults:
        rule = item[1]
        if rule.scope is not None:
            defaults_by_scope[pan_scope_identity(rule.scope)].append(item)
    primary_by_scope = {key: ordered_rules(value) for key, value in primary_by_scope.items()}
    primary_by_scope_position = {key: ordered_rules(value) for key, value in primary_by_scope_position.items()}
    defaults_by_scope = {key: ordered_rules(value) for key, value in defaults_by_scope.items()}

    targets = {
        pan_scope_identity(scope): scope
        for scope in config.scopes
        if scope.kind == "device-group"
    }
    targets.update(
        {
            pan_scope_identity(rule.scope): rule.scope
            for _, rule in rules
            if rule.scope is not None and rule.scope.kind != "vsys"
        }
    )
    vsys_scopes = {
        pan_scope_identity(scope): scope
        for scope in config.scopes
        if scope.kind == "vsys"
    }
    vsys_scopes.update(
        {
            pan_scope_identity(rule.scope): rule.scope
            for _, rule in rules
            if rule.scope is not None and rule.scope.kind == "vsys"
        }
    )
    targets.update(vsys_scopes)

    def dg_rules(position: str, identities) -> list[tuple[str, object]]:
        ordered: list[tuple[str, object]] = []
        for identity in identities:
            ordered.extend(primary_by_scope_position.get((identity, position), ()))
        return ordered

    result: list[PANPolicyOrderEntry] = []
    has_device_group_hierarchy = any(scope.kind == "device-group" for scope in config.scopes)
    for target_id, target in targets.items():
        selected: list[tuple[str, object]] = []
        assigned = assigned_device_group_identity(target, hierarchy) if target.kind == "vsys" else None

        if target.kind == "device-group":
            chain = device_group_chain(target_id, hierarchy)
            selected.extend(
                primary_by_scope_position.get(("shared:shared", "pre"), ())
            )
            selected.extend(dg_rules("pre", chain))
            selected.extend(
                [item for item in primary_by_scope.get(target_id, ()) if item[1].rulebase_position in {None, "local"}]
            )
            selected.extend(dg_rules("post", reversed(chain)))
            selected.extend(
                primary_by_scope_position.get(("shared:shared", "post"), ())
            )
            default_scopes = (*reversed(chain), "shared:shared")
            selected.extend(_effective_default_rules(default_scopes, defaults_by_scope))
        elif target.kind == "vsys":
            if assigned is None:
                selected.extend(
                    primary_by_scope.get(target_id, ())
                )
                selected.extend(
                    defaults_by_scope.get(target_id, ())
                )
            else:
                chain = device_group_chain(assigned, hierarchy)
                selected.extend(
                    primary_by_scope_position.get(("shared:shared", "pre"), ())
                )
                selected.extend(dg_rules("pre", chain))
                selected.extend(
                    [item for item in primary_by_scope.get(target_id, ()) if item[1].rulebase_position in {None, "local"}]
                )
                selected.extend(dg_rules("post", reversed(chain)))
                selected.extend(
                    primary_by_scope_position.get(("shared:shared", "post"), ())
                )
                default_scopes = (target_id, *reversed(chain), "shared:shared")
                selected.extend(_effective_default_rules(default_scopes, defaults_by_scope))
        else:
            selected.extend(primary_by_scope.get(target_id, ()))
            selected.extend(_effective_default_rules((target_id, "shared:shared"), defaults_by_scope))

        assignment_known = (
            target.kind != "vsys"
            or assigned is not None
            or not has_device_group_hierarchy
        )
        is_complete = not hierarchy.issues and assignment_known
        target_reasons: list[str] = []
        if hierarchy.issues:
            target_reasons.append("device-group hierarchy evidence is incomplete")
        if target.kind == "vsys" and assigned is None and has_device_group_hierarchy:
            target_reasons.append("device-group assignment is unresolved")
        applicable: list[tuple[str, object, bool]] = []
        for kind, rule in selected:
            if kind == "security":
                target_match = _rule_target_applies(rule, target)
            elif any("target" in str(key).lower() for key in getattr(rule, "raw_extra", {})):
                target_match = None
            else:
                target_match = True
            if target_match is False:
                continue
            applicable.append((kind, rule, target_match is not None))
        default_name_counts: dict[str | None, int] = defaultdict(int)
        for kind, rule, _known in applicable:
            if kind == "default":
                default_name_counts[rule.name] += 1
        position_known = is_complete
        for offset, (kind, rule, target_known) in enumerate(applicable, 1):
            if not target_known:
                position_known = False
            default_unique = kind != "default" or default_name_counts[rule.name] == 1
            result.append(PANPolicyOrderEntry(
                rule.name,
                rule.scope,
                rule.rulebase_position,
                rule.source_order,
                target_id if is_complete else f"{target_id} (source-only)",
                offset if position_known and default_unique else None,
                kind,
                position_known and target_known and default_unique,
                "; ".join(
                    dict.fromkeys(
                        [
                            *target_reasons,
                            *(["rule target applicability is unknown"] if not target_known else []),
                            *(
                                ["default-rule override precedence is unknown"]
                                if kind == "default" and not default_unique
                                else []
                            ),
                        ]
                    )
                ) or None,
            ))

    return tuple(result)


def rule_positions(items):
    """Configured sequence within each source scope and rulebase, not runtime order."""
    positions: dict[tuple[str | None, str | None], int] = defaultdict(int)
    for item in items:
        key = (pan_scope_identity(item.scope) if item.scope else None, item.rulebase_position)
        positions[key] += 1
        yield item, positions[key]


def rule_order_key(name, scope, position, order, kind):
    return (name, pan_scope_identity(scope) if scope else None, position, order, kind)


def effective_order_index(entries):
    index = defaultdict(list)
    for entry in entries:
        index[
            rule_order_key(
                entry.rule_name,
                entry.source_scope,
                entry.rulebase_position,
                entry.source_order,
                entry.rule_kind,
            )
        ].append(entry)
    return index


def reported_effective_order(item, index, kind):
    entries = index.get(rule_order_key(item.name, item.scope, item.rulebase_position, item.source_order, kind), ())
    if not entries:
        return "Not determined (source order retained)"
    if len({entry.target_scope for entry in entries}) != len(entries):
        return "Not determined (ambiguous source identity; source order retained)"
    prefix = "Not determined; " if not any(entry.complete for entry in entries) else ""
    return prefix + "; ".join(
        f"{entry.target_scope}: {entry.effective_order} (configured scope order)"
        if entry.complete
        else (
            f"{entry.target_scope}: not determined (incomplete: "
            f"{entry.reason or 'ordering evidence is incomplete'}; source-only; source order retained)"
        )
        for entry in entries
    )


__all__ = [
    "PANPolicyOrderEntry",
    "build_rule_order",
    "effective_order_index",
    "ordered_rules",
    "reported_effective_order",
    "rule_order_key",
    "rule_positions",
]
