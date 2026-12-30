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
    effective_order: int
    rule_kind: str
    complete: bool = True


def ordered_rules(items):
    return sorted(items, key=lambda item: item[1].source_order or 0)


def build_rule_order(config, hierarchy: PANDeviceGroupHierarchy, primary, defaults) -> tuple[PANPolicyOrderEntry, ...]:
    """Order Panorama pre/local/post/default rulebases using explicit scope context."""
    rules = [*primary, *defaults]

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
            ordered.extend(
                ordered_rules(
                    [
                        (kind, rule)
                        for kind, rule in primary
                        if rule.scope
                        and rule.scope.kind == "device-group"
                        and pan_scope_identity(rule.scope) == identity
                        and rule.rulebase_position == position
                    ]
                )
            )
        return ordered

    result: list[PANPolicyOrderEntry] = []
    for target_id, target in targets.items():
        selected: list[tuple[str, object]] = []
        assigned = assigned_device_group_identity(target, hierarchy) if target.kind == "vsys" else None

        if target.kind == "device-group":
            chain = device_group_chain(target_id, hierarchy)
            selected.extend(
                ordered_rules(
                    [
                        item
                        for item in primary
                        if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "pre"
                    ]
                )
            )
            selected.extend(dg_rules("pre", chain))
            selected.extend(
                ordered_rules(
                    [
                        item
                        for item in primary
                        if item[1].scope
                        and pan_scope_identity(item[1].scope) == target_id
                        and item[1].rulebase_position in {None, "local"}
                    ]
                )
            )
            selected.extend(dg_rules("post", reversed(chain)))
            selected.extend(
                ordered_rules(
                    [
                        item
                        for item in primary
                        if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "post"
                    ]
                )
            )
            selected.extend(
                ordered_rules(
                    [item for item in defaults if item[1].scope and pan_scope_identity(item[1].scope) == target_id]
                )
            )
        elif target.kind == "vsys":
            if assigned is None:
                selected.extend(
                    ordered_rules(
                        [item for item in primary if item[1].scope and pan_scope_identity(item[1].scope) == target_id]
                    )
                )
                selected.extend(
                    ordered_rules(
                        [item for item in defaults if item[1].scope and pan_scope_identity(item[1].scope) == target_id]
                    )
                )
            else:
                chain = device_group_chain(assigned, hierarchy)
                selected.extend(
                    ordered_rules(
                        [
                            item
                            for item in primary
                            if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "pre"
                        ]
                    )
                )
                selected.extend(dg_rules("pre", chain))
                selected.extend(
                    ordered_rules(
                        [
                            item
                            for item in primary
                            if item[1].scope
                            and pan_scope_identity(item[1].scope) == target_id
                            and item[1].rulebase_position in {None, "local"}
                        ]
                    )
                )
                selected.extend(dg_rules("post", reversed(chain)))
                selected.extend(
                    ordered_rules(
                        [
                            item
                            for item in primary
                            if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "post"
                        ]
                    )
                )
                selected.extend(
                    ordered_rules(
                        [
                            item
                            for item in defaults
                            if item[1].scope and pan_scope_identity(item[1].scope) in {target_id, assigned}
                        ]
                    )
                )
        else:
            selected.extend(
                ordered_rules(
                    [item for item in primary if item[1].scope and pan_scope_identity(item[1].scope) == target_id]
                )
            )
            selected.extend(
                ordered_rules(
                    [item for item in defaults if item[1].scope and pan_scope_identity(item[1].scope) == target_id]
                )
            )

        is_complete = target.kind != "vsys" or assigned is not None
        result.extend(
            PANPolicyOrderEntry(
                rule.name,
                rule.scope,
                rule.rulebase_position,
                rule.source_order,
                target_id if is_complete else f"{target_id} (source-only)",
                offset if is_complete else rule.source_order or offset,
                kind,
                is_complete,
            )
            for offset, (kind, rule) in enumerate(selected, 1)
        )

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
        else f"{entry.target_scope}: not determined (incomplete; source-only; source order retained)"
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
