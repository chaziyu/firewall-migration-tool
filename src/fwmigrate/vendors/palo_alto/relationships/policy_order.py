from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace

from ..model.source import PANOSConfig
from ..source_model import PANScope, pan_scope_identity
from .scopes import PANDeviceGroupHierarchy, _assigned_device_group_identity


@dataclass(frozen=True, slots=True)
class PANPolicyOrderEntry:
    rule_name: str | None
    source_scope: PANScope | None
    rulebase_position: str | None
    source_order: int | None
    target_scope: str
    effective_order: int
    rule_kind: str
    complete: bool = True


def _ordered(items):
    return sorted(items, key=lambda item: item[1].source_order or 0)


def build_policy_order(
    config: PANOSConfig,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[PANPolicyOrderEntry, ...]:
    """Build read-only effective security-rule order from explicit source state.

    Panorama device-group ordering is:
        shared pre
        -> ancestor pre (highest to lowest)
        -> target device-group pre
        -> target local rules, if explicitly present
        -> target device-group post
        -> ancestor post (lowest to highest)
        -> shared post
        -> target default rules

    This view does not infer firewall-to-device-group assignment.  Each
    device-group result is therefore the effective order visible from that
    device-group scope only.
    """
    return _build_rule_order(config, hierarchy, [("security", rule) for rule in config.security_rules],
                             [("default", rule) for rule in config.default_security_rules])


def build_nat_order(config: PANOSConfig, hierarchy: PANDeviceGroupHierarchy) -> tuple[PANPolicyOrderEntry, ...]:
    """Order the separate NAT rulebase using explicit Panorama scope evidence.

    Panorama pre/local/post layering applies to NAT, but default rules belong
    only to the security rulebase. A configured order is not a runtime match.
    """
    rules = config.nat_rules
    if not rules:
        return ()
    identities = {(pan_scope_identity(rule.scope) if rule.scope else None, rule.source_path,
                   rule.name, rule.source_order, rule.rulebase_position) for rule in rules}
    report_identities = {(pan_scope_identity(rule.scope) if rule.scope else None,
                          rule.name, rule.source_order, rule.rulebase_position) for rule in rules}
    uncertain = (bool(hierarchy.issues or config.extraction_issues) or len(identities) != len(rules) or len(report_identities) != len(rules)
                 or any(rule.scope is None or rule.source_order is None
                        or rule.rulebase_position not in {"pre", "local", "post"}
                        or any("target" in str(key).lower() for key in rule.raw_extra)
                        for rule in rules))
    entries = _build_rule_order(config, hierarchy, [("nat", rule) for rule in rules], [])
    return tuple(replace(entry, complete=False) if uncertain or not entry.target_scope.startswith(("device-group:", "vsys:"))
                 else entry for entry in entries)


def _build_rule_order(config, hierarchy, security, defaults):
    rules = [*security, *defaults]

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
    # Include unassigned/standalone VSYS owners so their source-only order is visible.
    vsys_scopes.update({
        pan_scope_identity(rule.scope): rule.scope
        for _, rule in rules
        if rule.scope is not None and rule.scope.kind == "vsys"
    })
    # Effective managed VSYS order requires one explicit Panorama assignment;
    # otherwise the relationship view retains an incomplete source-only order.
    targets.update(vsys_scopes)
    result: list[PANPolicyOrderEntry] = []
    for target_id, target in targets.items():
        selected: list[tuple[str, object]] = []

        if target.kind == "device-group":
            ancestors = dict(hierarchy.ancestors).get(target_id, ())
            chain = (*reversed(ancestors), target_id)

            def dg_rules(position: str, identities) -> list[tuple[str, object]]:
                ordered: list[tuple[str, object]] = []
                for identity in identities:
                    ordered.extend(_ordered([
                        (kind, rule)
                        for kind, rule in security
                        if rule.scope
                        and rule.scope.kind == "device-group"
                        and pan_scope_identity(rule.scope) == identity
                        and rule.rulebase_position == position
                    ]))
                return ordered

            shared_pre = [
                item for item in security
                if item[1].scope
                and item[1].scope.kind == "shared"
                and item[1].rulebase_position == "pre"
            ]
            shared_post = [
                item for item in security
                if item[1].scope
                and item[1].scope.kind == "shared"
                and item[1].rulebase_position == "post"
            ]
            local = [
                item for item in security
                if item[1].scope
                and pan_scope_identity(item[1].scope) == target_id
                and item[1].rulebase_position in {None, "local"}
            ]
            target_defaults = [
                item for item in defaults
                if item[1].scope
                and pan_scope_identity(item[1].scope) == target_id
            ]

            selected.extend(_ordered(shared_pre))
            selected.extend(dg_rules("pre", chain))
            selected.extend(_ordered(local))
            selected.extend(dg_rules("post", reversed(chain)))
            selected.extend(_ordered(shared_post))
            selected.extend(_ordered(target_defaults))
        elif target.kind == "vsys":
            assigned = _assigned_device_group_identity(target, hierarchy)
            if assigned is None:
                # Preserve source order as a source-only view when assignment
                # is absent or ambiguous; do not imply effective ordering.
                selected.extend(_ordered([
                    item for item in security
                    if item[1].scope and pan_scope_identity(item[1].scope) == target_id
                ]))
                selected.extend(_ordered([
                    item for item in defaults
                    if item[1].scope and pan_scope_identity(item[1].scope) == target_id
                ]))
            else:
                ancestors = dict(hierarchy.ancestors).get(assigned, ())
                chain = (*reversed(ancestors), assigned)

                def dg_rules(position: str, identities) -> list[tuple[str, object]]:
                    return [
                        item for identity in identities
                        for item in _ordered([
                            (kind, rule) for kind, rule in security
                            if rule.scope and rule.scope.kind == "device-group"
                            and pan_scope_identity(rule.scope) == identity
                            and rule.rulebase_position == position
                        ])
                    ]

                selected.extend(_ordered([item for item in security if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "pre"]))
                selected.extend(dg_rules("pre", chain))
                selected.extend(_ordered([item for item in security if item[1].scope and pan_scope_identity(item[1].scope) == target_id and item[1].rulebase_position in {None, "local"}]))
                selected.extend(dg_rules("post", reversed(chain)))
                selected.extend(_ordered([item for item in security if item[1].scope and item[1].scope.kind == "shared" and item[1].rulebase_position == "post"]))
                selected.extend(_ordered([item for item in defaults if item[1].scope and pan_scope_identity(item[1].scope) in {target_id, assigned}]))
        else:
            exact = [
                item for item in security
                if item[1].scope
                and pan_scope_identity(item[1].scope) == target_id
            ]
            target_defaults = [
                item for item in defaults
                if item[1].scope
                and pan_scope_identity(item[1].scope) == target_id
            ]
            selected.extend(_ordered(exact))
            selected.extend(_ordered(target_defaults))

        result.extend(
            PANPolicyOrderEntry(
                rule.name,
                rule.scope,
                rule.rulebase_position,
                rule.source_order,
                target_id if target.kind != "vsys" or _assigned_device_group_identity(target, hierarchy) is not None else f"{target_id} (source-only)",
                offset if target.kind != "vsys" or _assigned_device_group_identity(target, hierarchy) is not None else rule.source_order or offset,
                kind,
                target.kind != "vsys" or _assigned_device_group_identity(target, hierarchy) is not None,
            )
            for offset, (kind, rule) in enumerate(selected, 1)
        )

    return tuple(result)


def rule_positions(items):
    """Configured sequence within each source scope and rulebase, not runtime order."""
    positions = defaultdict(int)
    for item in items:
        key = (pan_scope_identity(item.scope) if item.scope else None, item.rulebase_position)
        positions[key] += 1
        yield item, positions[key]


def rule_order_key(name, scope, position, order, kind):
    return (name, pan_scope_identity(scope) if scope else None, position, order, kind)


def effective_order_index(entries):
    index = defaultdict(list)
    for entry in entries:
        index[rule_order_key(entry.rule_name, entry.source_scope, entry.rulebase_position,
                             entry.source_order, entry.rule_kind)].append(entry)
    return index


def reported_effective_order(item, index, kind):
    entries = index.get(rule_order_key(item.name, item.scope, item.rulebase_position, item.source_order, kind), ())
    if not entries:
        return "Not determined (source order retained)"
    if len({entry.target_scope for entry in entries}) != len(entries):
        return "Not determined (ambiguous source identity; source order retained)"
    prefix = "Not determined; " if not any(entry.complete for entry in entries) else ""
    return prefix + "; ".join(
        f"{entry.target_scope}: {entry.effective_order} (configured scope order)" if entry.complete
        else f"{entry.target_scope}: not determined (incomplete; source-only; source order retained)"
        for entry in entries
    )
