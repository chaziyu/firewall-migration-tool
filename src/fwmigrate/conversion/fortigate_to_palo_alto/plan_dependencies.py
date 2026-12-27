"""Pair-specific decision impact and planned-item dependencies."""

from dataclasses import dataclass
import json
import heapq

from .models import PANMigrationPlan


def item_key(item):
    return json.dumps((item.source_object_type, item.source_vdom, item.source_kind, item.source_name,
                       item.source_policy_id, item.target_vsys, item.target_name or item.source_name),
                      separators=(",", ":"))


def _items(plan):
    for family in ("addresses", "address_groups", "services", "service_groups", "schedules", "interfaces", "zones",
                   "static_routes", "dhcp_servers", "security_rules", "nat_rules", "management_profiles",
                   "ike_crypto_profiles", "ipsec_crypto_profiles", "ike_gateways", "ipsec_tunnels"):
        yield from getattr(plan, family)


def target_identity(item):
    scope = (item.virtual_router if item.source_object_type == 'static_route' else
             None if item.source_object_type in {'ike_crypto_profile', 'ipsec_crypto_profile',
                                                 'ike_gateway', 'ipsec_tunnel'} else item.target_vsys)
    return item.source_object_type, scope, item.target_name or item.source_name


def _identity(item):
    family, scope, name = target_identity(item)
    return scope, family, name


@dataclass(frozen=True, slots=True)
class PANPlanDependencyIndex:
    decision_keys_by_item: dict[str, tuple[str, ...]]
    item_keys_by_decision: dict[str, tuple[str, ...]]
    dependents_by_item: dict[str, tuple[str, ...]]


def _rules_zone_disjoint(earlier, later) -> bool:
    return bool(
        earlier.from_zones
        and earlier.to_zones
        and later.from_zones
        and later.to_zones
        and "any" not in (*earlier.from_zones, *earlier.to_zones, *later.from_zones, *later.to_zones)
        and (
            set(earlier.from_zones).isdisjoint(later.from_zones)
            or set(earlier.to_zones).isdisjoint(later.to_zones)
        )
    )


def policy_order_predecessors(plan: PANMigrationPlan):
    """Link active rules in source order when their zones can overlap."""
    by_scope: dict[tuple, list] = {}
    reachable_by_scope: dict[tuple, list[int]] = {}
    predecessors = {}
    for rule in plan.security_rules:
        if rule.disabled:
            continue
        scope = (rule.source_vdom, rule.target_vsys)
        prior = by_scope.setdefault(scope, [])
        masks = reachable_by_scope.setdefault(scope, [])
        index = len(prior)
        mask = 1 << index
        direct = []
        all_prior_mask = mask - 1
        for prev_index in range(index - 1, -1, -1):
            if (mask & all_prior_mask) == all_prior_mask:
                break
            if (mask >> prev_index) & 1:
                continue
            earlier = prior[prev_index]
            if _rules_zone_disjoint(earlier, rule):
                continue
            direct.append(earlier)
            mask |= masks[prev_index]
        if direct:
            direct.reverse()
            predecessors[item_key(rule)] = tuple(direct)
        prior.append(rule)
        masks.append(mask)
    return predecessors


def policy_fragment_groups(plan):
    """Only split security rules share a source policy identity."""
    groups = {}
    for rule in plan.security_rules:
        if rule.source_policy_id is not None:
            identity = (rule.source_vdom, rule.target_vsys, rule.source_policy_id, rule.source_name)
            groups.setdefault(identity, []).append(rule)
    return tuple(tuple(rows) for rows in groups.values() if len(rows) > 1)


def route_fragment_groups(plan):
    """All expanded prefixes from one scoped source route are atomic."""
    groups = {}
    for route in plan.static_routes:
        if route.source_policy_id is not None:
            identity = (route.source_vdom, route.virtual_router, route.source_policy_id, route.source_name)
            groups.setdefault(identity, []).append(route)
    return tuple(tuple(rows) for rows in groups.values() if len(rows) > 1)


def central_nat_groups(plan):
    groups = {}
    for rule in plan.nat_rules:
        if rule.source_kind == "central_snat":
            groups.setdefault((rule.source_vdom or "root", rule.target_vsys), []).append(rule)
    return groups


def central_nat_policy_dependencies(plan):
    groups = central_nat_groups(plan)
    result = {}
    for rule in (*plan.security_rules, *plan.nat_rules):
        if rule.source_kind == "central_snat" or getattr(rule, "disabled", False):
            continue
        parents = tuple(parent for (vdom, vsys), group in groups.items()
                        if vdom == (rule.source_vdom or "root") or vsys is not None and vsys == rule.target_vsys
                        for parent in group)
        if parents:
            result[item_key(rule)] = parents
    return result


def build_plan_dependency_index(plan: PANMigrationPlan, decisions, *, predecessors=None) -> PANPlanDependencyIndex:
    items = tuple(_items(plan))
    keys = {id(item): item_key(item) for item in items}
    identities = {}
    for item in items:
        identities.setdefault(_identity(item), []).append(item)

    def resolve(vsys, families, name):
        device_families = {'management_profile', 'ike_crypto_profile', 'ipsec_crypto_profile',
                           'ike_gateway', 'ipsec_tunnel'}
        return [entry for family in families for entry in identities.get(
            (None if family in device_families else vsys, family, name), ())]

    dependents = {keys[id(item)]: [] for item in items}
    for child, parents in (policy_order_predecessors(plan) if predecessors is None else predecessors).items():
        for parent in parents:
            dependents[item_key(parent)].append(child)
    # Mutual approval dependencies are intentional for fragments: selection
    # and blocker propagation must treat the original source rule atomically.
    # The actual renderer retains the source list order, not graph order.
    for group in (*policy_fragment_groups(plan), *route_fragment_groups(plan)):
        for first, second in zip(group, group[1:]):
            dependents[item_key(first)].append(item_key(second))
            dependents[item_key(second)].append(item_key(first))
    # All central rules form an atomic group. Any active security rule in
    # that scope depends on the complete ordered translation table.
    for group in central_nat_groups(plan).values():
        for first, second in zip(group, group[1:]):
            dependents[item_key(first)].append(item_key(second))
            dependents[item_key(second)].append(item_key(first))
    for child, parents in central_nat_policy_dependencies(plan).items():
        for parent in parents:
            dependents[item_key(parent)].append(child)
    vip_nat_by_source = {}
    for rule in plan.nat_rules:
        if rule.source_kind == 'vip':
            vip_nat_by_source.setdefault((rule.source_vdom, rule.source_name), []).append(rule)
    direct_decisions = {keys[id(item)]: [] for item in items}
    items_by_decision = {}
    for item in items:
        kind = item.source_object_type
        refs = []
        if kind == 'address' and getattr(item, 'source_interface', None):
            refs = [(('interface',), item.source_interface)]
        elif kind == "address_group":
            refs = [(('address', 'address_group'), name) for name in item.members]
        elif kind == "service_group":
            refs = [(('service', 'service_group'), name) for name in item.members]
        elif kind == "interface" and getattr(item, "parent", None):
            refs = [(('interface',), item.parent)]
        elif kind == "zone":
            refs = [(('interface',), name) for name in item.interfaces]
        elif kind in {"security_rule", "nat_rule"}:
            addresses = (item.sources + item.destinations) if kind == "security_rule" else (item.source_addresses + item.destination_addresses)
            services = item.services if kind == "security_rule" else ((item.service,) if item.service else ())
            refs = [(('address', 'address_group'), name) for name in addresses]
            refs += [(('service', 'service_group'), name) for name in services]
            refs += [(('zone',), name) for name in item.from_zones + item.to_zones]
            if kind == "nat_rule" and item.to_interface:
                refs.append((('interface',), item.to_interface))
            if kind == 'nat_rule' and item.translation_interface:
                refs.append((('interface',), item.translation_interface))
            if kind == "security_rule" and item.schedule:
                refs.append((('schedule',), item.schedule))
            if kind == "security_rule":
                for name in item.destinations:
                    for address in resolve(item.target_vsys, ('address',), name):
                        if address.source_kind == 'vip':
                            refs.extend((('nat_rule',), rule.target_name) for rule in
                                vip_nat_by_source.get((address.source_vdom, address.source_name), ()))
        elif kind == "static_route" and item.interface:
            refs = [(('interface',), item.interface)]
        elif kind == 'ike_gateway':
            refs = [(('interface',), item.interface), (('ike_crypto_profile',), item.crypto_profile)]
        elif kind == 'ipsec_tunnel':
            refs = [(('interface',), item.interface), (('ike_gateway',), item.ike_gateway),
                    (('ipsec_crypto_profile',), item.crypto_profile)]
        elif kind == "dhcp_server" and item.interface:
            refs = [(('interface',), item.interface)]
        for families, name in refs:
            for dependency in resolve(item.target_vsys, families, name):
                if dependency is not item:
                    dependents[keys[id(dependency)]].append(keys[id(item)])

        if kind == 'interface' and getattr(item, 'management_profile', None):
            for dependency in resolve(None, ('management_profile',), item.management_profile):
                dependents[keys[id(dependency)]].append(keys[id(item)])

    by_vdom = {}
    by_source = {}
    by_interface = {}
    by_zone = {}
    positions = {}
    for position, item in enumerate(items):
        key = keys[id(item)]
        positions.setdefault(key, position)
        by_vdom.setdefault(item.source_vdom, []).append(key)
        by_source.setdefault((item.source_vdom, item.source_kind, item.source_name), []).append(key)
        for ref in getattr(item, 'source_contributors', ()):
            by_source.setdefault((ref.source_vdom, ref.source_kind, ref.source_name), []).append(key)
        names = set(getattr(item, 'interfaces', ()))
        names.update(getattr(item, 'aggregate_members', ()))
        names.update(value for value in (getattr(item, 'interface', None), getattr(item, 'to_interface', None), getattr(item, 'translation_interface', None)) if value)
        zones = set(getattr(item, 'from_zones', ())) | set(getattr(item, 'to_zones', ()))
        if item.source_object_type == 'zone' and item.target_name:
            zones.add(item.target_name)
        for name in names:
            by_interface.setdefault((item.source_vdom, name), []).append(key)
        for name in zones:
            by_zone.setdefault((item.source_vdom, name), []).append(key)
    by_key = {keys[id(item)]: item for item in items}
    for decision in getattr(decisions, 'decisions', ()):
        if decision.source_kind == 'vdom':
            affected = [key for key in by_vdom.get(decision.source_vdom, ())
                        if decision.target_field == 'vsys' or (decision.target_field == 'virtual_router'
                            and by_key[key].source_object_type in {'interface', 'static_route'})]
        else:
            matched = set(by_source.get((decision.source_vdom, decision.source_kind, decision.source_name), ()))
            if decision.source_kind == 'interface' and decision.value:
                references = by_interface if decision.target_field == 'target_interface' else by_zone if decision.target_field == 'target_zone' else {}
                matched.update(references.get((decision.source_vdom, decision.value), ()))
            affected = sorted(matched, key=positions.__getitem__)
        for key in affected:
            direct_decisions[key].append(decision.key)
        if decision.source_kind == 'interface' and affected:
            seen = set(affected)
            pending = [(0, positions[key], key) for key in affected]
            heapq.heapify(pending)
            while pending:
                wave, position, source = heapq.heappop(pending)
                for target in dependents.get(source, ()):
                    if target not in seen:
                        seen.add(target)
                        affected.append(target)
                        direct_decisions[target].append(decision.key)
                        # Keep the old forward-scan ordering, including backward edges and cycles.
                        heapq.heappush(pending, (wave + (positions[target] <= position), positions[target], target))
        items_by_decision[decision.key] = list(dict.fromkeys(affected))

    return PANPlanDependencyIndex(
        {key: tuple(dict.fromkeys(values)) for key, values in direct_decisions.items()},
        {key: tuple(values) for key, values in items_by_decision.items()},
        {key: tuple(dict.fromkeys(values)) for key, values in dependents.items()},
    )


def expand_plan_dependents(index: PANPlanDependencyIndex, initial_item_keys) -> tuple[str, ...]:
    result = list(dict.fromkeys(initial_item_keys))
    seen = set(result)
    for key in result:
        for dependent in index.dependents_by_item.get(key, ()):
            if dependent not in seen:
                seen.add(dependent)
                result.append(dependent)
    return tuple(result)
