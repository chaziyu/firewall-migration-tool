"""Source-only proof that address interface restrictions hold for policy consumers."""

from .references.models import owned_vdom

_MISSING = object()
_CONFIG_CACHE: tuple[object, dict[str, dict[str, int]], dict[str, tuple[dict[str, list], bool]], dict[str, list]] | None = None


def _build_group_graph_info(groups: dict[str, list]) -> bool:
    """Return True iff the single-match group graph is acyclic with max depth < 64."""
    state: dict[str, int] = {}
    depths: dict[str, int] = {}

    def depth(name: str) -> int:
        st = state.get(name, 0)
        if st == 1:
            return 64
        if st == 2:
            return depths[name]
        matches = groups.get(name, ())
        if len(matches) != 1:
            depths[name] = 0
            state[name] = 2
            return 0
        state[name] = 1
        max_child = 0
        for member in matches[0].members or ():
            if len(groups.get(member, ())) == 1:
                child_depth = depth(member)
                if child_depth >= 63:
                    depths[name] = 64
                    state[name] = 2
                    return 64
                if child_depth > max_child:
                    max_child = child_depth
        d = 1 + max_child
        depths[name] = d
        state[name] = 2
        return d

    for name in groups:
        if depth(name) >= 64:
            return False
    return True


def _get_config_index(config):
    global _CONFIG_CACHE
    if _CONFIG_CACHE is not None and _CONFIG_CACHE[0] is config:
        return _CONFIG_CACHE[1], _CONFIG_CACHE[2], _CONFIG_CACHE[3]

    iface_counts: dict[str, dict[str, int]] = {}
    for item in config.network.interfaces:
        vdom = owned_vdom(item)
        if vdom is None:
            continue
        vdom_counts = iface_counts.setdefault(vdom, {})
        vdom_counts[item.name] = vdom_counts.get(item.name, 0) + 1

    groups_by_vdom: dict[str, dict[str, list]] = {}
    for item in config.objects.address_groups:
        if item.address_family == "ipv4" and (vdom := owned_vdom(item)) is not None:
            groups_by_vdom.setdefault(vdom, {}).setdefault(item.name, []).append(item)
    group_info = {vdom: (groups, _build_group_graph_info(groups)) for vdom, groups in groups_by_vdom.items()}

    policies_by_vdom: dict[str, list] = {}
    for policy in config.firewall.firewall_policies:
        if (vdom := owned_vdom(policy)) is not None:
            policies_by_vdom.setdefault(vdom, []).append(policy)

    _CONFIG_CACHE = (config, iface_counts, group_info, policies_by_vdom)
    return iface_counts, group_info, policies_by_vdom


def association_verified(address, config):
    if config is None:
        return False
    binding = address.associated_interface
    vdom = owned_vdom(address)
    if vdom is None:
        return False
    iface_counts, group_info, policies_by_vdom = _get_config_index(config)
    if iface_counts.get(vdom, {}).get(binding, 0) != 1:
        return False
    groups, safe = group_info.get(vdom, ({}, True))
    policies = policies_by_vdom.get(vdom, ())

    if safe:
        group_memo: dict[str, bool | None] = {}
        list_memo: dict[tuple, bool | None] = {}
        target = address.name

        def contains_fast(names):
            if target in names:
                return True
            for name in names:
                matches = groups.get(name, ())
                if len(matches) > 1:
                    return None
                if matches:
                    found = group_memo.get(name, _MISSING)
                    if found is _MISSING:
                        found = contains_fast(matches[0].members or ())
                        group_memo[name] = found
                    if found is not False:
                        return found
            return False

        for policy in policies:
            for names, interfaces in ((policy.srcaddr or (), policy.srcintf), (policy.dstaddr or (), policy.dstintf)):
                key = tuple(names)
                found = list_memo.get(key, _MISSING)
                if found is _MISSING:
                    found = contains_fast(key)
                    list_memo[key] = found
                if found is None or found and set(interfaces or ()) != {binding}:
                    return False
        return True

    def contains(names, seen=()):
        if address.name in names:
            return True
        for name in names:
            if name in seen or len(seen) >= 64:
                return None
            matches = groups.get(name, ())
            if len(matches) > 1:
                return None
            if matches:
                found = contains(matches[0].members or (), (*seen, name))
                if found is not False:
                    return found
        return False

    for policy in policies:
        for names, interfaces in ((policy.srcaddr or (), policy.srcintf), (policy.dstaddr or (), policy.dstintf)):
            found = contains(names)
            if found is None or found and set(interfaces or ()) != {binding}:
                return False
    return True
