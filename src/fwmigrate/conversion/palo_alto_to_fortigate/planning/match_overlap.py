"""Three-state match-overlap evaluation for PAN-OS policies and NAT rules."""
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, summarize_address_range

from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from .source_scope import in_scope


class OverlapResult(str, Enum):
    DISJOINT = "DISJOINT"
    OVERLAP = "OVERLAP"
    UNKNOWN = "UNKNOWN"


def _combine_overlap(*results: OverlapResult) -> OverlapResult:
    if any(r == OverlapResult.DISJOINT for r in results):
        return OverlapResult.DISJOINT
    if any(r == OverlapResult.UNKNOWN for r in results):
        return OverlapResult.UNKNOWN
    return OverlapResult.OVERLAP


def _parse_port_expr(expr: str | None) -> list[tuple[int, int]] | None:
    if not isinstance(expr, str) or not expr.strip():
        return None
    ranges = []
    for part in expr.split(","):
        token = part.strip()
        if "-" in token:
            pieces = token.split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                return None
            start, end = int(pieces[0]), int(pieces[1])
        elif token.isdigit():
            start = end = int(token)
        else:
            return None
        if not 1 <= start <= end <= 65535:
            return None
        ranges.append((start, end))
    return ranges


def _scope_indexes(ctx, fields):
    retained = getattr(ctx, "overlap_indexes", None)
    if retained is not None and fields in retained:
        return retained[fields]
    indexes = []
    for field in fields:
        index = {}
        for obj in get_panos_collection(ctx.source, field):
            if in_scope(obj, ctx.scope) and obj.name:
                index.setdefault(obj.name, []).append(obj)
        indexes.append(index)
    result = tuple(indexes)
    if retained is not None:
        retained[fields] = result
    return result


def _resolve_cached(ctx, family, names, seen, resolver):
    # Only a real planning context retains proofs. Nested keys include their
    # ancestry so cycle and depth limits cannot be bypassed by memoization.
    cache = getattr(ctx, "overlap_resolutions", None)
    if cache is None or not names or len(names) > 256:
        return resolver(ctx, names, _seen=seen)
    key = (family, tuple(names), frozenset(seen or ()))
    if key not in cache:
        result = resolver(ctx, names, _seen=seen)
        if len(cache) < 4096:
            cache[key] = result
        return result
    return cache[key]


def resolve_address_set(ctx, names, *, _seen: set[str] | None = None) -> tuple[IPv4Network, ...] | None:
    return _resolve_cached(ctx, "address", names, _seen, _resolve_address_set)


def _resolve_address_set(ctx, names, *, _seen=None):
    if not names:
        return None
    seen = _seen if _seen is not None else set()
    if len(seen) >= 32 or len(names) > 256:
        return None
    by_addr, by_grp = _scope_indexes(ctx, ("addresses", "address_groups"))
    if "any" in names:
        return (IPv4Network("0.0.0.0/0"),) if list(names) == ["any"] and "any" not in by_addr and "any" not in by_grp else None
    result: list[IPv4Network] = []
    for name in names:
        if len(by_addr.get(name, ())) + len(by_grp.get(name, ())) > 1:
            return None
        if name in by_addr:
            obj = by_addr[name][0]
            if obj.raw_extra:
                return None
            if obj.ip_netmask is not None:
                try:
                    result.append(IPv4Network(obj.ip_netmask, strict=False))
                except ValueError:
                    return None
            elif obj.ip_range is not None:
                parts = obj.ip_range.split("-")
                if len(parts) != 2:
                    return None
                try:
                    start, end = IPv4Address(parts[0]), IPv4Address(parts[1])
                    if start > end:
                        return None
                    result.extend(summarize_address_range(start, end))
                except ValueError:
                    return None
            else:
                return None
        elif name in by_grp:
            if name in seen:
                return None
            grp = by_grp[name][0]
            if grp.dynamic_filter is not None or not grp.static_members or grp.raw_extra:
                return None
            nested = resolve_address_set(ctx, grp.static_members, _seen=seen | {name})
            if nested is None:
                return None
            result.extend(nested)
            if len(result) > 256:
                return None
        else:
            try:
                result.append(IPv4Network(name, strict=False))
            except ValueError:
                return None
    return tuple(result) if result else None


def resolve_service_set(ctx, names, *, _seen: set[str] | None = None) -> tuple[tuple[str, int, int], ...] | None:
    return _resolve_cached(ctx, "service", names, _seen, _resolve_service_set)


def _resolve_service_set(ctx, names, *, _seen=None):
    if not names:
        return None
    seen = _seen if _seen is not None else set()
    if len(seen) >= 32 or len(names) > 256 or "application-default" in names:
        return None
    by_svc, by_grp = _scope_indexes(ctx, ("services", "service_groups"))
    if "any" in names:
        return (("*", 1, 65535),) if list(names) == ["any"] and "any" not in by_svc and "any" not in by_grp else None
    result: list[tuple[str, int, int]] = []
    for name in names:
        if (len(by_svc.get(name, ())) + len(by_grp.get(name, ())) > 1
                or name in ctx.predefined_ports and (name in by_svc or name in by_grp)):
            return None
        if name in ctx.predefined_ports:
            for expr in ctx.predefined_ports[name]:
                parsed = _parse_port_expr(expr)
                if parsed is None:
                    return None
                result.extend(("tcp", s, e) for s, e in parsed)
        elif name in by_svc:
            svc = by_svc[name][0]
            if svc.raw_extra or (svc.tcp is None) == (svc.udp is None):
                return None
            proto = "tcp" if svc.tcp is not None else "udp"
            branch = getattr(svc, proto)
            parsed = _parse_port_expr(branch.port)
            if parsed is None:
                return None
            result.extend((proto, s, e) for s, e in parsed)
        elif name in by_grp:
            if name in seen:
                return None
            grp = by_grp[name][0]
            if not grp.members or grp.raw_extra:
                return None
            nested = resolve_service_set(ctx, grp.members, _seen=seen | {name})
            if nested is None:
                return None
            result.extend(nested)
            if len(result) > 256:
                return None
        else:
            return None
    return tuple(result) if result else None


def zones_overlap(left, right) -> OverlapResult:
    if not left or not right:
        return OverlapResult.UNKNOWN
    if "any" in left or "any" in right:
        return OverlapResult.OVERLAP
    return OverlapResult.OVERLAP if set(left) & set(right) else OverlapResult.DISJOINT


def address_sets_overlap(left, right) -> OverlapResult:
    if left is None or right is None:
        return OverlapResult.UNKNOWN
    return OverlapResult.OVERLAP if any(a.overlaps(b) for a in left for b in right) else OverlapResult.DISJOINT


def service_sets_overlap(left, right) -> OverlapResult:
    if left is None or right is None:
        return OverlapResult.UNKNOWN
    for lp, ls, le in left:
        for rp, rs, re_ in right:
            if (lp == "*" or rp == "*" or lp == rp) and max(ls, rs) <= min(le, re_):
                return OverlapResult.OVERLAP
    return OverlapResult.DISJOINT


def policies_overlap(ctx, earlier, later) -> OverlapResult:
    zones = _combine_overlap(zones_overlap(earlier.from_zones, later.from_zones),
                             zones_overlap(earlier.to_zones, later.to_zones))
    if zones is OverlapResult.DISJOINT:
        return zones
    src_cmp = (OverlapResult.UNKNOWN if earlier.negate_source == "yes" or later.negate_source == "yes"
               else address_sets_overlap(resolve_address_set(ctx, earlier.source), resolve_address_set(ctx, later.source)))
    if src_cmp is OverlapResult.DISJOINT:
        return src_cmp
    dst_cmp = (OverlapResult.UNKNOWN if earlier.negate_destination == "yes" or later.negate_destination == "yes"
               else address_sets_overlap(resolve_address_set(ctx, earlier.destination), resolve_address_set(ctx, later.destination)))
    if dst_cmp is OverlapResult.DISJOINT:
        return dst_cmp
    return _combine_overlap(
        zones, src_cmp, dst_cmp,
        service_sets_overlap(resolve_service_set(ctx, earlier.service), resolve_service_set(ctx, later.service)),
    )


def nat_rules_overlap(ctx, earlier, later) -> OverlapResult:
    zones = _combine_overlap(zones_overlap(earlier.from_zones, later.from_zones),
                             zones_overlap(earlier.to_zones, later.to_zones))
    if zones is OverlapResult.DISJOINT:
        return zones
    source = address_sets_overlap(resolve_address_set(ctx, earlier.source), resolve_address_set(ctx, later.source))
    if source is OverlapResult.DISJOINT:
        return source
    destination = address_sets_overlap(resolve_address_set(ctx, earlier.destination), resolve_address_set(ctx, later.destination))
    if destination is OverlapResult.DISJOINT:
        return destination
    earlier_svc = [earlier.service] if earlier.service else None
    later_svc = [later.service] if later.service else None
    return _combine_overlap(
        zones, source, destination,
        service_sets_overlap(resolve_service_set(ctx, earlier_svc), resolve_service_set(ctx, later_svc)),
    )


def nat_affects_policy(ctx, nat_rule, policy_rule) -> OverlapResult:
    # Reverse static NAT has a different packet domain from its forward rule.
    # Forward-only address/zone evidence cannot exclude that dependency.
    if getattr(nat_rule.source_translation, "bi_directional", None) == "yes":
        return OverlapResult.UNKNOWN
    ingress = zones_overlap(nat_rule.from_zones, policy_rule.from_zones)
    if ingress is OverlapResult.DISJOINT:
        return ingress
    # DNAT changes the post-routing destination; only SNAT may use egress here.
    egress = (zones_overlap(nat_rule.to_zones, policy_rule.to_zones)
              if nat_rule.destination_translation is None and nat_rule.dynamic_destination_translation is None
              else OverlapResult.OVERLAP)
    if egress is OverlapResult.DISJOINT:
        return egress
    nat_svc = [nat_rule.service] if nat_rule.service else None
    src_cmp = (OverlapResult.UNKNOWN if policy_rule.negate_source == "yes"
               else address_sets_overlap(resolve_address_set(ctx, nat_rule.source), resolve_address_set(ctx, policy_rule.source)))
    if src_cmp is OverlapResult.DISJOINT:
        return src_cmp
    dst_cmp = (OverlapResult.UNKNOWN if policy_rule.negate_destination == "yes"
               else address_sets_overlap(resolve_address_set(ctx, nat_rule.destination), resolve_address_set(ctx, policy_rule.destination)))
    if dst_cmp is OverlapResult.DISJOINT:
        return dst_cmp
    return _combine_overlap(
        ingress, egress, src_cmp, dst_cmp,
        service_sets_overlap(resolve_service_set(ctx, nat_svc), resolve_service_set(ctx, policy_rule.service)),
    )
