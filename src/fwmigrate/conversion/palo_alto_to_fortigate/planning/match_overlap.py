"""Three-state match-overlap evaluation for PAN-OS policies and NAT rules."""
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, summarize_address_range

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


def resolve_address_set(ctx, names, *, _seen: set[str] | None = None) -> tuple[IPv4Network, ...] | None:
    if not names:
        return None
    if "any" in names:
        return (IPv4Network("0.0.0.0/0"),)
    seen = _seen if _seen is not None else set()
    by_addr = {obj.name: obj for obj in ctx.source.addresses if in_scope(obj, ctx.scope) and obj.name}
    by_grp = {obj.name: obj for obj in ctx.source.address_groups if in_scope(obj, ctx.scope) and obj.name}
    result: list[IPv4Network] = []
    for name in names:
        if name in by_addr:
            obj = by_addr[name]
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
            grp = by_grp[name]
            if grp.dynamic_filter is not None or not grp.static_members or grp.raw_extra:
                return None
            nested = resolve_address_set(ctx, grp.static_members, _seen=seen | {name})
            if nested is None:
                return None
            result.extend(nested)
        else:
            try:
                result.append(IPv4Network(name, strict=False))
            except ValueError:
                return None
    return tuple(result) if result else None


def resolve_service_set(ctx, names, *, _seen: set[str] | None = None) -> tuple[tuple[str, int, int], ...] | None:
    if not names:
        return None
    if "any" in names:
        return (("*", 1, 65535),)
    if "application-default" in names:
        return None
    seen = _seen if _seen is not None else set()
    by_svc = {obj.name: obj for obj in ctx.source.services if in_scope(obj, ctx.scope) and obj.name}
    by_grp = {obj.name: obj for obj in ctx.source.service_groups if in_scope(obj, ctx.scope) and obj.name}
    result: list[tuple[str, int, int]] = []
    for name in names:
        if name in ctx.predefined_ports:
            for expr in ctx.predefined_ports[name]:
                parsed = _parse_port_expr(expr)
                if parsed is None:
                    return None
                result.extend(("tcp", s, e) for s, e in parsed)
        elif name in by_svc:
            svc = by_svc[name]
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
            grp = by_grp[name]
            if not grp.members or grp.raw_extra:
                return None
            nested = resolve_service_set(ctx, grp.members, _seen=seen | {name})
            if nested is None:
                return None
            result.extend(nested)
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
    src_cmp = (OverlapResult.UNKNOWN if earlier.negate_source == "yes" or later.negate_source == "yes"
               else address_sets_overlap(resolve_address_set(ctx, earlier.source), resolve_address_set(ctx, later.source)))
    dst_cmp = (OverlapResult.UNKNOWN if earlier.negate_destination == "yes" or later.negate_destination == "yes"
               else address_sets_overlap(resolve_address_set(ctx, earlier.destination), resolve_address_set(ctx, later.destination)))
    return _combine_overlap(
        zones_overlap(earlier.from_zones, later.from_zones),
        zones_overlap(earlier.to_zones, later.to_zones),
        src_cmp,
        dst_cmp,
        service_sets_overlap(resolve_service_set(ctx, earlier.service), resolve_service_set(ctx, later.service)),
    )


def nat_rules_overlap(ctx, earlier, later) -> OverlapResult:
    earlier_svc = [earlier.service] if earlier.service else None
    later_svc = [later.service] if later.service else None
    return _combine_overlap(
        zones_overlap(earlier.from_zones, later.from_zones),
        zones_overlap(earlier.to_zones, later.to_zones),
        address_sets_overlap(resolve_address_set(ctx, earlier.source), resolve_address_set(ctx, later.source)),
        address_sets_overlap(resolve_address_set(ctx, earlier.destination), resolve_address_set(ctx, later.destination)),
        service_sets_overlap(resolve_service_set(ctx, earlier_svc), resolve_service_set(ctx, later_svc)),
    )


def nat_affects_policy(ctx, nat_rule, policy_rule) -> OverlapResult:
    nat_svc = [nat_rule.service] if nat_rule.service else None
    src_cmp = (OverlapResult.UNKNOWN if policy_rule.negate_source == "yes"
               else address_sets_overlap(resolve_address_set(ctx, nat_rule.source), resolve_address_set(ctx, policy_rule.source)))
    dst_cmp = (OverlapResult.UNKNOWN if policy_rule.negate_destination == "yes"
               else address_sets_overlap(resolve_address_set(ctx, nat_rule.destination), resolve_address_set(ctx, policy_rule.destination)))
    checks = [
        zones_overlap(nat_rule.from_zones, policy_rule.from_zones),
        src_cmp,
        dst_cmp,
        service_sets_overlap(resolve_service_set(ctx, nat_svc), resolve_service_set(ctx, policy_rule.service)),
    ]
    if nat_rule.destination_translation is None and nat_rule.dynamic_destination_translation is None:
        # SNAT matches post-routing/pre-NAT egress zone matching the security policy's to_zones.
        checks.append(zones_overlap(nat_rule.to_zones, policy_rule.to_zones))
    return _combine_overlap(*checks)
