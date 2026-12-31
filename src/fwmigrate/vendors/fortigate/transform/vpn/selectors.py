from __future__ import annotations

from ipaddress import ip_address, ip_network
from ...model.objects.address import FGAddress, FGAddressGroup
from ...model.vpn.ipsec import FGIPsecPhase2
from ...relationships.references import ReferenceIndex, ReferenceKind
from .models import VPNSelectorIssue, make_vpn_selector_issue

def _selector_range(
    phase2: FGIPsecPhase2,
    *,
    selector: str,
    references: ReferenceIndex,
    issues: list[VPNSelectorIssue],
    ipv6: bool = False,
    group_ranges: list[str],
    context=None,
) -> str | None:
    if selector == "source":
        addr_type = phase2.src_addr_type
        start = phase2.src_start_ip6 if ipv6 else phase2.src_start_ip
        end = phase2.src_end_ip6 if ipv6 else phase2.src_end_ip
        subnet = phase2.src_subnet6 if ipv6 else phase2.src_subnet
        name = phase2.src_name6 if ipv6 else phase2.src_name

    elif selector == "destination":
        addr_type = phase2.dst_addr_type
        start = phase2.dst_start_ip6 if ipv6 else phase2.dst_start_ip
        end = phase2.dst_end_ip6 if ipv6 else phase2.dst_end_ip
        subnet = phase2.dst_subnet6 if ipv6 else phase2.dst_subnet
        name = phase2.dst_name6 if ipv6 else phase2.dst_name

    else:
        raise ValueError(
            f"Unknown selector: {selector}"
        )

    addr_type = (addr_type or "").strip().lower()
    selector_types = {
        "subnet", "range", "ip", "name",
        "subnet6", "range6", "ip6", "name6",
    }
    family_types = {"subnet6", "range6", "ip6", "name6"} if ipv6 else {
        "subnet", "range", "ip", "name",
    }
    if addr_type in selector_types and addr_type not in family_types:
        return None

    if addr_type in family_types:
        prefix = "src" if selector == "source" else "dst"
        suffix = "6" if ipv6 else ""
        fields = {
            f"{prefix}_subnet{suffix}": {"subnet", "subnet6"},
            f"{prefix}_start_ip{suffix}": {"range", "range6", "ip", "ip6"},
            f"{prefix}_end_ip{suffix}": {"range", "range6"},
            f"{prefix}_name{suffix}": {"name", "name6"},
        }
        selected = {
            field_name for field_name, types in fields.items()
            if addr_type in types
        }
        inactive = [
            field_name for field_name in fields
            if field_name not in selected and getattr(phase2, field_name) is not None
        ]
        if inactive:
            issues.append(make_vpn_selector_issue(
                vdom=phase2.vdom,
                phase2=phase2.name,
                selector=selector,
                message=(
                    f"Inactive selector field(s) {', '.join(inactive)} were "
                    f"ignored because {addr_type!r} is selected."
                ),
                code="VPN_SELECTOR_FIELD_INACTIVE",
            ))

    # An explicit ip selector is one host, not an incomplete range.
    if addr_type == ("ip6" if ipv6 else "ip"):
        return f"{start}-{start}" if start else None

    # --------------------------------------------------------------
    # Explicit range
    # --------------------------------------------------------------

    if addr_type == ("range6" if ipv6 else "range"):
        if not start and not end:
            return None
        if not start or not end:
            issues.append(
                make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=(
                        "Selector has only one "
                        "range endpoint."
                    ),
                    code="VPN_SELECTOR_RANGE_INCOMPLETE",
                )
            )
            return None

        return (
            f"{start}-{end}"
        )

    if addr_type not in {"subnet", "name", "range", "ip", "subnet6", "name6", "range6", "ip6"} and (start or end):
        if not start or not end:
            issues.append(
                make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=(
                        "Selector has only one "
                        "range endpoint."
                    ),
                    code="VPN_SELECTOR_RANGE_INCOMPLETE",
                )
            )
            return None

        return f"{start}-{end}"

    # --------------------------------------------------------------
    # Subnet → first-last address
    # --------------------------------------------------------------

    subnet_type = "subnet6" if ipv6 else "subnet"
    if addr_type == subnet_type or (addr_type not in selector_types and subnet):
        if not subnet and addr_type == subnet_type:
            return None

        value = _subnet_to_range(
            subnet
        )

        if value is None:
            issues.append(
                make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=(
                        "Unable to convert subnet "
                        f"{subnet!r} to an IP range."
                    ),
                    code="VPN_SELECTOR_SUBNET_INVALID",
                )
            )

        return value

    # --------------------------------------------------------------
    # Named address object
    # --------------------------------------------------------------

    if addr_type == ("name6" if ipv6 else "name"):
        if not name:
            return None

    if name:
        resolution = references.resolve_any(
            vdom=phase2.vdom,
            name=name,
            kinds=(
                (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)
                if ipv6
                else (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)
            ),
        )

        if resolution is not None and isinstance(resolution.target, FGAddressGroup):
            ranges = _group_to_ranges(
                resolution.target, references=references, vdom=phase2.vdom, ipv6=ipv6,
                context=context,
            )
            if ranges is None:
                issues.append(make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=f"Address group {name!r} could not be fully resolved to numeric VPN selectors; check members, exclusions and nested references.",
                    code="VPN_SELECTOR_GROUP_UNRESOLVED",
                ))
                return None
            group_ranges.extend(ranges)
            return ranges[0] if len(ranges) == 1 else None

        if (
            resolution is None
            or not isinstance(
                resolution.target,
                FGAddress,
            )
        ):
            issues.append(
                make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=(
                        "Selector address object "
                        f"{name!r} cannot be resolved "
                        "to one numeric address."
                    ),
                    code="VPN_SELECTOR_ADDRESS_UNRESOLVED",
                )
            )
            return None

        value = _address_to_range(
            resolution.target
        )

        if value is None:
            issues.append(
                make_vpn_selector_issue(
                    vdom=phase2.vdom,
                    phase2=phase2.name,
                    selector=selector,
                    message=(
                        "Address object "
                        f"{name!r} is not convertible "
                        "to one numeric IP range."
                    ),
                    code="VPN_SELECTOR_ADDRESS_UNCONVERTIBLE",
                )
            )

        return value

    # No explicit selector data.
    #
    # Do not inject a FortiOS default here.
    return None

def _group_to_ranges(
    group: FGAddressGroup, *, references: ReferenceIndex, vdom: str,
    ipv6: bool, active: frozenset[str] = frozenset(), context=None,
) -> tuple[str, ...] | None:
    if context is not None and not active:
        key = (id(group), vdom, ipv6)
        cache = context.vpn_group_ranges
        if key not in cache:
            if len(cache) >= 64:
                cache.pop(next(iter(cache)))
            cache[key] = _group_to_ranges(group, references=references, vdom=vdom, ipv6=ipv6)
        return cache[key]
    # Never publish a partial union as the complete selector. Exclusions
    # need set subtraction and must not be ignored.
    if group.name in active or not group.members or (group.exclude or "").lower() == "enable":
        return None
    active = active | {group.name}
    kinds = (
        (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)
        if ipv6 else (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)
    )
    ranges: list[str] = []
    for name in group.members:
        resolution = references.resolve_any(vdom=vdom, name=name, kinds=kinds)
        target = resolution.target if resolution is not None else None
        if isinstance(target, FGAddressGroup):
            nested = _group_to_ranges(target, references=references, vdom=vdom, ipv6=ipv6, active=active)
            if not nested:
                return None
            ranges.extend(nested)
        elif isinstance(target, FGAddress):
            value = _address_to_range(target)
            if not value:
                return None
            try:
                first, last = (ip_address(part) for part in value.split("-", 1))
            except ValueError:
                return None
            if first.version != (6 if ipv6 else 4) or first.version != last.version or int(first) > int(last):
                return None
            ranges.append(value)
        else:
            return None
    return tuple(dict.fromkeys(ranges))

def _address_to_range(
    address: FGAddress,
) -> str | None:
    if (
        address.start_ip
        and address.end_ip
    ):
        return (
            f"{address.start_ip}-"
            f"{address.end_ip}"
        )

    if address.subnet:
        return _subnet_to_range(
            address.subnet
        )

    if address.ip6:
        return _subnet_to_range(address.ip6)

    return None

def _subnet_to_range(
    value: str,
) -> str | None:
    raw = value.strip()

    if not raw:
        return None

    parts = raw.split()

    try:
        if len(parts) == 2:
            network = ip_network(
                f"{parts[0]}/{parts[1]}",
                strict=False,
            )

        elif len(parts) == 1:
            network = ip_network(
                parts[0],
                strict=False,
            )

        else:
            return None

    except ValueError:
        return None

    return (
        f"{network.network_address}-"
        f"{network.broadcast_address}"
    )
