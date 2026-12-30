"""Deterministic FortiGate address mappings for Palo Alto."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from typing import Any
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import re

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_vip_groups,
    ipv4_vips,
)
from fwmigrate.conversion.fortigate_to_palo_alto.models import (
    MigrationIssue,
    MigrationSourceRef,
    PANMigrationStatus,
    PlannedAddress,
    PlannedAddressGroup,
)
from .vips import vip_translation
from ..target.name_validation import object_description_issue
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value
from fwmigrate.vendors.fortigate.relationships.address_bindings import association_verified


def explicit_all_vdoms(source):
    return {item.vdom or "root"
            for family in ("addresses", "address_groups", "vips", "vip_groups")
            for item in collection_at(source, (COLLECTION_DOMAINS[family], family)) if item.name == "all"
            and getattr(item, 'address_family', 'ipv4') == 'ipv4'}


def address_references(source, vdom, names, *, explicit_all=None):
    """Map only the IPv4 built-in all; explicit objects keep their identity."""
    names = tuple(names)
    if "all" not in names:
        return names
    has_explicit_all = ((vdom or "root") in explicit_all if explicit_all is not None else
                        any(item.name == "all" and (item.vdom or "root") == (vdom or "root")
                            for family in ("addresses", "address_groups", "vips", "vip_groups")
                            for item in collection_at(source, (COLLECTION_DOMAINS[family], family))
                            if getattr(item, 'address_family', 'ipv4') == 'ipv4'))
    return tuple("0.0.0.0/0" if name == "all" and not has_explicit_all else name for name in names)


def vip_group_addresses(source, vdom, names):
    """Flatten only complete, unambiguous flat VIP groups in policy destinations."""
    result, warnings = [], []
    for name in names:
        groups = [group for group in ipv4_vip_groups(source) if (group.vdom or 'root') == (vdom or 'root') and group.name == name]
        if not groups:
            result.append(name)
            continue
        group = groups[0]
        members = [vip for member in group.members for vip in ipv4_vips(source) if (vip.vdom or 'root') == (vdom or 'root') and vip.name == member]
        conflicting = any(item.name in {name, *group.members} and (item.vdom or 'root') == (vdom or 'root')
            for family in ('addresses', 'address_groups') for item in collection_at(source, (COLLECTION_DOMAINS[family], family)))
        if (len(groups) != 1 or not group.members or len(group.members) > 256 or conflicting
                or len(members) != len(group.members) or set(group.raw_extra) - {'color'}
                or any(sum(vip.name == member for vip in members) != 1 for member in group.members)
                or any(group.interface not in {None, 'any', vip.extintf} for vip in members)):
            warnings.append(f'VIP group {name!r} has incomplete, ambiguous or unsupported membership/settings')
            result.append(name)
        else:
            result.extend(group.members)
    return tuple(dict.fromkeys(result)), tuple(warnings)


def plan_addresses(source: Any, options: Any, derived=None, *, include_vips=True) -> tuple[tuple[PlannedAddress, ...], tuple[PlannedAddressGroup, ...], tuple[MigrationIssue, ...]]:
    addresses = []
    groups = []
    issues = []
    for address in source.objects.addresses:
        item, issue = _plan_address(address, options, derived, source)
        addresses.append(item)
        if issue:
            issues.append(issue)
    for group in source.objects.address_groups:
        item, issue = _plan_group(group, options)
        groups.append(item)
        if issue:
            issues.append(issue)
    for vip in (ipv4_vips(source) if include_vips else ()):
        ext, _, warnings = vip_translation(vip, derived)
        status, scope_warnings, issue = _scope(vip, options)
        warnings = [*scope_warnings, *warnings]
        if description_issue := object_description_issue(vip.comment):
            warnings.append(description_issue)
        if warnings:
            status = PANMigrationStatus.MANUAL_REVIEW
        addresses.append(PlannedAddress(
            source_vdom=vip.vdom, source_kind="vip", source_object_type="address", source_name=vip.name,
            target_vsys=_target_vsys(vip, options), target_name=vip.name, status=status,
            warnings=tuple(warnings), address_type="ip-netmask", value=f"{ext}/32" if ext else None,
            description=vip.comment))
        if issue:
            issues.append(issue)
    return tuple(addresses), tuple(groups), tuple(issues)


def _scope(source: Any, options: Any) -> tuple[PANMigrationStatus, tuple[str, ...], MigrationIssue | None]:
    vdom = getattr(source, "vdom", "root")
    mapping = getattr(options, "vdoms", {}).get(vdom)
    if mapping is not None and getattr(mapping, "vsys", None):
        return PANMigrationStatus.SUPPORTED, (), None
    warning = f"missing Palo Alto vsys mapping for VDOM {vdom!r}"
    ref = MigrationSourceRef(vdom, "address", getattr(source, "name", None))
    return (
        PANMigrationStatus.MANUAL_REVIEW,
        (warning,),
        MigrationIssue("missing_vsys_mapping", warning, source=ref),
    )


def _target_vsys(source: Any, options: Any) -> str | None:
    mapping = getattr(options, "vdoms", {}).get(getattr(source, "vdom", "root"))
    return getattr(mapping, "vsys", None)


def normalize_address_subnet(value: str | None) -> str | None:
    """Canonicalize an explicit IPv4 address/mask match, not a route or interface.

    FortiOS subnet matching uses the network bits. Reject non-contiguous masks,
    hostmasks, malformed inputs and missing values rather than guessing.
    """
    if not isinstance(value, str):
        return None
    parts = value.split()
    if len(parts) == 1 and parts[0].count("/") == 1:
        host, mask = parts[0].split("/")
    elif len(parts) == 2:
        host, mask = parts
    else:
        return None
    try:
        IPv4Address(host)
        if "." in mask:
            bits = int(IPv4Address(mask))
            inverse = bits ^ 0xFFFFFFFF
            if inverse & (inverse + 1):
                return None
            prefix = bits.bit_count()
        elif re.fullmatch(r"(?:[0-9]|[12][0-9]|3[012])", mask):
            prefix = int(mask)
        else:
            return None
        return str(IPv4Network(f"{host}/{prefix}", strict=False))
    except ValueError:
        return None


def _plan_address(source: Any, options: Any, derived=None, config=None):
    status, warnings, issue = _scope(source, options)
    value = None
    address_type = None
    source_interface = None
    representations = {
        "ipmask": bool(getattr(source, "subnet", None)),
        "iprange": bool(getattr(source, "start_ip", None) or getattr(source, "end_ip", None)),
        "fqdn": bool(getattr(source, "fqdn", None)),
        "wildcard": bool(getattr(source, "wildcard", None)),
        "wildcard-fqdn": bool(getattr(source, "wildcard_fqdn", None)),
    }
    selected = getattr(source, "type", None)
    subnet = source.subnet
    if getattr(source, 'address_family', 'ipv4') == 'ipv4':
        if selected is None:
            selected = effective_value(derived, source.vdom, 'address', source.name, 'type')
        if subnet is None:
            subnet = effective_value(derived, source.vdom, 'address', source.name, 'subnet')
        representations['ipmask'] = bool(subnet)
        if (
            getattr(source, "name", None) == "all"
            and selected in {None, "ipmask"}
            and not any(representations.values())
        ):
            selected = "ipmask"
            subnet = "0.0.0.0 0.0.0.0"
            representations["ipmask"] = True
    if selected is None:
        candidates = [kind for kind, present in representations.items() if present]
        selected = candidates[0] if len(candidates) == 1 else None
    if selected == "ipmask" and representations["ipmask"]:
        value = normalize_address_subnet(subnet)
        if value:
            address_type = "ip-netmask"
            try:
                IPv4Network('/'.join(subnet.split()), strict=True)
            except ValueError:
                warnings = (*warnings, f'Source subnet {subnet!r} normalized to equivalent network {value}')
        else:
            status = PANMigrationStatus.UNSUPPORTED
            warnings = (*warnings, "address subnet is not a valid explicit IPv4 subnet")
    elif selected == "iprange" and getattr(source, "start_ip", None) and getattr(source, "end_ip", None):
        address_type, value = "ip-range", f"{source.start_ip}-{source.end_ip}"
    elif selected == "fqdn" and representations["fqdn"]:
        address_type, value = "fqdn", source.fqdn
        if '*' in value:
            status = PANMigrationStatus.UNSUPPORTED
            warnings = (*warnings, 'Wildcard DNS matching is not a PAN-OS FQDN address; review URL category, EDL or verified explicit hostnames according to policy use')
        elif len(value) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in value.removesuffix('.').split('.')):
            status = PANMigrationStatus.UNSUPPORTED
            warnings = (*warnings, 'FQDN has an invalid DNS hostname representation')
    elif selected == "wildcard" and representations["wildcard"]:
        converted = _fortigate_wildcard_to_pan(source.wildcard)
        if converted:
            address_type, value = "ip-wildcard", converted
        else:
            status = PANMigrationStatus.UNSUPPORTED
            warnings = (*warnings, "address wildcard is not a valid explicit IPv4 wildcard mask")
    elif selected == "wildcard-fqdn":
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, "Wildcard DNS matching requires manual target semantics; evaluate URL category, EDL or verified explicit hostnames according to policy use")
    elif selected == 'interface-subnet':
        typed_interface = getattr(source, 'interface', None)
        raw_interface = source.raw_extra.get('interface')
        name = typed_interface or raw_interface
        if not isinstance(name, str) or (typed_interface is not None and raw_interface is not None and typed_interface != raw_interface):
            name = None
        interfaces = [item for item in config.network.interfaces
                      if name and item.name == name and (item.vdom or 'root') == (source.vdom or 'root')]
        mapping = options.interfaces.get(source.vdom or 'root', {}).get(name)
        if (len(interfaces) == 1 and interfaces[0].mode in {None, 'static'}
                and mapping and mapping.target_interface):
            try:
                parts = (interfaces[0].ip or '').split()
                if not (len(parts) == 2 or len(parts) == 1 and '/' in parts[0]):
                    raise ValueError('Interface prefix is not explicit')
                value = str(IPv4Interface('/'.join(parts)).network)
                address_type, source_interface = 'ip-netmask', mapping.target_interface
            except ValueError:
                pass
        if value is None:
            status = PANMigrationStatus.UNSUPPORTED
            warnings = (*warnings, 'Interface-subnet address requires a unique static IPv4 interface and approved target mapping')
    else:
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, f"Address type {selected!r} is missing, ambiguous or unsupported; Fortinet EMS/Fabric/dynamic/system objects require target-specific identity or address evidence")
    unknown = set(getattr(source, "raw_extra", {})) - {"uuid", "color"}
    if selected == 'interface-subnet':
        unknown.discard('interface')
    association = getattr(source, 'associated_interface', None)
    association_safe = association in {None, 'any'} or association_verified(source, config)
    if (unknown or not association_safe
            or getattr(source, "allow_routing", None) not in {None, "disable", "enable"}):
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, "address settings require manual target semantics"
                    + (": " + ", ".join(sorted(unknown)) if unknown else ""))
    elif association not in {None, 'any'} or source.allow_routing == 'enable':
        warnings = (*warnings, 'Source interface-selection/routing eligibility is retained; policy interfaces and routes are planned separately')
    if getattr(source, "address_family", None) == "ipv6" or getattr(source, "ip6", None) is not None:
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, "IPv6 address semantics require manual design")
    if getattr(source, "tagging", ()):
        warnings = (*warnings, "Source address tagging is preserved as source-only evidence")
    if description_issue := object_description_issue(getattr(source, "comment", None)):
        status = PANMigrationStatus.MANUAL_REVIEW
        warnings = (*warnings, description_issue)
    return (
        PlannedAddress(
            source_vdom=getattr(source, "vdom", None),
            source_kind="address6" if getattr(source, 'address_family', 'ipv4') == 'ipv6' else "address",
            source_object_type="address",
            source_name=getattr(source, "name", None),
            target_vsys=_target_vsys(source, options), target_name=getattr(source, "name", None),
            status=status,
            warnings=warnings,
            address_type=address_type,
            value=value,
            source_interface=source_interface,
            description=getattr(source, "comment", None),
        ),
        issue,
    )


def _fortigate_wildcard_to_pan(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    parts = value.split()
    if len(parts) == 2:
        raw_ip, raw_mask = parts
    elif len(parts) == 1 and parts[0].count("/") == 1:
        raw_ip, raw_mask = parts[0].split("/")
    else:
        return None
    try:
        ip_addr = IPv4Address(raw_ip)
        mask_addr = IPv4Address(raw_mask)
    except ValueError:
        return None
    inverted = IPv4Address(int(mask_addr) ^ 0xFFFFFFFF)
    return f"{ip_addr}/{inverted}"


def _plan_group(source: Any, options: Any):
    status, warnings, issue = _scope(source, options)
    unknown = set(getattr(source, "raw_extra", {})) - {"uuid", "color"}
    if (getattr(source, "type", None) not in {None, "default", "folder"} or unknown
            or getattr(source, "category", None) not in {None, "default"}
            or getattr(source, "allow_routing", None) not in {None, "disable", "enable"}):
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, f"Address-group settings require manual target semantics: type={source.type!r}, category={source.category!r}, allow-routing={source.allow_routing!r}"
                    + (f"; unclassified fields: {', '.join(sorted(unknown))}" if unknown else ""))
    else:
        if source.type == 'folder':
            warnings = (*warnings, 'Static member match retained; FortiOS folder membership-management constraint is source-only')
        if source.allow_routing == 'enable':
            warnings = (*warnings, 'Route eligibility is source-only; static route consumers are validated separately')
    if getattr(source, "address_family", None) == "ipv6":
        status = PANMigrationStatus.UNSUPPORTED
        warnings = (*warnings, "IPv6 address-group semantics require manual design")
    exclude = getattr(source, "exclude", None)
    exclude_value = str(exclude).strip().lower() if exclude is not None else None
    excluded_members = getattr(source, "exclude_members", None)
    active_exclusion = exclude_value in {"enable", "enabled", "yes", "true", "1"}
    ambiguous_exclusion = (exclude is not None and exclude_value not in {
        "enable", "enabled", "yes", "true", "1", "disable", "disabled", "no", "false", "0"
    }) or (exclude is None and bool(excluded_members))
    if active_exclusion or ambiguous_exclusion or bool(excluded_members) and exclude_value not in {"disable", "disabled", "no", "false", "0"}:
        status = PANMigrationStatus.MANUAL_REVIEW
        warnings = (*warnings, "address-group exclusions are not represented by a static PAN group")
    if source.members is None:
        status = PANMigrationStatus.MANUAL_REVIEW
        warnings = (*warnings, "address-group membership is not explicit in the source")
    if getattr(source, "tagging", ()):
        warnings = (*warnings, "Source address-group tagging is preserved as source-only evidence")
    if description_issue := object_description_issue(getattr(source, "comment", None)):
        status = PANMigrationStatus.MANUAL_REVIEW
        warnings = (*warnings, description_issue)
    return (
        PlannedAddressGroup(
            source_vdom=getattr(source, "vdom", None),
            source_kind="address_group6" if getattr(source, 'address_family', 'ipv4') == 'ipv6' else "address_group",
            source_object_type="address_group",
            source_name=getattr(source, "name", None),
            target_vsys=_target_vsys(source, options), target_name=getattr(source, "name", None),
            status=status,
            warnings=warnings,
            members=tuple(source.members or ()),
            description=getattr(source, "comment", None),
        ),
        issue,
    )
