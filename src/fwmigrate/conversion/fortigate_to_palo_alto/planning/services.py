"""FortiGate service planning for Palo Alto."""


from typing import Any
from dataclasses import replace

from fwmigrate.vendors.fortigate.model.address_families import ipv4_vips
from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus, PlannedService, PlannedServiceGroup
from fwmigrate.vendors.fortigate.fortios.predefined_services import FORTIOS_PREDEFINED_TCP_UDP_SPECS
from .vips import vip_port_translation, vip_service_name
from .service_splitting import split_service_definitions
from ..target.name_validation import object_description_issue
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value


PAN_BUILTIN_SERVICES = frozenset({"any", "service-https"})


def _source_service_warnings(originals):
    if len(originals) != 1:
        return ("service source is missing or ambiguous",)
    original = originals[0]
    settings = set(original.raw_extra) - {"uuid", "color"}
    if original.proxy not in {None, "disable"}:
        settings.add("proxy")
    if getattr(original, "session_ttl", None) is not None:
        settings.add("session-ttl")
    warnings = tuple(f"service setting {name!r} requires manual target semantics" for name in sorted(settings))
    if issue := object_description_issue(getattr(original, 'comment', None)):
        warnings += (issue,)
    return warnings


def verified_native_all_scopes(source, derived=None, options=None):
    """Only an unambiguous, unmodified IP/0 ALL definition is target any.

    Group membership remains a separate concern: PAN service groups cannot
    contain the native any matcher. Never classify solely from the name.
    """
    by_scope = {}
    for original in source.objects.services:
        if original.name == 'ALL':
            by_scope.setdefault(original.vdom or 'root', []).append(original)
    group_scopes = {group.vdom or 'root' for group in source.objects.service_groups if group.name == 'ALL'}
    scopes = set()
    for scope, originals in by_scope.items():
        if len(originals) != 1 or scope in group_scopes or _source_service_warnings(originals):
            continue
        item = originals[0]
        number = item.protocol_number if item.protocol_number is not None else effective_value(derived, item, 'protocol_number')
        names = getattr(options, 'service_names', {}).get(scope, {})
        if (item.protocol == 'IP' and number == 0
                and not any(getattr(item, field, None) is not None for field in
                            ('tcp_portrange', 'udp_portrange', 'sctp_portrange', 'icmptype', 'icmpcode'))
                and 'ALL' not in names and 'any' not in names):
            scopes.add(scope)
    return scopes


def _service_protocol_review(item):
    if item.protocol == 'ip':
        return (f'IP protocol {item.protocol_number!r} requires a verified PAN-OS application match; '
                'never replace a specific protocol with any service.')
    if item.protocol in {'icmp', 'icmp6'}:
        return (f'{item.protocol.upper()} type={item.icmp_type!r}, code={item.icmp_code!r} requires '
                'application matching with the original IP family and ICMP constraints preserved.')
    return f'Unsupported service protocol or port: {item.protocol}'


def service_target(name, explicit_names, names=None):
    target = name if name in explicit_names else {"ALL": "any", "HTTPS": "service-https"}.get(name, name)
    return (names or {}).get(target, target)


def plan_services(derived: Any, options: Any = None, source: Any = None):
    result = getattr(derived, "services", None)
    if result is None:
        return (), ()
    services = []
    normalized_services, normalized_groups = split_service_definitions(result)
    native_all = verified_native_all_scopes(source, derived, options)
    source_services = {}
    for original in source.objects.services:
        source_services.setdefault((original.vdom or "root", original.name), []).append(original)
    source_groups = {}
    for original in source.objects.service_groups:
        source_groups.setdefault((original.vdom or "root", original.name), []).append(original)
    incomplete = {}
    for issue in result.issues:
        if issue.code == "SERVICE_PORT_MALFORMED":
            incomplete.setdefault((issue.vdom or "root", issue.service), []).append(issue.message)
    for item in normalized_services:
        supported = item.protocol in {"tcp", "udp"} and item.port is not None
        warnings = () if supported else (_service_protocol_review(item),)
        if item.name == "ALL" and (item.vdom or "root") in native_all:
            warnings = ("Verified native all-traffic match: direct singleton policy/NAT consumers can use PAN-OS any; no standalone service object is emitted. Service-group consumers require separate review.",)
        source_name = item.source_name or item.name
        extra = _source_service_warnings(source_services.get((item.vdom or "root", source_name), ()))
        extra += tuple(incomplete.get((item.vdom or "root", source_name), ()))
        warnings += extra
        supported = supported and not extra
        services.append(PlannedService(
            source_vdom=item.vdom, source_kind="service", source_object_type="service",
            source_name=item.name,
            target_vsys=getattr(getattr(options, "vdoms", {}).get(item.vdom), "vsys", None) if options else getattr(item, "vsys", None), target_name=getattr(options, "service_names", {}).get(item.vdom, {}).get(item.name, item.name),
            status=PANMigrationStatus.SUPPORTED if supported else PANMigrationStatus.UNSUPPORTED,
            warnings=warnings, protocol=item.protocol, destination_port=item.port,
            source_port=item.source_port,
            description=item.comment,
        ))
    explicit_names = {(item.vdom, item.name) for item in (*normalized_services, *normalized_groups)}
    references = {(policy.vdom, name) for policy in source.firewall.firewall_policies for name in policy.service or ()}
    references.update((group.vdom, name) for group in normalized_groups for name in group.members or ())
    for vdom, name in sorted(references):
        if (vdom, name) in explicit_names or name not in FORTIOS_PREDEFINED_TCP_UDP_SPECS:
            continue
        vsys = getattr(getattr(options, "vdoms", {}).get(vdom), "vsys", None) if options else None
        entries = FORTIOS_PREDEFINED_TCP_UDP_SPECS[name]
        name_map = getattr(options, "service_names", {}).get(vdom, {})
        if len(entries) == 1:
            protocol, port = entries[0]
            services.append(PlannedService(source_vdom=vdom, source_kind="predefined_service",
                source_object_type="service", source_name=name, target_vsys=vsys,
                target_name=name_map.get(name, name),
                status=PANMigrationStatus.SUPPORTED, protocol=protocol, destination_port=port))
        else:
            for protocol, port in entries:
                target = f"FG-{name}-{protocol.upper()}"
                services.append(PlannedService(source_vdom=vdom, source_kind="predefined_service",
                    source_object_type="service", source_name=target, target_vsys=vsys,
                    target_name=name_map.get(target, target),
                    status=PANMigrationStatus.SUPPORTED if (vdom, target) not in explicit_names else PANMigrationStatus.MANUAL_REVIEW,
                    warnings=() if (vdom, target) not in explicit_names else (f"generated {name} service name conflicts with source",),
                    protocol=protocol, destination_port=port))
    groups = tuple(PlannedServiceGroup(
        source_vdom=item.vdom, source_kind="service_group", source_object_type="service_group",
        source_name=item.name,
        status=PANMigrationStatus.MANUAL_REVIEW if item.members is None or any(
            name in {"PING", "ALL"} and (item.vdom, name) not in explicit_names for name in item.members or ()
        ) else PANMigrationStatus.SUPPORTED,
        warnings=("service-group membership is not explicit in the source",) if item.members is None else
            ("service group contains a built-in that cannot be represented as a PAN service member",) if any(
                name in {"PING", "ALL"} and (item.vdom, name) not in explicit_names for name in item.members or ()
            ) else (),
        target_vsys=getattr(getattr(options, "vdoms", {}).get(item.vdom), "vsys", None) if options else getattr(item, "vsys", None), target_name=item.name,
        members=tuple(service_target(name, {n for v, n in explicit_names if v == item.vdom}, getattr(options, "service_names", {}).get(item.vdom, {})) for name in item.members or ()),
    ) for item in normalized_groups)
    checked_groups = []
    for group, normalized in zip(groups, normalized_groups):
        notes = ()
        if normalized.generated:
            extra = _source_service_warnings(source_services.get((group.source_vdom or "root", group.source_name), ()))
            extra += tuple(incomplete.get((group.source_vdom or "root", group.source_name), ()))
        else:
            extra = _source_service_warnings(source_groups.get((group.source_vdom or "root", group.source_name), ()))
            originals = source_groups.get((group.source_vdom or "root", group.source_name), ())
            if len(originals) == 1 and originals[0].comment is not None:
                notes = ('Source service-group comment is preserved as source-only evidence; PAN-OS service groups have no description field',)
        if extra or notes:
            checked_groups.append(replace(
                group,
                status=PANMigrationStatus.UNSUPPORTED if extra else group.status,
                warnings=tuple(dict.fromkeys((*group.warnings, *extra, *notes))),
            ))
        else:
            checked_groups.append(group)
    groups = tuple(checked_groups)
    for vdom, name in sorted(references):
        entries = FORTIOS_PREDEFINED_TCP_UDP_SPECS.get(name)
        if entries and len(entries) > 1 and (vdom, name) not in explicit_names:
            child_names = tuple(f"FG-{name}-{protocol.upper()}" for protocol, _ in entries)
            groups += (PlannedServiceGroup(source_vdom=vdom, source_kind="predefined_service",
                source_object_type="service_group", source_name=name,
                target_vsys=getattr(getattr(options, "vdoms", {}).get(vdom), "vsys", None) if options else None,
                target_name=name, status=PANMigrationStatus.SUPPORTED,
                members=tuple(getattr(options, "service_names", {}).get(vdom, {}).get(n, n) for n in child_names)),)
    for vip in ipv4_vips(source):
        ports = vip_port_translation(vip, derived)
        if ports is None:
            continue
        vdom = vip.vdom or 'root'
        name = vip_service_name(vip, derived)
        collision = (vdom, name) in explicit_names or any(item.source_vdom == vdom and item.source_name == name for item in services)
        services.append(PlannedService(source_vdom=vdom, source_kind='vip_service', source_object_type='service',
            source_name=name, target_name=getattr(options, 'service_names', {}).get(vdom, {}).get(name, name),
            target_vsys=getattr(getattr(options, 'vdoms', {}).get(vdom), 'vsys', None), protocol=ports[0], destination_port=ports[1],
            status=PANMigrationStatus.MANUAL_REVIEW if collision else PANMigrationStatus.SUPPORTED,
            warnings=('Generated VIP service conflicts with an existing source service',) if collision else ()))
    return tuple(services), groups
