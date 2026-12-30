"""Dependency and field validation for FortiGate to PAN-OS plans."""

from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_network
import re

from .models import MigrationIssue, MigrationSourceRef, PANMigrationPlan, PANMigrationStatus
from .plan_dependencies import (item_key, policy_order_predecessors, policy_fragment_groups, target_identity,
                                central_nat_groups, central_nat_policy_dependencies, route_fragment_groups)
from .planning.services import PAN_BUILTIN_SERVICES
from .planning.schedules import WEEKDAYS, valid_time_range
from .target.name_validation import object_description_issue, zone_name_issue
from .target.profile import VPN_CIPHERS, VPN_ESP_CIPHERS, VPN_ESP_AEAD_CIPHERS, VPN_HASHES, VPN_IKE_GROUPS, VPN_ESP_GROUPS, VPN_LEGACY_GROUPS, VPN_LEGACY_CIPHERS, vpn_lifetime_unit
from fwmigrate.vendors.palo_alto.validation.common.constraints import validate_ip_wildcard, validate_non_recurring_range, validate_ports


ItemKey = tuple[str | None, str | None, str | None]


def validate_source_interfaces(source):
    """Report explicit malformed addresses without repairing vendor source state."""
    result = []
    for interface in source.network.interfaces:
        if not interface.ip:
            continue
        try:
            parts = interface.ip.split()
            if len(parts) not in {1, 2} or len(parts) == 1 and '/' not in parts[0]:
                raise ValueError('An explicit prefix or mask is required')
            IPv4Interface('/'.join(parts))
        except ValueError:
            result.append({'code': 'SOURCE_INTERFACE_IPV4_INVALID',
                'source_vdom': interface.vdom or 'root', 'source_kind': 'interface',
                'source_name': interface.name,
                'message': f'Correct the malformed primary IPv4 address for {interface.name} in the source configuration. Secondary addresses are not substitutes.'})
    return result


@dataclass(frozen=True, slots=True)
class MigrationValidationResult:
    issues: tuple[MigrationIssue, ...] = ()
    plan: PANMigrationPlan | None = None
    renderable_item_keys: frozenset[ItemKey] = frozenset()

    @property
    def counts(self):
        result = {status.value.lower(): 0 for status in PANMigrationStatus}
        for item in _items(self.plan):
            result[item.status.value.lower()] += 1
        return result

    @property
    def has_errors(self):
        return any(issue.status is PANMigrationStatus.UNSUPPORTED for issue in self.issues)


def validate_plan(plan: PANMigrationPlan, *, predecessors=None) -> MigrationValidationResult:
    """Return a non-mutating, transitive renderability assessment for a plan."""
    issues = [*plan.issues, *_validate_vpn_candidates(plan)]
    families = {
        "addresses": _index(plan.addresses),
        "address_groups": _index(plan.address_groups),
        "services": _index(plan.services),
        "service_groups": _index(plan.service_groups),
        "schedules": _index(plan.schedules),
        "interfaces": _index(plan.interfaces),
        "zones": _index(plan.zones),
        "nat_rules": _index(plan.nat_rules),
        "management_profiles": _index(plan.management_profiles),
    }
    errors: set[ItemKey] = set()
    seen: set[ItemKey] = set()
    issue_keys: set[tuple[ItemKey, str, str]] = set()

    def add(code: str, message: str, item) -> None:
        marker = (_key(item), code, message)
        if marker not in issue_keys:
            issues.append(_issue(code, message, item))
            issue_keys.add(marker)
        errors.add(_key(item))

    interface_assignments = {}
    address_assignments = {}
    for item in (*plan.addresses, *plan.address_groups):
        address_assignments.setdefault((item.target_vsys, item.target_name or item.source_name), []).append(item)
    for owners in address_assignments.values():
        if len(owners) > 1:
            for item in owners:
                add("duplicate_target_address_name", "address and address-group target names must be unique", item)
    service_assignments = {}
    for item in (*plan.services, *plan.service_groups):
        service_assignments.setdefault((item.target_vsys, item.target_name or item.source_name), []).append(item)
    for owners in service_assignments.values():
        if len(owners) > 1:
            for item in owners:
                add("duplicate_target_service_name", "service and service-group target names must be unique", item)
    for item in plan.interfaces:
        if item.target_name:
            interface_assignments.setdefault(item.target_name, []).append(item)
        for member in item.aggregate_members:
            interface_assignments.setdefault(member, []).append(item)
    for name, owners in interface_assignments.items():
        if len({(item.source_vdom, item.source_name) for item in owners}) > 1:
            for item in owners:
                add("TARGET_INTERFACE_ALREADY_ASSIGNED",
                    f"source {item.source_vdom} / {item.source_name} shares target interface {name!r} with "
                    + ", ".join(f"{owner.source_vdom} / {owner.source_name}" for owner in owners if owner is not item), item)

    for item in _items(plan):
        key = _key(item)
        if item.source_object_type in {"address", "address_group", "service", "service_group", "schedule", "security_rule", "nat_rule", "static_route"}:
            name = item.target_name or item.source_name
            if not isinstance(name, str) or not name.strip() or not re.fullmatch(r"[A-Za-z0-9_. -]{1,63}", name):
                add("invalid_target_object_name", "target object name must contain 1 to 63 letters, numbers, spaces, hyphens, periods or underscores", item)
        if item.source_object_type in {"address", "address_group", "service", "security_rule"}:
            if issue := object_description_issue(getattr(item, "description", None)):
                add("invalid_target_description", issue, item)
        if item.source_object_type == "zone":
            if issue := zone_name_issue(item.target_name or item.source_name):
                add("invalid_zone_name", issue, item)
        for warning in item.warnings:
            issues.append(MigrationIssue("planned_item_warning", warning, PANMigrationStatus.MANUAL_REVIEW, _ref(item)))
        if item.source_object_type == "security_rule" and item.status is PANMigrationStatus.UNSUPPORTED:
            add("unsupported_security_rule", "security rule source semantics require manual design", item)
        if item.source_object_type == 'security_rule' and item.profile_group and not re.fullmatch(r'[A-Za-z0-9_. -]{1,63}', item.profile_group):
            add('invalid_security_profile_group', 'Invalid target security profile group name', item)
        if item.source_object_type == 'security_rule':
            if not item.applications:
                add('missing_rule_applications', 'Security rule requires explicit application matching', item)
            from .target.profile import valid_target_identity
            if any(not valid_target_identity(name) for name in item.source_users):
                add('invalid_source_user', 'Source-user matching requires explicit target identities', item)
        if item.source_name and key in seen:
            add("duplicate_target_name", "duplicate target name", item)
        seen.add(key)

        # Scope is required independently of each family's value checks. Device
        # routes and management profiles are intentionally not VSYS-scoped.
        if item.source_object_type not in {"static_route", "management_profile", "ike_crypto_profile",
                                            "ipsec_crypto_profile"} and not item.target_vsys:
            add("missing_target_vsys", "missing target VSYS mapping", item)
        if item.source_object_type in {"ike_crypto_profile", "ipsec_crypto_profile"}:
            if not isinstance(item.target_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", item.target_name):
                add("invalid_vpn_profile_name", "VPN crypto profile requires a valid device-scoped name", item)
            hashes = (item.hash_algorithms if item.source_object_type == "ike_crypto_profile"
                      else item.authentication)
            is_esp = item.source_object_type == "ipsec_crypto_profile"
            ciphers = VPN_ESP_CIPHERS if is_esp else VPN_CIPHERS
            aead = bool(set(item.encryption) & VPN_ESP_AEAD_CIPHERS)
            valid_auth = (is_esp and set(item.encryption) <= VPN_ESP_AEAD_CIPHERS and hashes == ("none",)
                          if aead else bool(hashes) and all(value in VPN_HASHES for value in hashes))
            if (not item.encryption or any(value not in ciphers for value in item.encryption)
                    or not valid_auth
                    or len(set(item.encryption)) != len(item.encryption) or len(set(hashes)) != len(hashes)
                    or len(item.encryption) > 1 and len(hashes) > 1
                    or vpn_lifetime_unit(item.lifetime_seconds) is None):
                add("invalid_vpn_crypto_profile", "Invalid PAN-OS crypto algorithms or lifetime", item)
            if item.source_object_type == "ike_crypto_profile":
                if (not item.dh_groups or len(set(item.dh_groups)) != len(item.dh_groups)
                        or any(value not in VPN_IKE_GROUPS for value in item.dh_groups)
                        or item.ike_version not in {"1", "2"}):
                    add("invalid_ike_crypto_profile", "Invalid IKE version or DH group", item)
            elif item.dh_group not in VPN_ESP_GROUPS or item.lifesize_kb is not None:
                add("invalid_ipsec_crypto_profile", "Unsupported IPsec DH group or volume lifetime", item)
            groups = item.dh_groups if item.source_object_type == "ike_crypto_profile" else (item.dh_group,)
            if (set(groups) & VPN_LEGACY_GROUPS or set(item.encryption) & VPN_LEGACY_CIPHERS) and item.status is PANMigrationStatus.SUPPORTED:
                add("legacy_vpn_crypto_export_held", "Legacy VPN algorithms require explicit peer and security review", item)

        if item.source_object_type == 'management_profile':
            if (not re.fullmatch(r'[A-Za-z0-9_.-]{1,31}', item.target_name or '') or item.target_vsys is not None
                    or not item.protocols or set(item.protocols) - {'ping', 'https', 'ssh', 'snmp', 'http', 'telnet'}
                    or not 1 <= len(item.permitted_ips) <= 64):
                add('invalid_management_profile', 'Management profile requires supported protocols and reviewed permitted networks in device scope', item)
            for network in item.permitted_ips:
                try:
                    if not isinstance(network, str) or str(ip_network(network, strict=True)) != network:
                        raise ValueError('Invalid management network')
                except ValueError:
                    add('invalid_management_profile', 'Management permitted network is invalid', item)
        elif item.source_object_type == "interface":
            if item.management_profile and not re.fullmatch(r'[A-Za-z0-9_.-]{1,31}', item.management_profile):
                add('invalid_management_profile', 'Invalid target management profile name', item)
            if not item.target_name:
                add("missing_target_interface", "interface has no mapped target name", item)
            if item.interface_family not in {"ethernet", "loopback", "aggregate-ethernet"}:
                add("unsupported_interface_family", "interface has no supported target family", item)
            if item.interface_family == "aggregate-ethernet":
                if not re.fullmatch(r"ae(?:[1-9]|1[0-6])(?:\.[1-9][0-9]{0,3})?", item.target_name or ""):
                    add("invalid_aggregate_interface", "aggregate requires an ae1 through ae16 identifier and optional valid unit", item)
                if not item.parent and (not item.aggregate_members or item.lacp_mode not in {"static", "active", "passive"}):
                    add("missing_aggregate_settings", "aggregate requires explicit members and aggregation mode", item)
            if item.aggregate_members:
                if (item.interface_family != "aggregate-ethernet" or item.parent
                        or len(set(item.aggregate_members)) != len(item.aggregate_members)
                        or any(not re.fullmatch(r"ethernet[0-9]+/[0-9]+", name) for name in item.aggregate_members)):
                    add("invalid_aggregate_members", "aggregate physical members are invalid or duplicated", item)
            if item.interface_family == "loopback":
                if not re.fullmatch(r"loopback\.[1-9][0-9]{0,3}", item.target_name or "") or item.parent or item.tag is not None:
                    add("invalid_loopback_interface", "loopback requires an identifier from 1 to 9999 and no VLAN parent or tag", item)
            if not item.virtual_router:
                add("missing_virtual_router", "missing target virtual-router mapping", item)
            if item.parent and item.tag is None:
                add("missing_interface_tag", "subinterface is missing an explicit VLAN tag", item)
            if not item.parent and item.tag is not None:
                add("unexpected_interface_tag", "physical interface cannot carry a subinterface tag", item)
            try:
                for value in item.ipv4_addresses:
                    if not isinstance(value, str) or "/" not in value:
                        raise ValueError
                    address = IPv4Interface(value)
                    if item.interface_family == "loopback" and address.network.prefixlen != 32:
                        raise ValueError
            except (ValueError, TypeError):
                add("invalid_interface_address", "interface contains an invalid planned IPv4 address", item)
        elif item.source_object_type == "address":
            if not getattr(item, "address_type", None) or not getattr(item, "value", None):
                add("missing_address_value", "address has no supported explicit value", item)
            elif not _valid_address(item.address_type, item.value):
                add("invalid_address_value", "address has an invalid target representation or value", item)
        elif item.source_object_type == "service":
            if not getattr(item, "protocol", None) or not getattr(item, "destination_port", None):
                add("missing_service_value", "service has no supported protocol or destination port", item)
            elif item.protocol not in {"tcp", "udp"}:
                add("invalid_service_protocol", "service protocol must be TCP or UDP", item)
            for field in ("destination_port", "source_port"):
                value = getattr(item, field, None)
                try:
                    valid = isinstance(value, str) and validate_ports(value, minimum=0)
                except ValueError:
                    valid = False
                if value is not None and not valid:
                    add("invalid_service_port", f"service {field} is not a valid target port expression", item)
        elif item.source_object_type == "schedule":
            if item.schedule_type == 'recurring':
                valid = (item.weekly and not item.daily and not item.non_recurring
                         and all(day in WEEKDAYS and valid_time_range(start, end) for day, start, end in item.weekly))
            elif item.schedule_type == 'one-time':
                valid = (item.non_recurring and not item.weekly and not item.daily
                         and all(validate_non_recurring_range(f'{start}-{end}') and start < end
                                 for start, end in item.non_recurring))
            else:
                valid = False
            if not valid:
                add("missing_schedule_value", "schedule has no valid supported target entries", item)
        elif item.source_object_type == "dhcp_server":
            if not getattr(item, "interface", None):
                add("missing_dhcp_interface", "DHCP server has no mapped target interface", item)
            if getattr(item, "mode", None) not in {"enabled", "disabled"}:
                add("unsupported_dhcp_mode", "DHCP server has no supported explicit mode", item)
            lease_type = getattr(item, "lease_type", None)
            lease_timeout = getattr(item, "lease_timeout", None)
            if lease_type not in {None, "unlimited", "timeout"}:
                add("unsupported_dhcp_lease", "DHCP server has an unsupported lease type", item)
            if lease_type == "timeout" and (
                type(lease_timeout) is not int or not 1 <= lease_timeout <= 1_000_000
            ):
                add("invalid_dhcp_lease", "DHCP timeout is outside the PAN-OS supported range", item)
            if lease_type != "timeout" and lease_timeout is not None:
                add("invalid_dhcp_lease", "DHCP lease timeout is present without timeout mode", item)
            if item.gateway and not _valid_ipv4(item.gateway):
                add("invalid_dhcp_gateway", "DHCP gateway is not a valid IPv4 address", item)
            if item.subnet_mask and not _valid_netmask(item.subnet_mask):
                add("invalid_dhcp_netmask", "DHCP subnet mask is not a valid IPv4 netmask", item)
            for value in (item.dns_primary, item.dns_secondary):
                if value and not _valid_ipv4(value):
                    add("invalid_dhcp_dns", "DHCP DNS server is not a valid IPv4 address", item)
            if not item.ip_pools:
                add("missing_dhcp_pool", "DHCP server has no supported explicit IP pool", item)
            for pool in item.ip_pools:
                if not _valid_pool(pool):
                    add("invalid_dhcp_pool", f"DHCP pool {pool!r} is invalid", item)
        elif item.source_object_type == "static_route":
            if item.disabled:
                add("disabled_source_route", "Disabled source route must not be rendered as active", item)
            if item.admin_distance is not None and (
                type(item.admin_distance) is not int or not 10 <= item.admin_distance <= 240
            ):
                add("invalid_route_admin_distance", "route administrative distance is outside PAN-OS range 10-240", item)
            if not getattr(item, "virtual_router", None):
                add("missing_virtual_router", "missing target virtual-router mapping", item)
            if not getattr(item, "destination", None):
                add("missing_route_destination", "route has no explicit destination", item)
            if (getattr(item, "nexthop_type", None) not in {None, "ip-address", "discard"}
                    or not item.nexthop and item.nexthop_type != "discard"):
                add("unsupported_route_nexthop", "route has no supported nexthop", item)
            if getattr(item, "interface", None) is None and any("interface mapping" in warning for warning in item.warnings):
                add("missing_route_interface", "missing target interface mapping", item)
        elif item.source_object_type == "nat_rule":
            for value in item.translated_addresses:
                if not (_valid_ipv4(value) or _valid_pool(value)):
                    add("invalid_snat_address", "SNAT requires an explicit IPv4 host or ordered address range", item)
            if item.source_interface_address and not item.to_interface:
                add("missing_nat_interface", "interface-address NAT requires an explicit mapped interface", item)
            if not item.from_zones or not item.to_zones:
                add("missing_nat_zone", "NAT rule is missing a required from or to zone", item)
            if item.source_kind in {"source_nat", "central_snat"}:
                if not item.source_addresses or not item.destination_addresses:
                    add("missing_nat_address", "NAT rule is missing source or destination match", item)
                if not item.service:
                    add("missing_nat_service", "NAT rule has no explicit service match", item)
                if item.source_interface_address and not item.to_interface:
                    add("missing_nat_interface", "NAT rule has no mapped target interface", item)
                if item.source_kind == "central_snat" and item.no_source_translation:
                    if item.source_translation_type or item.source_interface_address or item.translated_addresses or item.destination_translated_address:
                        add("invalid_no_nat", "No-translation rule must not contain a translation", item)
                elif not item.source_translation_type or (
                    not item.source_interface_address and not item.translated_addresses
                ):
                    add("missing_snat_translation", "SNAT translation is missing", item)

    for groups in (plan.address_groups, plan.service_groups):
        by_identity = {(item.target_vsys, item.target_name or item.source_name): item for item in groups}
        graph = {identity: [(item.target_vsys, name) for name in item.members
                            if (item.target_vsys, name) in by_identity]
                 for identity, item in by_identity.items()}
        while True:
            try:
                TopologicalSorter(graph).prepare()
                break
            except CycleError as exc:
                for identity in exc.args[1]:
                    add("circular_group_reference", "group membership contains a circular dependency", by_identity[identity])
                    graph[identity] = ()

    # A base item is eligible only when its own status and required fields are valid.
    renderable = {
        _key(item) for item in _items(plan)
        if item.status is PANMigrationStatus.SUPPORTED and _key(item) not in errors
    }

    def find(families_to_search, name, vsys):
        for family in families_to_search:
            item = families[family].get((vsys, name))
            if item is not None:
                return item
        return None

    def require_reference(owner, name, accepted_families, *, code="missing_reference"):
        if name == "any" or "services" in accepted_families and name in PAN_BUILTIN_SERVICES:
            return
        dependency = find(accepted_families, name, owner.target_vsys)
        if dependency is None and accepted_families == ('zones',) and (owner.target_vsys, name) in plan.target_zone_references:
            return
        if dependency is None and "addresses" in accepted_families and _valid_ipv4_selector(name):
            return
        if dependency is None:
            add(code, f"reference {name!r} is not in the target VSYS", owner)
        elif _key(dependency) not in renderable:
            add("dependency_not_renderable", f"dependency {name!r} is not renderable", owner)

    # Resolve each dependency in the owner's target VSYS. Repeating this pass
    # propagates failures through arbitrarily nested groups and rules.
    if predecessors is None:
        predecessors = policy_order_predecessors(plan)
    fragment_groups = (*policy_fragment_groups(plan), *route_fragment_groups(plan))
    central_groups = tuple(central_nat_groups(plan).values())
    central_dependencies = central_nat_policy_dependencies(plan)
    changed = True
    while changed:
        changed = False
        for address in plan.addresses:
            if _key(address) not in renderable or not address.source_interface:
                continue
            interface = find(('interfaces',), address.source_interface, address.target_vsys)
            if interface is None or _key(interface) not in renderable:
                add('dependency_not_renderable', 'Interface-subnet address requires its renderable source interface', address)
                renderable.remove(_key(address))
                changed = True
            else:
                try:
                    matches = any(str(IPv4Interface(value).network) == address.value for value in interface.ipv4_addresses)
                except ValueError:
                    matches = False
                if not matches:
                    add('invalid_interface_subnet', 'Interface-subnet address differs from its planned interface prefix', address)
                    renderable.remove(_key(address))
                    changed = True
        for group, members, member_families in (
            *((group, group.members, ("addresses", "address_groups")) for group in plan.address_groups),
            *((group, group.members, ("services", "service_groups")) for group in plan.service_groups),
        ):
            if _key(group) not in renderable:
                continue
            before = _key(group) in renderable
            if not members:
                add("missing_group_member", "group has no members", group)
            for member in members:
                if "services" in member_families and member in PAN_BUILTIN_SERVICES:
                    continue
                dependency = find(member_families, member, group.target_vsys)
                if dependency is None:
                    add("missing_group_member", f"group member {member!r} is not planned in this target VSYS", group)
                elif _key(dependency) not in renderable:
                    add("dependency_not_renderable", f"group member {member!r} is not renderable", group)
            if before and _key(group) in errors:
                renderable.remove(_key(group))
                changed = True

        if plan.interfaces:
            for interface in plan.interfaces:
                if _key(interface) not in renderable or not interface.management_profile:
                    continue
                profile = find(('management_profiles',), interface.management_profile, None)
                if profile is not None and _key(profile) not in renderable:
                    add('dependency_not_renderable', 'Generated management profile is not renderable', interface)
                    renderable.remove(_key(interface))
                    changed = True
            for interface in plan.interfaces:
                if _key(interface) not in renderable or not interface.parent:
                    continue
                parent = find(("interfaces",), interface.parent, interface.target_vsys)
                if (parent is not None and _key(parent) not in renderable
                        or parent is None and interface.interface_family == "aggregate-ethernet"):
                    add("dependency_not_renderable", f"parent interface {interface.parent!r} is not renderable", interface)
                    renderable.remove(_key(interface))
                    changed = True
            for zone in plan.zones:
                if _key(zone) not in renderable:
                    continue
                before = _key(zone) in renderable
                if not zone.interfaces:
                    add("missing_zone_interface", "zone has no mapped target interfaces", zone)
                for name in zone.interfaces:
                    require_reference(zone, name, ("interfaces",), code="missing_interface")
                if before and _key(zone) in errors:
                    renderable.remove(_key(zone))
                    changed = True

        for route in plan.static_routes:
            if _key(route) not in renderable or not route.interface:
                continue
            before = _key(route) in renderable
            require_reference(route, route.interface, ("interfaces",), code="missing_interface")
            if before and _key(route) in errors:
                renderable.remove(_key(route))
                changed = True

        for server in plan.dhcp_servers:
            if _key(server) not in renderable:
                continue
            before = _key(server) in renderable
            require_reference(server, server.interface, ("interfaces",), code="missing_interface")
            if before and _key(server) in errors:
                renderable.remove(_key(server))
                changed = True

        for group in fragment_groups:
            if any(_key(fragment) not in renderable for fragment in group):
                for fragment in group:
                    if _key(fragment) in renderable:
                        add("route_fragment_not_renderable" if fragment.source_object_type == "static_route" else "policy_fragment_not_renderable",
                            "Another fragment of the original source route or policy is blocked", fragment)
                        renderable.remove(_key(fragment))
                        changed = True

        for group in central_groups:
            if any(_key(row) not in renderable for row in group):
                for row in group:
                    if _key(row) in renderable:
                        add("central_nat_group_blocked", "Another active Central SNAT rule is not renderable", row)
                        renderable.remove(_key(row))
                        changed = True

        for rule in plan.security_rules:
            if _key(rule) not in renderable:
                continue
            before = _key(rule) in renderable
            if any(_key(parent) not in renderable for parent in central_dependencies.get(item_key(rule), ())):
                add("central_nat_dependency_blocked", "Complete ordered Central SNAT table is not renderable", rule)
            for predecessor in predecessors.get(item_key(rule), ()):
                if _key(predecessor) not in renderable:
                    add("policy_predecessor_not_renderable",
                        f"Preceding active policy {predecessor.source_vdom} / {predecessor.source_name} "
                        f"(ID {predecessor.source_policy_id}) is not renderable", rule)
            for field, values, accepted in (
                ("from_zones", rule.from_zones, ("zones",)),
                ("to_zones", rule.to_zones, ("zones",)),
                ("sources", rule.sources, ("addresses", "address_groups")),
                ("destinations", rule.destinations, ("addresses", "address_groups")),
                ("services", rule.services, ("services", "service_groups")),
            ):
                if not values:
                    add("missing_rule_field", f"security rule missing {field}", rule)
                for value in values:
                    require_reference(rule, value, accepted)
            if rule.schedule:
                require_reference(rule, rule.schedule, ("schedules",), code="missing_schedule")
            for name in rule.destinations:
                address = find(("addresses",), name, rule.target_vsys)
                if address is not None and address.source_kind == "vip":
                    nat = next((item for item in plan.nat_rules if item.source_kind == 'vip' and item.source_name == address.source_name and item.target_vsys == rule.target_vsys and item.source_vdom == address.source_vdom), None)
                    if nat is None or nat.source_kind != "vip" or nat.source_vdom != address.source_vdom:
                        add("missing_vip_nat", "VIP security match has no corresponding scoped DNAT rule", rule)
                    elif _key(nat) not in renderable:
                        add("dependency_not_renderable", f"VIP DNAT {address.source_name!r} is not renderable", rule)
            if not rule.action:
                add("missing_action", "security rule has no action", rule)
            if before and _key(rule) in errors:
                renderable.remove(_key(rule))
                changed = True

        for rule in plan.nat_rules:
            if _key(rule) not in renderable:
                continue
            before = _key(rule) in renderable
            if any(_key(parent) not in renderable for parent in central_dependencies.get(item_key(rule), ())):
                add("central_nat_dependency_blocked", "Complete ordered Central SNAT table is not renderable", rule)
            if rule.translation_interface and plan.interfaces:
                require_reference(rule, rule.translation_interface, ('interfaces',), code='missing_interface')
            if rule.source_kind in {"source_nat", "central_snat", "vip"}:
                for field, values in (("from_zones", rule.from_zones), ("to_zones", rule.to_zones)):
                    if not values:
                        add("missing_nat_zone", f"NAT rule missing {field}", rule)
                    for value in values:
                        require_reference(rule, value, ("zones",))
            if rule.source_kind in {"source_nat", "central_snat"}:
                if not rule.source_addresses or not rule.destination_addresses:
                    add("missing_nat_address", "NAT rule is missing source or destination match", rule)
                for value in (*rule.source_addresses, *rule.destination_addresses):
                    require_reference(rule, value, ("addresses", "address_groups"))
                if not rule.service:
                    add("missing_nat_service", "NAT rule has no explicit service match", rule)
                else:
                    require_reference(rule, rule.service, ("services", "service_groups"))
                if (rule.source_interface_address or rule.source_kind == "central_snat") and not rule.to_interface:
                    add("missing_nat_interface", "NAT rule has no mapped target interface", rule)
                elif rule.to_interface and plan.interfaces:
                    require_reference(rule, rule.to_interface, ("interfaces",), code="missing_interface")
            if rule.source_kind == "vip":
                for value in (*rule.source_addresses, *rule.destination_addresses):
                    require_reference(rule, value, ("addresses", "address_groups"))
                if rule.service:
                    require_reference(rule, rule.service, ("services", "service_groups"))
            if rule.source_kind not in {"source_nat", "central_snat"} and rule.source_translation_type and not (rule.source_interface_address or rule.translated_addresses):
                add("missing_snat_translation", "SNAT translation is missing", rule)
            if rule.source_kind not in {"source_nat", "central_snat"} and not rule.source_translation_type and not rule.destination_translated_address:
                add("missing_dnat_translation", "DNAT translated address is missing", rule)
            if before and _key(rule) in errors:
                renderable.remove(_key(rule))
                changed = True

    result = frozenset(renderable)
    return MigrationValidationResult(tuple(issues), plan, result)


def _validate_vpn_candidates(plan):
    """Validate held gateway/tunnel models without making them renderable."""
    issues = []
    ike = {item.target_name: item for item in plan.ike_crypto_profiles}
    esp = {item.target_name: item for item in plan.ipsec_crypto_profiles}
    gateways = {item.target_name: item for item in plan.ike_gateways}
    interfaces = {(item.source_vdom or "root", item.target_name): item for item in plan.interfaces}

    def invalid(item, message):
        issues.append(_issue("invalid_vpn_candidate", message, item))

    for gateway in plan.ike_gateways:
        profile = ike.get(gateway.crypto_profile)
        interface = interfaces.get((gateway.source_vdom or "root", gateway.interface))
        peer_ok = (_valid_ipv4(gateway.peer_address) if gateway.peer_type == "ip"
                   else gateway.peer_type == "fqdn" and _valid_address("fqdn", gateway.peer_address))
        local_ok = gateway.local_address is None or _valid_ipv4(gateway.local_address)
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", gateway.target_name or "")
                or not profile or profile.ike_version != gateway.ike_version
                or gateway.ike_version not in {"1", "2"}
                or gateway.ike_version == "1" and gateway.exchange_mode not in {"main", "aggressive"}
                or gateway.ike_version == "2" and gateway.exchange_mode is not None
                or not interface or interface.status is not PANMigrationStatus.SUPPORTED
                or not peer_ok or not local_ok or gateway.authentication != "pre-shared-key"
                or not gateway.completion_actions or not gateway.target_vsys
                or not all(isinstance(value, bool) for value in
                           (gateway.nat_traversal, gateway.dead_peer_detection, gateway.fragmentation))):
            invalid(gateway, "VPN gateway candidate has unresolved or invalid target fields")

    for tunnel in plan.ipsec_tunnels:
        gateway = gateways.get(tunnel.ike_gateway)
        interface = interfaces.get((tunnel.source_vdom or "root", tunnel.interface))
        valid = (re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", tunnel.target_name or "")
                 and gateway and gateway.target_vsys == tunnel.target_vsys
                 and tunnel.crypto_profile in esp and interface and interface.interface_family == "tunnel"
                 and re.fullmatch(r"tunnel\.[1-9][0-9]{0,3}", tunnel.interface or "")
                 and isinstance(tunnel.replay, bool) and 0 < len(tunnel.proxy_ids) <= 256
                 and len({proxy.name for proxy in tunnel.proxy_ids}) == len(tunnel.proxy_ids))
        for proxy in tunnel.proxy_ids:
            try:
                valid = (valid and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", proxy.name))
                         and all(ip_network(value, strict=True).version == 4 for value in (proxy.local, proxy.remote))
                         and proxy.protocol in {0, 6, 17}
                         and all(isinstance(port, int) and 0 <= port <= 65535
                                 for port in (proxy.local_port, proxy.remote_port))
                         and (proxy.protocol != 0 or not (proxy.local_port or proxy.remote_port)))
            except (ValueError, TypeError):
                valid = False
        if not valid:
            invalid(tunnel, "VPN tunnel candidate has unresolved references or invalid selectors")
    return issues


def _valid_address(kind, value):
    if not isinstance(value, str):
        return False
    if kind == "ip-netmask":
        return _valid_ipv4_selector(value)
    if kind == "ip-range":
        return _valid_pool(value)
    if kind == "ip-wildcard":
        return validate_ip_wildcard(value)
    if kind == "fqdn":
        return len(value) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in value.removesuffix(".").split("."))
    return False


def _valid_ipv4(value):
    try:
        IPv4Address(str(value))
        return True
    except (ValueError, TypeError):
        return False


def _valid_ipv4_selector(value):
    try:
        IPv4Network(str(value), strict=False)
        return True
    except (ValueError, TypeError):
        return False


def _valid_netmask(value):
    try:
        IPv4Network(f"0.0.0.0/{value}")
        return True
    except (ValueError, TypeError):
        return False


def _valid_pool(value):
    try:
        start, end = str(value).split("-", 1)
        return IPv4Address(start) <= IPv4Address(end)
    except (ValueError, TypeError):
        return False


def _index(items):
    return {(item.target_vsys, item.target_name or item.source_name): item for item in items
            if item.target_name or item.source_name}


def _key(item) -> ItemKey:
    return target_identity(item)


def _ref(item):
    return MigrationSourceRef(item.source_vdom, item.source_kind, item.source_name, item.source_policy_id)


def _issue(code, message, item):
    return MigrationIssue(code, message, PANMigrationStatus.UNSUPPORTED, _ref(item))


def _items(plan):
    if plan is None:
        return
    for name in ("addresses", "address_groups", "services", "service_groups", "schedules", "interfaces", "zones", "static_routes", "dhcp_servers", "security_rules", "nat_rules", 'management_profiles', 'ike_crypto_profiles', 'ipsec_crypto_profiles'):
        yield from getattr(plan, name)
