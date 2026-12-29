"""FortiGate reference index construction and domain resolvers."""

from __future__ import annotations

from typing import Any, Iterable

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_ip_pools,
    ipv6_vip_groups,
    ipv6_vips,
)
from ...model.config import FortiGateConfig
from ...model.common.scope import source_scope

from .models import (
    AdministratorRemoteGroupResolution,
    ReferenceIndex,
    ReferenceKind,
    RemoteGroupMatch,
    reference_scope_for,
)


def resolve_ipam_pool(ipam, name):
    if not name:
        return None
    matches = [pool for pool in ipam.pools if pool.name == name]
    if len(matches) == 1:
        return "MATCHED"
    if len(matches) > 1:
        return "AMBIGUOUS"
    return "Missing from source (backup may be incomplete)"

def resolve_sdwan_service_sla(sdwan: Any, sla: Any) -> tuple[str, Any | None]:
    """Resolve a service SLA selector to one target in its owning VDOM."""
    if not sla.health_check:
        return "Missing health check", None
    health_checks = [item for item in sdwan.health_checks if item.name == sla.health_check]
    if not health_checks:
        return "Missing health check", None
    if len(health_checks) > 1:
        return "Ambiguous health check", None
    if sla.id is None:
        return "Missing target ID", None
    targets = [item for item in health_checks[0].sla if item.id == sla.id]
    if not targets:
        return "Missing target", None
    if len(targets) > 1:
        return "Ambiguous target", None
    return "Resolved", targets[0]

def resolve_administrator_remote_groups(
    config: FortiGateConfig,
    index: ReferenceIndex,
) -> dict[tuple[str, str], AdministratorRemoteGroupResolution]:
    """Resolve configured administrator groups using explicit CLI scope only."""
    result: dict[tuple[str, str], AdministratorRemoteGroupResolution] = {}
    group_objects = index.objects.get(ReferenceKind.USER_GROUP, {})
    for administrator in config.administrators:
        scope = administrator.cli_vdom if administrator.cli_vdom is not None else "global"
        key = (scope, administrator.name)
        if not administrator.remote_group:
            result[key] = AdministratorRemoteGroupResolution("not_configured")
            continue

        if administrator.cli_vdom is not None:
            search_vdoms = (administrator.cli_vdom,)
        else:
            assigned = tuple(dict.fromkeys(
                vdom for vdom in administrator.vdoms
                if vdom and vdom.strip().lower() not in {"all", "none"}
            ))
            if not assigned:
                result[key] = AdministratorRemoteGroupResolution("scope_unverified")
                continue
            search_vdoms = assigned

        candidates = [
            (vdom, group_objects[(vdom, administrator.remote_group)])
            for vdom in search_vdoms
            if (vdom, administrator.remote_group) in group_objects
        ]
        duplicates = {
            (duplicate_vdom, duplicate_name)
            for duplicate_kind, duplicate_vdom, duplicate_name in index.duplicate_keys
            if duplicate_kind is ReferenceKind.USER_GROUP
        }
        for vdom, _ in candidates:
            if (vdom, administrator.remote_group) in duplicates:
                candidates.extend(
                    (vdom, group)
                    for group in config.user_groups
                    if group.vdom == vdom and group.name == administrator.remote_group
                    and all(candidate is not group for _, candidate in candidates)
                )

        if not candidates:
            result[key] = AdministratorRemoteGroupResolution("missing")
            continue
        if len(candidates) != 1:
            result[key] = AdministratorRemoteGroupResolution("ambiguous")
            continue

        vdom, group = candidates[0]
        matches = tuple(
            RemoteGroupMatch(
                server_name=match.server_name,
                group_name=match.group_name,
                is_ldap=bool(
                    match.server_name
                    and index.get(
                        ReferenceKind.LDAP_SERVER,
                        vdom=vdom,
                        name=match.server_name,
                    ) is not None
                ),
            )
            for match in group.matches
        )
        result[key] = AdministratorRemoteGroupResolution(
            "resolved",
            resolved_name=group.name,
            resolved_vdom=vdom,
            matches=matches,
            ldap_matches=tuple(match for match in matches if match.is_ldap),
        )
    return result

def build_reference_index(
    config: FortiGateConfig,
) -> ReferenceIndex:
    index = ReferenceIndex()

    _add_named(
        index,
        ReferenceKind.INTERFACE,
        (interface for interface in config.interfaces if interface.vdom is not None),
    )

    _add_named(
        index,
        ReferenceKind.ZONE,
        config.zones,
    )

    for address in config.addresses:
        index.add(
            ReferenceKind.ADDRESS6
            if address.address_family == "ipv6"
            else ReferenceKind.ADDRESS,
            vdom=address.vdom, scope=reference_scope_for(address),
            name=address.name,
            target=address,
        )

    for group in config.address_groups:
        index.add(
            ReferenceKind.ADDRESS_GROUP6
            if group.address_family == "ipv6"
            else ReferenceKind.ADDRESS_GROUP,
            vdom=group.vdom, scope=reference_scope_for(group),
            name=group.name,
            target=group,
        )

    _add_named(
        index,
        ReferenceKind.WILDCARD_FQDN,
        config.wildcard_fqdns,
    )

    for resource in config.external_resources:
        if (resource.type or "").lower() == "address":
            index.add(
                ReferenceKind.EXTERNAL_ADDRESS,
                vdom=resource.vdom, scope=reference_scope_for(resource),
                name=resource.name,
                target=resource,
            )

    _add_named(
        index,
        ReferenceKind.SERVICE,
        config.services,
    )

    _add_named(
        index,
        ReferenceKind.SERVICE_GROUP,
        config.service_groups,
    )

    _add_named(index, ReferenceKind.SCHEDULE, config.one_time_schedules)
    _add_named(index, ReferenceKind.SCHEDULE, config.recurring_schedules)
    _add_named(index, ReferenceKind.SCHEDULE_GROUP, config.schedule_groups)

    _add_named(
        index,
        ReferenceKind.VIP,
        ipv4_vips(config),
    )
    _add_named(index, ReferenceKind.VIP6, ipv6_vips(config))

    _add_named(
        index,
        ReferenceKind.VIP_GROUP,
        ipv4_vip_groups(config),
    )
    _add_named(index, ReferenceKind.VIP_GROUP6, ipv6_vip_groups(config))

    _add_named(
        index,
        ReferenceKind.IP_POOL,
        ipv4_ip_pools(config),
    )
    _add_named(index, ReferenceKind.IP_POOL6, ipv6_ip_pools(config))

    _add_named(index, ReferenceKind.LOCAL_USER, config.local_users)
    _add_named(index, ReferenceKind.PROXY_ADDRESS, config.proxy_addresses)
    _add_named(
        index,
        ReferenceKind.USER_GROUP,
        config.user_groups,
    )
    _add_named(index, ReferenceKind.FSSO_GROUP, config.fsso_groups)
    _add_named(index, ReferenceKind.FSSO_SERVER, config.fsso_servers)
    _add_named(
        index,
        ReferenceKind.MULTICAST_ADDRESS,
        (item for item in config.multicast_addresses if item.family == "ipv4"),
    )

    _add_named(
        index,
        ReferenceKind.SSL_VPN_PORTAL,
        config.ssl_vpn_portals,
    )

    _add_named(
        index,
        ReferenceKind.PROFILE_GROUP,
        config.profile_groups,
    )
    _add_named(index, ReferenceKind.PROTOCOL_OPTIONS, config.protocol_options_profiles)
    _add_named(index, ReferenceKind.PER_IP_SHAPER, config.per_ip_shapers)
    _add_named(index, ReferenceKind.INTERNET_SERVICE_NAME, config.internet_service_names)
    _add_named(index, ReferenceKind.INTERNET_SERVICE_NAME, config.custom_internet_services)

    _add_named(
        index,
        ReferenceKind.IPS_SENSOR,
        config.ips_sensors,
    )

    _add_named(index, ReferenceKind.AV_PROFILE, config.antivirus_profiles)
    _add_named(index, ReferenceKind.WEBFILTER_PROFILE, config.web_filter_profiles)
    _add_named(index, ReferenceKind.DNSFILTER_PROFILE, config.dns_filter_profiles)
    _add_named(index, ReferenceKind.APPLICATION_LIST, config.application_lists)
    _add_named(index, ReferenceKind.SSL_SSH_PROFILE, config.ssl_ssh_profiles)
    _add_named(index, ReferenceKind.FILE_FILTER_PROFILE, config.file_filter_profiles)
    _add_named(index, ReferenceKind.EMAILFILTER_PROFILE, config.email_filter_profiles)
    _add_named(index, ReferenceKind.VOIP_PROFILE, config.voip_profiles)
    _add_named(index, ReferenceKind.WAF_PROFILE, config.waf_profiles)
    _add_named(index, ReferenceKind.DLP_PROFILE, config.dlp_profiles)
    for kind, objects in ((ReferenceKind.AUTOMATION_TRIGGER, config.automation_triggers),
                          (ReferenceKind.AUTOMATION_ACTION, config.automation_actions)):
        for item in objects:
            index.add(kind, vdom=item.vdom, scope=reference_scope_for(item),
                      name=item.name, target=item)
    for item in config.dlp_dependencies:
        kind = {
            "dlp sensor": ReferenceKind.DLP_SENSOR,
            "dlp dictionary": ReferenceKind.DLP_DICTIONARY,
            "dlp data-type": ReferenceKind.DLP_DATA_TYPE,
            "dlp filepattern": ReferenceKind.DLP_FILEPATTERN,
        }.get(item.source_path)
        if kind is not None:
            index.add(kind, vdom=item.vdom, scope=reference_scope_for(item), name=item.name or "", target=item)
    _add_named(index, ReferenceKind.AUTH_SCHEME, config.authentication_schemes)
    _add_named(index, ReferenceKind.TRAFFIC_SHAPER, config.traffic_shapers)
    _add_named(index, ReferenceKind.LDB_MONITOR, config.ldb_monitors)
    _add_named(index, ReferenceKind.LDAP_SERVER, config.ldap_servers)
    _add_named(index, ReferenceKind.RADIUS_SERVER, config.radius_servers)
    _add_named(index, ReferenceKind.TACACS_SERVER, config.tacacs_servers)
    _add_named(index, ReferenceKind.SAML_SERVER, config.saml_servers)
    _add_named(index, ReferenceKind.WTP_PROFILE, config.wtp_profiles)
    _add_named(index, ReferenceKind.SWITCH_PORT_POLICY, config.switch_port_policies)
    _add_named(index, ReferenceKind.SWITCH_LLDP_PROFILE, config.switch_lldp_profiles)
    _add_named(index, ReferenceKind.SWITCH_QOS_POLICY, config.switch_qos_policies)
    _add_named(index, ReferenceKind.SWITCH_VLAN_POLICY, config.switch_vlan_policies)

    _add_named(index, ReferenceKind.ADMIN_PROFILE, config.admin_profiles)

    _add_named(
        index,
        ReferenceKind.IPSEC_PHASE1,
        config.ipsec_phase1,
    )
    _add_named(index, ReferenceKind.IPSEC_POLICY_PHASE1, config.ipsec_policy_phase1)

    for sdwan in (*config.sdwan_settings, *config.virtual_wan_links):
        for member in sdwan.members:
            if member.seq_num is not None:
                index.add(ReferenceKind.SDWAN_MEMBER, vdom=sdwan.vdom, name=str(member.seq_num), target=member)
        for health in sdwan.health_checks:
            index.add(ReferenceKind.SDWAN_HEALTH_CHECK, vdom=sdwan.vdom, name=health.name, target=health)
        for zone in sdwan.zones:
            index.add(
                ReferenceKind.SDWAN_ZONE,
                vdom=sdwan.vdom,
                name=zone.name,
                target=zone,
            )
    for vwl in config.virtual_wan_links:
        if vwl.status == "enable":
            index.add(
                ReferenceKind.SDWAN_ZONE,
                vdom=vwl.vdom,
                name="virtual-wan-link",
                target=vwl,
            )

    for switch in config.managed_switches:
        vdom = switch.owner_vdom or switch.vdom
        if vdom is None:
            continue
        index.add(ReferenceKind.MANAGED_SWITCH, vdom=vdom, name=switch.switch_id, target=switch)
        for alias in (switch.name, switch.sn):
            if alias and alias != switch.switch_id:
                index.add(ReferenceKind.MANAGED_SWITCH, vdom=vdom, name=alias, target=switch)
        for port in switch.ports:
            index.add(
                ReferenceKind.MANAGED_SWITCH_PORT,
                vdom=vdom,
                name=f"{switch.switch_id}\x1f{port.port_name}",
                target=port,
            )

    return index

def resolve_internet_service_name(index: ReferenceIndex, *, vdom: str, name: str) -> tuple[str, Any | None]:
    status, target = index.lookup(ReferenceKind.INTERNET_SERVICE_NAME, scope=source_scope("vdom", vdom), name=name)
    if status == "Ambiguous":
        return status, None
    if target is None:
        return "Unavailable", None
    if target.internet_service_id is None:
        return "Invalid ID", target
    return "Resolved", target


def resolve_scoped_reference(
    index: ReferenceIndex, *, kind: ReferenceKind, vdom: str, name: str | None
) -> tuple[str, Any | None]:
    if not name:
        return "Not configured", None
    if vdom is None:
        return "Scope unverified", None
    if (kind, vdom, name) in index.duplicate_keys:
        return "Ambiguous", None
    target = index.get(kind, vdom=vdom, name=name)
    return ("Resolved", target) if target is not None else ("Missing", None)

def resolve_auth_schemes(index: ReferenceIndex, rule) -> dict[str, str]:
    return {
        field: resolve_scoped_reference(
            index, kind=ReferenceKind.AUTH_SCHEME, vdom=rule.vdom, name=getattr(rule, field),
        )[0]
        for field in ("active_auth_method", "sso_auth_method") if getattr(rule, field)
    }

def resolve_switch_8021x_refs(index: ReferenceIndex, policy) -> dict[str, Any]:
    if policy.vdom is None:
        return {"user_groups": {name: "Scope not established" for name in policy.user_group},
                "vlans": {name: "Scope not established" for name in (policy.guest_vlan, policy.auth_fail_vlan, policy.authserver_timeout_vlan) if name}}
    def resolve(kind, name):
        status, target = resolve_scoped_reference(index, kind=kind, vdom=policy.vdom, name=name)
        if status == "Missing":
            return "Missing from source (backup may be incomplete)"
        if kind == ReferenceKind.INTERFACE and status == "Resolved" and not (getattr(target, "vlanid", None) is not None or getattr(target, "type", None) == "vlan"):
            return "Target type not verified"
        return status
    return {"user_groups": {name: resolve(ReferenceKind.USER_GROUP, name) for name in policy.user_group},
            "vlans": {name: resolve(ReferenceKind.INTERFACE, name) for name in (policy.guest_vlan, policy.auth_fail_vlan, policy.authserver_timeout_vlan) if name}}

def resolve_proxy_address_refs(index: ReferenceIndex, policy) -> dict[str, Any]:
    def resolve(name, kinds):
        if policy.vdom is None:
            return "Scope not established"
        results = [resolve_scoped_reference(index, kind=kind, vdom=policy.vdom, name=name)[0] for kind in kinds]
        if "Ambiguous" in results or results.count("Resolved") > 1:
            return "Ambiguous"
        if "Resolved" in results or index.resolve_any(vdom=policy.vdom, name=name, kinds=kinds):
            return "Resolved"
        return "Missing from source (backup may be incomplete)"
    src_kinds = (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP, ReferenceKind.PROXY_ADDRESS)
    dst_kinds = (*src_kinds, ReferenceKind.VIP, ReferenceKind.VIP_GROUP)
    return {"srcaddr": {name: resolve(name, src_kinds) for name in policy.srcaddr},
            "dstaddr": {name: resolve(name, dst_kinds) for name in policy.dstaddr}}

def index_dns_domain_filter_tables(config: FortiGateConfig) -> dict[tuple[str, int | None], list[Any]]:
    tables: dict[tuple[str, int | None], list[Any]] = {}
    for item in config.dns_domain_filter_tables:
        scope = reference_scope_for(item)
        if scope.kind == "vdom":
            tables.setdefault((scope.vdom, item.id), []).append(item)
    return tables

def resolve_dns_domain_filter_table(
    config: FortiGateConfig, *, vdom: str, table_id: int | None,
    tables: dict[tuple[str, int | None], list[Any]] | None = None,
) -> tuple[str, Any | None]:
    if table_id is None:
        return "Not configured", None
    if tables is None:
        tables = index_dns_domain_filter_tables(config)
    if vdom is None:
        return "Scope unverified", None
    matches = tables.get((vdom, table_id), ())
    if not matches:
        return "Missing", None
    if len(matches) > 1:
        return "Ambiguous", None
    return "Resolved", matches[0]

def _add_named(
    index: ReferenceIndex,
    kind: ReferenceKind,
    objects: Iterable[Any],
) -> None:
    for obj in objects:
        scope = reference_scope_for(obj, interface=kind == ReferenceKind.INTERFACE)
        index.add(kind, vdom=scope.vdom, scope=scope, name=obj.name, target=obj)
