"""Explicit FortiGate reference candidate registration."""

from __future__ import annotations

from typing import Any, Iterable

from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_ip_pools,
    ipv6_vip_groups,
    ipv6_vips,
)

from ...model.common.scope import source_scope
from ...model.common.source_identity import FGSourceIdentity
from ...model.config import FortiGateConfig
from .index import ReferenceIndex
from .models import ReferenceKind
from .scope import reference_scope_for


def build_reference_index(config: FortiGateConfig, *, source_identities) -> ReferenceIndex:
    """Build one scoped candidate index from every registered source collection."""
    index = ReferenceIndex(_source_identities=source_identities)

    # Uniform named collections are listed explicitly so registration ownership
    # remains reviewable and does not depend on model reflection.
    for kind, objects in (
        (
            ReferenceKind.INTERFACE,
            (interface for interface in config.network.interfaces if interface.vdom is not None),
        ),
        (ReferenceKind.ZONE, config.network.zones),
    ):
        _register_named(index, kind, objects)

    for address in config.objects.addresses:
        index.add(
            ReferenceKind.ADDRESS6 if address.address_family == "ipv6" else ReferenceKind.ADDRESS,
            vdom=address.vdom,
            scope=reference_scope_for(address),
            name=address.name,
            target=address,
        )

    for group in config.objects.address_groups:
        index.add(
            ReferenceKind.ADDRESS_GROUP6 if group.address_family == "ipv6" else ReferenceKind.ADDRESS_GROUP,
            vdom=group.vdom,
            scope=reference_scope_for(group),
            name=group.name,
            target=group,
        )

    _register_named(index, ReferenceKind.WILDCARD_FQDN, config.objects.wildcard_fqdns)
    for resource in config.objects.external_resources:
        if (resource.type or "").lower() == "address":
            index.add(
                ReferenceKind.EXTERNAL_ADDRESS,
                vdom=resource.vdom,
                scope=reference_scope_for(resource),
                name=resource.name,
                target=resource,
            )

    for kind, objects in (
        (ReferenceKind.SERVICE, config.objects.services),
        (ReferenceKind.SERVICE_GROUP, config.objects.service_groups),
        (ReferenceKind.SCHEDULE, config.objects.one_time_schedules),
        (ReferenceKind.SCHEDULE, config.objects.recurring_schedules),
        (ReferenceKind.SCHEDULE_GROUP, config.objects.schedule_groups),
    ):
        _register_named(index, kind, objects)

    for kind, objects in (
        (ReferenceKind.VIP, ipv4_vips(config)),
        (ReferenceKind.VIP6, ipv6_vips(config)),
        (ReferenceKind.VIP_GROUP, ipv4_vip_groups(config)),
        (ReferenceKind.VIP_GROUP6, ipv6_vip_groups(config)),
        (ReferenceKind.IP_POOL, ipv4_ip_pools(config)),
        (ReferenceKind.IP_POOL6, ipv6_ip_pools(config)),
        (ReferenceKind.LOCAL_USER, config.identity.local_users),
        (ReferenceKind.PROXY_ADDRESS, config.objects.proxy_addresses),
        (ReferenceKind.USER_GROUP, config.identity.user_groups),
        (ReferenceKind.FSSO_GROUP, config.identity.fsso_groups),
        (ReferenceKind.FSSO_SERVER, config.identity.fsso_servers),
        (
            ReferenceKind.MULTICAST_ADDRESS,
            (item for item in config.objects.multicast_addresses if item.family == "ipv4"),
        ),
        (ReferenceKind.SSL_VPN_PORTAL, config.vpn.ssl_vpn_portals),
        (ReferenceKind.PROFILE_GROUP, config.security.profile_groups),
        (ReferenceKind.PROTOCOL_OPTIONS, config.security.protocol_options_profiles),
        (ReferenceKind.PER_IP_SHAPER, config.network.per_ip_shapers),
        (ReferenceKind.INTERNET_SERVICE_NAME, config.objects.internet_service_names),
        (ReferenceKind.INTERNET_SERVICE_NAME, config.objects.custom_internet_services),
        (ReferenceKind.IPS_SENSOR, config.security.ips_sensors),
        (ReferenceKind.AV_PROFILE, config.security.antivirus_profiles),
        (ReferenceKind.WEBFILTER_PROFILE, config.security.web_filter_profiles),
        (ReferenceKind.DNSFILTER_PROFILE, config.security.dns_filter_profiles),
        (ReferenceKind.APPLICATION_LIST, config.security.application_lists),
        (ReferenceKind.SSL_SSH_PROFILE, config.security.ssl_ssh_profiles),
        (ReferenceKind.FILE_FILTER_PROFILE, config.security.file_filter_profiles),
        (ReferenceKind.EMAILFILTER_PROFILE, config.security.email_filter_profiles),
        (ReferenceKind.VOIP_PROFILE, config.security.voip_profiles),
        (ReferenceKind.WAF_PROFILE, config.security.waf_profiles),
        (ReferenceKind.DLP_PROFILE, config.security.dlp_profiles),
    ):
        _register_named(index, kind, objects)

    for kind, objects in (
        (ReferenceKind.AUTOMATION_TRIGGER, config.automation.automation_triggers),
        (ReferenceKind.AUTOMATION_ACTION, config.automation.automation_actions),
    ):
        _register_named(index, kind, objects)

    dlp_kinds = {
        "dlp sensor": ReferenceKind.DLP_SENSOR,
        "dlp dictionary": ReferenceKind.DLP_DICTIONARY,
        "dlp data-type": ReferenceKind.DLP_DATA_TYPE,
        "dlp filepattern": ReferenceKind.DLP_FILEPATTERN,
    }
    for item in config.security.dlp_dependencies:
        kind = dlp_kinds.get(item.source_path)
        if kind is not None:
            index.add(
                kind,
                vdom=item.vdom,
                scope=reference_scope_for(item),
                name=item.name or "",
                target=item,
            )

    for kind, objects in (
        (ReferenceKind.AUTH_SCHEME, config.identity.authentication_schemes),
        (ReferenceKind.TRAFFIC_SHAPER, config.network.traffic_shapers),
        (ReferenceKind.LDB_MONITOR, config.nat.ldb_monitors),
        (ReferenceKind.LDAP_SERVER, config.identity.ldap_servers),
        (ReferenceKind.RADIUS_SERVER, config.identity.radius_servers),
        (ReferenceKind.TACACS_SERVER, config.identity.tacacs_servers),
        (ReferenceKind.SAML_SERVER, config.identity.saml_servers),
        (ReferenceKind.WTP_PROFILE, config.wireless.wtp_profiles),
        (ReferenceKind.SWITCH_PORT_POLICY, config.switching.switch_port_policies),
        (ReferenceKind.SWITCH_LLDP_PROFILE, config.switching.switch_lldp_profiles),
        (ReferenceKind.SWITCH_QOS_POLICY, config.switching.switch_qos_policies),
        (ReferenceKind.SWITCH_VLAN_POLICY, config.switching.switch_vlan_policies),
        (ReferenceKind.ADMIN_PROFILE, config.system.admin_profiles),
        (ReferenceKind.IPSEC_PHASE1, config.vpn.ipsec_phase1),
        (ReferenceKind.IPSEC_POLICY_PHASE1, config.vpn.ipsec_policy_phase1),
    ):
        _register_named(index, kind, objects)

    _register_sdwan_candidates(index, config)
    _register_managed_switch_candidates(index, config)
    index._source_identities = {}
    return index


def _register_sdwan_candidates(index: ReferenceIndex, config: FortiGateConfig) -> None:
    """Register SD-WAN names with their actual settings parent identities."""
    for source_path, settings_rows in (
        ("system sdwan", config.network.sdwan_settings),
        ("system virtual-wan-link", config.network.virtual_wan_links),
    ):
        for sdwan in settings_rows:
            scope = source_scope("vdom", sdwan.vdom)
            settings_identity = FGSourceIdentity(
                scope,
                source_path,
                getattr(sdwan, "source_key", None),
                tuple(getattr(sdwan, "source_parents", ()) or ()),
            )
            for member in sdwan.members:
                if member.seq_num is not None:
                    index.add(
                        ReferenceKind.SDWAN_MEMBER,
                        vdom=sdwan.vdom,
                        scope=scope,
                        name=str(member.seq_num),
                        target=member,
                        parent=settings_identity,
                        target_identity=FGSourceIdentity(
                            scope,
                            f"{source_path} members",
                            str(member.seq_num),
                            settings_identity.parent_objects,
                        ),
                    )
            for health in sdwan.health_checks:
                index.add(
                    ReferenceKind.SDWAN_HEALTH_CHECK,
                    vdom=sdwan.vdom,
                    scope=scope,
                    name=health.name,
                    target=health,
                    parent=settings_identity,
                    target_identity=FGSourceIdentity(
                        scope,
                        f"{source_path} health-check",
                        health.name,
                        settings_identity.parent_objects,
                    ),
                )
            for zone in sdwan.zones:
                index.add(
                    ReferenceKind.SDWAN_ZONE,
                    vdom=sdwan.vdom,
                    scope=scope,
                    name=zone.name,
                    target=zone,
                    parent=settings_identity,
                    target_identity=FGSourceIdentity(
                        scope,
                        f"{source_path} zone",
                        zone.name,
                        settings_identity.parent_objects,
                    ),
                )
            if source_path == "system virtual-wan-link" and sdwan.status == "enable":
                index.add(
                    ReferenceKind.SDWAN_ZONE,
                    vdom=sdwan.vdom,
                    scope=scope,
                    name="virtual-wan-link",
                    target=sdwan,
                    parent=settings_identity,
                    target_identity=settings_identity,
                )


def _register_managed_switch_candidates(index: ReferenceIndex, config: FortiGateConfig) -> None:
    """Register switch identifiers, aliases and ports with parent evidence."""
    for switch in config.switching.managed_switches:
        vdom = switch.owner_vdom or switch.vdom
        if vdom is None:
            continue
        scope = source_scope("vdom", vdom)
        switch_identity = FGSourceIdentity(
            scope,
            "switch-controller managed-switch",
            switch.source_key or switch.switch_id,
            tuple(switch.source_parents or ()),
        )
        index.add(
            ReferenceKind.MANAGED_SWITCH,
            vdom=vdom,
            scope=scope,
            name=switch.switch_id,
            target=switch,
            target_identity=switch_identity,
        )
        for alias in (switch.name, switch.sn):
            if alias and alias != switch.switch_id:
                index.add(
                    ReferenceKind.MANAGED_SWITCH,
                    vdom=vdom,
                    scope=scope,
                    name=alias,
                    target=switch,
                    target_identity=switch_identity,
                )
        for port in switch.ports:
            port_parents = tuple(port.source_parents or ())
            if not port_parents and switch_identity.object_name:
                port_parents = (*switch_identity.parent_objects, switch_identity.object_name)
            index.add(
                ReferenceKind.MANAGED_SWITCH_PORT,
                vdom=vdom,
                scope=scope,
                name=f"{switch.switch_id}\x1f{port.port_name}",
                target=port,
                parent=switch_identity,
                target_identity=FGSourceIdentity(
                    scope,
                    "switch-controller managed-switch ports",
                    port.source_key or port.port_name,
                    port_parents,
                ),
            )


def _register_named(index: ReferenceIndex, kind: ReferenceKind, objects: Iterable[Any]) -> None:
    for obj in objects:
        scope = reference_scope_for(obj, interface=kind == ReferenceKind.INTERFACE)
        index.add(kind, vdom=scope.vdom, scope=scope, name=obj.name, target=obj)


__all__ = ["build_reference_index"]
