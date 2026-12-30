"""Canonical FortiGate configured reference occurrence records and rules."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from itertools import chain
from typing import Any, Iterable

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_dhcp_servers,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_vip_groups,
)

from ...model.common.scope import FGSourceScope, source_scope
from ...model.common.source_identity import FGSourceIdentity
from ...model.config import FortiGateConfig
from ..topology.context import TopologyBuildContext, build_topology_context
from .index import resolve_sdwan_service_sla
from .models import ReferenceKind
from .scope import owned_vdom, reference_scope_for

@dataclass(frozen=True, slots=True)
class ReferenceOccurrence:
    """One configured reference occurrence, including unresolved names."""

    sequence: int
    source_kind: str
    source_vdom: str | None
    source_name: str
    source_field: str
    reference: str
    allowed_kinds: tuple[ReferenceKind, ...]
    scope: FGSourceScope
    source_identity: FGSourceIdentity | None = None
    source_parent_identity: FGSourceIdentity | None = None
    parent: FGSourceIdentity | None = None
    condition_evidence: tuple[str, ...] = ()
    resolution_options: tuple[tuple[str, str], ...] = ()
    rule_id: str = ""
    report_broken_reference: bool = True
    callback_enabled: bool = True
    special_resolution_status: str | None = None
    source_object: Any = dataclass_field(default=None, repr=False, compare=False)
    source_parent_object: Any = dataclass_field(default=None, repr=False, compare=False)


def iter_reference_occurrences(
    config: FortiGateConfig,
    *,
    context: Any,
    topology_context: TopologyBuildContext | None = None,
) -> tuple[ReferenceOccurrence, ...]:
    """Enumerate the configured references in legacy collector order."""
    topology_context = topology_context if topology_context is not None else build_topology_context(config)
    index = context.references
    occurrences: list[ReferenceOccurrence] = []
    current_source: object | None = None
    current_parent: object | None = None
    current_parent_identity: FGSourceIdentity | None = None

    policy_interface_like = (
        ReferenceKind.INTERFACE,
        ReferenceKind.ZONE,
        ReferenceKind.SDWAN_ZONE,
        ReferenceKind.IPSEC_PHASE1,
    )

    ipv4_address_like = (
        ReferenceKind.ADDRESS,
        ReferenceKind.ADDRESS_GROUP,
        ReferenceKind.WILDCARD_FQDN,
        ReferenceKind.EXTERNAL_ADDRESS,
    )

    ipv6_address_like = (
        ReferenceKind.ADDRESS6,
        ReferenceKind.ADDRESS_GROUP6,
    )

    destination_address_like = (
        *ipv4_address_like,
        ReferenceKind.VIP,
        ReferenceKind.VIP_GROUP,
    )

    service_like = (
        ReferenceKind.SERVICE,
        ReferenceKind.SERVICE_GROUP,
    )
    schedule_like = (ReferenceKind.SCHEDULE, ReferenceKind.SCHEDULE_GROUP)

    def check(
        *,
        source_kind: str,
        vdom: str,
        source_name: str,
        source_field: str,
        names: Iterable[str],
        kinds: tuple[ReferenceKind, ...],
        scope: FGSourceScope | None = None,
        parent: FGSourceIdentity | None = None,
        condition_evidence: tuple[str, ...] = (),
        report_broken_reference: bool = True,
        callback_enabled: bool = True,
    ) -> None:
        for name in names:
            if not name:
                continue
            lookup_scope = scope or source_scope("vdom", vdom)
            rule_id = f"{source_kind}.{source_field}"
            occurrences.append(
                ReferenceOccurrence(
                    sequence=len(occurrences),
                    source_kind=source_kind,
                    source_vdom=vdom,
                    source_name=source_name,
                    source_field=source_field,
                    reference=name,
                    allowed_kinds=kinds,
                    scope=lookup_scope,
                    source_identity=context.identity_for(current_source),
                    source_parent_identity=(
                        current_parent_identity or context.identity_for(current_parent)
                        if current_parent is not None else None
                    ),
                    parent=parent,
                    condition_evidence=condition_evidence or (rule_id,),
                    rule_id=rule_id,
                    report_broken_reference=report_broken_reference,
                    callback_enabled=callback_enabled,
                    source_object=current_source,
                    source_parent_object=current_parent,
                )
            )

    # --------------------------------------------------------------
    # Interfaces / zones
    # --------------------------------------------------------------

    for interface in config.network.interfaces:
        current_source = interface
        current_parent = None
        if interface.interface:
            check(
                source_kind="interface",
                vdom=interface.vdom,
                source_name=interface.name,
                source_field="interface",
                names=(interface.interface,),
                kinds=(
                    ReferenceKind.INTERFACE,
                ),
            )

        check(
            source_kind="interface",
            vdom=interface.vdom,
            source_name=interface.name,
            source_field="members",
            names=interface.members,
            kinds=(
                ReferenceKind.INTERFACE,
            ),
        )

    for zone in config.network.zones:
        current_source = zone
        current_parent = None
        check(
            source_kind="zone",
            vdom=zone.vdom,
            source_name=zone.name,
            source_field="members",
            names=zone.members,
            kinds=(
                ReferenceKind.INTERFACE,
            ),
        )

    # --------------------------------------------------------------
    # Object groups
    # --------------------------------------------------------------

    for address in config.objects.addresses:
        current_source = address
        current_parent = None
        if address.type == "interface-subnet" and address.interface:
            check(source_kind="address", vdom=address.vdom, source_name=address.name,
                  source_field="interface", names=(address.interface,), kinds=(ReferenceKind.INTERFACE,))

    for group in config.objects.address_groups:
        current_source = group
        current_parent = None
        check(
            source_kind="address_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(
                ReferenceKind.ADDRESS6,
                ReferenceKind.ADDRESS_GROUP6,
            ) if group.address_family == "ipv6" else ipv4_address_like,
        )

        check(
            source_kind="address_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="exclude_members",
            names=group.exclude_members or (),
            kinds=(
                ReferenceKind.ADDRESS6,
                ReferenceKind.ADDRESS_GROUP6,
            ) if group.address_family == "ipv6" else ipv4_address_like,
        )

    for group in config.objects.service_groups:
        current_source = group
        current_parent = None
        check(
            source_kind="service_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=service_like,
        )

    for group in config.objects.schedule_groups:
        current_source = group
        current_parent = None
        check(
            source_kind="schedule_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(ReferenceKind.SCHEDULE,),
        )

    for group in ipv4_vip_groups(config):
        current_source = group
        current_parent = None
        check(
            source_kind="vip_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(
                ReferenceKind.VIP,
            ),
        )

    # --------------------------------------------------------------
    # Policies
    # --------------------------------------------------------------

    for rule in config.nat.central_snat_rules:
        current_source = rule
        current_parent = None
        for field, kinds in (("orig_addr", ipv4_address_like), ("dst_addr", ipv4_address_like),
                             ("orig_addr6", (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)),
                             ("dst_addr6", (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)),
                             ("srcintf", policy_interface_like), ("dstintf", policy_interface_like),
                             ("nat_ippool", (ReferenceKind.IP_POOL,)),
                             ("nat_ippool6", (ReferenceKind.IP_POOL6,))):
            check(source_kind="central_snat", vdom=rule.vdom, source_name=str(rule.policy_id),
                  source_field=field, names=getattr(rule, field) or (), kinds=kinds)

    for policy in config.firewall.firewall_policies:
        current_source = policy
        current_parent = None
        source_name = (
            policy.name
            or (
                str(policy.policy_id)
                if policy.policy_id is not None
                else "<unnamed>"
            )
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="srcintf",
            names=policy.srcintf or (),
            kinds=policy_interface_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="dstintf",
            names=policy.dstintf or (),
            kinds=policy_interface_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="srcaddr",
            names=policy.srcaddr or (),
            kinds=ipv4_address_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="dstaddr",
            names=policy.dstaddr or (),
            kinds=destination_address_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="srcaddr6",
            names=policy.srcaddr6 or (),
            kinds=ipv6_address_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="dstaddr6",
            names=policy.dstaddr6 or (),
            kinds=ipv6_address_like,
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="service",
            names=policy.service or (),
            kinds=service_like,
        )

        check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
              source_field="users", names=policy.users or (), kinds=(ReferenceKind.LOCAL_USER,))
        check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
              source_field="groups", names=policy.groups or (), kinds=(ReferenceKind.USER_GROUP,))

        if policy.schedule:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="schedule",
                names=(policy.schedule,),
                kinds=schedule_like,
            )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="poolname",
            names=policy.poolname or (),
            kinds=(
                ReferenceKind.IP_POOL,
            ),
        )

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="poolname6",
            names=policy.poolname6 or (),
            kinds=(ReferenceKind.IP_POOL6,),
        )

        if policy.vpntunnel:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="vpntunnel",
                names=(policy.vpntunnel,),
                kinds=(ReferenceKind.IPSEC_POLICY_PHASE1,),
            )

        if policy.profile_group:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="profile_group",
                names=(policy.profile_group,),
                kinds=(
                    ReferenceKind.PROFILE_GROUP,
                ),
            )

        if policy.ips_sensor:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="ips_sensor",
                names=(policy.ips_sensor,),
                kinds=(
                    ReferenceKind.IPS_SENSOR,
                ),
            )

        if policy.profile_protocol_options:
            check(
                source_kind="policy", vdom=policy.vdom, source_name=source_name,
                source_field="profile_protocol_options", names=(policy.profile_protocol_options,),
                kinds=(ReferenceKind.PROTOCOL_OPTIONS,),
            )
        for field in ("traffic_shaper", "traffic_shaper_reverse"):
            shaper = getattr(policy, field)
            if shaper:
                check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
                      source_field=field, names=(shaper,), kinds=(ReferenceKind.TRAFFIC_SHAPER,))
        if policy.per_ip_shaper:
            check(
                source_kind="policy", vdom=policy.vdom, source_name=source_name,
                source_field="per_ip_shaper", names=(policy.per_ip_shaper,),
                kinds=(ReferenceKind.PER_IP_SHAPER,),
            )
        for field, kind in (
            ("av_profile", ReferenceKind.AV_PROFILE),
            ("webfilter_profile", ReferenceKind.WEBFILTER_PROFILE),
            ("dnsfilter_profile", ReferenceKind.DNSFILTER_PROFILE),
            ("application_list", ReferenceKind.APPLICATION_LIST),
            ("ssl_ssh_profile", ReferenceKind.SSL_SSH_PROFILE),
            ("file_filter_profile", ReferenceKind.FILE_FILTER_PROFILE),
            ("emailfilter_profile", ReferenceKind.EMAILFILTER_PROFILE),
            ("waf_profile", ReferenceKind.WAF_PROFILE),
        ):
            val = getattr(policy, field, None)
            if val and index.objects.get(kind):
                check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
                      source_field=field, names=(val,), kinds=(kind,))

        dlp_profile = policy.dlp_profile or policy.raw_extra.get("dlp-profile", policy.raw_extra.get("dlp_profile"))
        if dlp_profile:
            check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
                  source_field="dlp_profile", names=(dlp_profile,) if isinstance(dlp_profile, str) else dlp_profile,
                  kinds=(ReferenceKind.DLP_PROFILE,))

        for isdb_field, isdb_names in (
            ("internet_service_name", policy.internet_service_name or ()),
            ("internet_service_src_name", policy.internet_service_src_name or ()),
        ):
            unresolved_isdb = tuple(
                name
                for name in isdb_names
                if name
                and context.resolve_query(
                    scope=source_scope("vdom", policy.vdom),
                    name=name,
                    kinds=(ReferenceKind.INTERNET_SERVICE_NAME,),
                ).status.value != "Resolved"
                and context.resolve_query(
                    scope=FGSourceScope(kind="global"),
                    name=name,
                    kinds=(ReferenceKind.INTERNET_SERVICE_NAME,),
                ).status.value != "Resolved"
            )
            check(source_kind="policy", vdom=policy.vdom, source_name=source_name,
                  source_field=isdb_field, names=unresolved_isdb,
                  kinds=(ReferenceKind.INTERNET_SERVICE_NAME,))

    for policy in config.network.shaping_policies:
        current_source = policy
        current_parent = None
        source_name = str(policy.policy_id) if policy.policy_id is not None else "<unnamed>"
        for field, names, kinds in (
            ("srcintf", policy.srcintf, policy_interface_like),
            ("dstintf", policy.dstintf, policy_interface_like),
            ("srcaddr", policy.srcaddr, ipv4_address_like),
            ("dstaddr", policy.dstaddr, destination_address_like),
            ("service", policy.service, service_like),
            ("schedule", (policy.schedule,) if policy.schedule else (), schedule_like),
            ("traffic_shaper", (policy.traffic_shaper,) if policy.traffic_shaper else (), (ReferenceKind.TRAFFIC_SHAPER,)),
            ("traffic_shaper_reverse", (policy.traffic_shaper_reverse,) if policy.traffic_shaper_reverse else (), (ReferenceKind.TRAFFIC_SHAPER,)),
            ("per_ip_shaper", (policy.per_ip_shaper,) if policy.per_ip_shaper else (), (ReferenceKind.PER_IP_SHAPER,)),
        ):
            check(source_kind="shaping_policy", vdom=policy.vdom, source_name=source_name,
                  source_field=field, names=names, kinds=kinds)

    for policy in config.firewall.dos_policies:
        current_source = policy
        current_parent = None
        source_name = str(policy.policy_id) if policy.policy_id is not None else "<unnamed>"
        for field, names, kinds in (
            ("interface", policy.interface, policy_interface_like),
            ("srcaddr", policy.srcaddr, ipv4_address_like),
            ("dstaddr", policy.dstaddr, destination_address_like),
            ("service", policy.service, service_like),
        ):
            check(source_kind="dos_policy", vdom=policy.vdom, source_name=source_name,
                  source_field=field, names=names, kinds=kinds)

    for group in config.security.profile_groups:
        current_source = group
        current_parent = None
        if group.ips_sensor:
            check(source_kind="profile_group", vdom=group.vdom, source_name=group.name,
                  source_field="ips_sensor", names=(group.ips_sensor,), kinds=(ReferenceKind.IPS_SENSOR,))
        if group.profile_protocol_options:
            check(source_kind="profile_group", vdom=group.vdom, source_name=group.name,
                  source_field="profile_protocol_options", names=(group.profile_protocol_options,), kinds=(ReferenceKind.PROTOCOL_OPTIONS,))
        for field, kind in (
            ("av_profile", ReferenceKind.AV_PROFILE),
            ("webfilter_profile", ReferenceKind.WEBFILTER_PROFILE),
            ("dnsfilter_profile", ReferenceKind.DNSFILTER_PROFILE),
            ("application_list", ReferenceKind.APPLICATION_LIST),
            ("ssl_ssh_profile", ReferenceKind.SSL_SSH_PROFILE),
            ("file_filter_profile", ReferenceKind.FILE_FILTER_PROFILE),
            ("emailfilter_profile", ReferenceKind.EMAILFILTER_PROFILE),
            ("voip_profile", ReferenceKind.VOIP_PROFILE),
            ("waf_profile", ReferenceKind.WAF_PROFILE),
            ("dlp_profile", ReferenceKind.DLP_PROFILE),
        ):
            val = getattr(group, field, None)
            if val and (index.objects.get(kind) or kind == ReferenceKind.DLP_PROFILE):
                check(source_kind="profile_group", vdom=group.vdom, source_name=group.name,
                      source_field=field, names=(val,), kinds=(kind,))

    for proxy in config.firewall.proxy_policies:
        current_source = proxy
        current_parent = None
        pname = proxy.name or (str(proxy.policy_id) if proxy.policy_id is not None else "<unnamed>")
        for field, names, kinds in (
            ("srcintf", proxy.srcintf, policy_interface_like),
            ("dstintf", proxy.dstintf, policy_interface_like),
            ("srcaddr", proxy.srcaddr, (*ipv4_address_like, ReferenceKind.PROXY_ADDRESS)),
            ("dstaddr", proxy.dstaddr, (*destination_address_like, ReferenceKind.PROXY_ADDRESS)),
            ("srcaddr6", proxy.srcaddr6, ipv6_address_like),
            ("dstaddr6", proxy.dstaddr6, ipv6_address_like),
            ("service", proxy.service, service_like),
            ("users", proxy.users, (ReferenceKind.LOCAL_USER,)),
            ("groups", proxy.groups, (ReferenceKind.USER_GROUP,)),
            ("poolname", proxy.poolname, (ReferenceKind.IP_POOL,)),
        ):
            check(source_kind="proxy_policy", vdom=proxy.vdom, source_name=pname,
                  source_field=field, names=names or (), kinds=kinds)
        if proxy.schedule:
            check(source_kind="proxy_policy", vdom=proxy.vdom, source_name=pname,
                  source_field="schedule", names=(proxy.schedule,), kinds=schedule_like)
        for field, kind, gated in (
            ("profile_group", ReferenceKind.PROFILE_GROUP, False),
            ("ips_sensor", ReferenceKind.IPS_SENSOR, False),
            ("profile_protocol_options", ReferenceKind.PROTOCOL_OPTIONS, False),
            ("av_profile", ReferenceKind.AV_PROFILE, True),
            ("webfilter_profile", ReferenceKind.WEBFILTER_PROFILE, True),
            ("application_list", ReferenceKind.APPLICATION_LIST, True),
            ("ssl_ssh_profile", ReferenceKind.SSL_SSH_PROFILE, True),
            ("file_filter_profile", ReferenceKind.FILE_FILTER_PROFILE, True),
            ("emailfilter_profile", ReferenceKind.EMAILFILTER_PROFILE, True),
            ("waf_profile", ReferenceKind.WAF_PROFILE, True),
            ("dlp_profile", ReferenceKind.DLP_PROFILE, True),
        ):
            val = getattr(proxy, field, None)
            if val and (not gated or index.objects.get(kind) or kind == ReferenceKind.DLP_PROFILE):
                check(source_kind="proxy_policy", vdom=proxy.vdom, source_name=pname,
                      source_field=field, names=(val,), kinds=(kind,))

    for auth in config.identity.auth_policies:
        current_source = auth
        current_parent = None
        aname = auth.name or (str(auth.policy_id) if auth.policy_id is not None else "<unnamed>")
        for field, names, kinds in (
            ("srcintf", auth.srcintf, policy_interface_like),
            ("srcaddr", auth.srcaddr, ipv4_address_like),
            ("dstaddr", auth.dstaddr, ipv4_address_like),
            ("srcaddr6", auth.srcaddr6, ipv6_address_like),
            ("dstaddr6", auth.dstaddr6, ipv6_address_like),
            ("service", (auth.service,) if auth.service else (), service_like),
            ("users", auth.users, (ReferenceKind.LOCAL_USER,)),
            ("groups", auth.groups, (ReferenceKind.USER_GROUP,)),
        ):
            check(source_kind="auth_policy", vdom=auth.vdom, source_name=aname,
                  source_field=field, names=names or (), kinds=kinds)

    for profile in config.security.dlp_profiles:
        current_source = profile
        current_parent = None
        for rule in profile.children:
            current_source = rule
            current_parent = profile
            current_parent_identity = None
            for field, kind in (("sensor", ReferenceKind.DLP_SENSOR), ("dictionary", ReferenceKind.DLP_DICTIONARY),
                                ("data_type", ReferenceKind.DLP_DATA_TYPE), ("filepattern", ReferenceKind.DLP_FILEPATTERN)):
                value = getattr(rule, field, None) or rule.values.get(field)
                if value:
                    check(source_kind="dlp_rule", vdom=owned_vdom(profile), source_name=f"{profile.name}:{rule.name}",
                          source_field=field, names=value if isinstance(value, (list, tuple)) else (value,), kinds=(kind,))
    builtin_data_types = {"keyword", "regex", "hex", "credit-card", "ssn-us"}
    for dependency in config.security.dlp_dependencies:
        current_source = dependency
        current_parent = None
        references = {
            "dlp sensor": (("dictionary", ReferenceKind.DLP_DICTIONARY), ("filepattern", ReferenceKind.DLP_FILEPATTERN), ("data_type", ReferenceKind.DLP_DATA_TYPE)),
            "dlp dictionary": (("data_type", ReferenceKind.DLP_DATA_TYPE),),
        }.get(dependency.source_path, ())
        for field, kind in references:
            value = getattr(dependency, field, None) or dependency.values.get(field)
            if value:
                check(source_kind="dlp_dependency", vdom=owned_vdom(dependency), source_name=dependency.name or "<unnamed>",
                      source_field=field, names=value if isinstance(value, (list, tuple)) else (value,), kinds=(kind,))
        if dependency.source_path == "dlp dictionary":
            for entry in dependency.children:
                current_source = entry
                current_parent = dependency
                current_parent_identity = None
                data_type = entry.values.get("type")
                if data_type and data_type not in builtin_data_types:
                    check(source_kind="dlp_dictionary_entry", vdom=owned_vdom(dependency), source_name=f"{dependency.name}:{entry.name}",
                          source_field="type", names=(data_type,), kinds=(ReferenceKind.DLP_DATA_TYPE,))

    for stitch in config.automation.automation_stitches:
        current_source = stitch
        current_parent = None
        scope = reference_scope_for(stitch)
        vdom = scope.vdom if scope.kind == "vdom" else "global" if scope.kind == "global" else None
        if stitch.trigger:
            check(source_kind="automation_stitch", vdom=vdom, source_name=stitch.name,
                  source_field="trigger", names=(stitch.trigger,), kinds=(ReferenceKind.AUTOMATION_TRIGGER,), scope=scope)
        for action in stitch.actions:
            current_source = action
            current_parent = stitch
            current_parent_identity = None
            if action.action:
                check(source_kind="automation_stitch", vdom=vdom, source_name=stitch.name,
                      source_field="action", names=(action.action,), kinds=(ReferenceKind.AUTOMATION_ACTION,), scope=scope)

    for proute in config.routing.policy_routes:
        current_source = proute
        current_parent = None
        rname = str(proute.seq_num) if proute.seq_num is not None else "<unnamed>"
        rkind = "policy_route6" if proute.address_family == "ipv6" else "policy_route"
        addr_kinds = ipv6_address_like if proute.address_family == "ipv6" else ipv4_address_like
        check(source_kind=rkind, vdom=proute.vdom, source_name=rname,
              source_field="input_device", names=proute.input_device, kinds=(ReferenceKind.INTERFACE,))
        if proute.output_device:
            check(source_kind=rkind, vdom=proute.vdom, source_name=rname,
                  source_field="output_device", names=(proute.output_device,), kinds=(ReferenceKind.INTERFACE, ReferenceKind.IPSEC_PHASE1))
        check(source_kind=rkind, vdom=proute.vdom, source_name=rname,
              source_field="srcaddr", names=proute.srcaddr, kinds=addr_kinds)
        check(source_kind=rkind, vdom=proute.vdom, source_name=rname,
              source_field="dstaddr", names=proute.dstaddr, kinds=addr_kinds)

    for luser in config.identity.local_users:
        current_source = luser
        current_parent = None
        for field, kind in (
            ("ldap_server", ReferenceKind.LDAP_SERVER),
            ("radius_server", ReferenceKind.RADIUS_SERVER),
            ("tacacs_server", ReferenceKind.TACACS_SERVER),
        ):
            val = getattr(luser, field, None)
            if val and index.objects.get(kind):
                check(source_kind="local_user", vdom=luser.vdom, source_name=luser.name,
                      source_field=field, names=(val,), kinds=(kind,))

    auth_server_kinds = tuple(
        k for k in (
            ReferenceKind.LDAP_SERVER,
            ReferenceKind.RADIUS_SERVER,
            ReferenceKind.TACACS_SERVER,
            ReferenceKind.SAML_SERVER,
        )
        if index.objects.get(k)
    )
    for ugroup in config.identity.user_groups:
        current_source = ugroup
        current_parent = None
        if auth_server_kinds:
            for match in ugroup.matches:
                current_source = match
                current_parent = ugroup
                current_parent_identity = None
                if match.server_name:
                    check(source_kind="user_group", vdom=ugroup.vdom, source_name=ugroup.name,
                          source_field="matches.server_name", names=(match.server_name,), kinds=auth_server_kinds)
        current_source = ugroup
        current_parent = None
        check(
            source_kind="user_group",
            vdom=ugroup.vdom,
            source_name=ugroup.name,
            source_field="members",
            names=ugroup.members or (),
            kinds=(ReferenceKind.FSSO_GROUP,),
            report_broken_reference=False,
            callback_enabled=False,
            condition_evidence=("fsso.user_group.members",),
        )

    for keytab in config.certificates.kerberos_keytabs:
        current_source = keytab
        current_parent = None
        if keytab.ldap_server and index.objects.get(ReferenceKind.LDAP_SERVER):
            check(source_kind="kerberos_keytab", vdom=keytab.vdom, source_name=keytab.name,
                  source_field="ldap_server", names=(keytab.ldap_server,), kinds=(ReferenceKind.LDAP_SERVER,))

    for vap in config.wireless.wireless_vaps:
        current_source = vap
        current_parent = None
        if index.objects.get(ReferenceKind.RADIUS_SERVER):
            for field in ("radius_server", "radius_mac_auth_server"):
                val = getattr(vap, field, None)
                if val:
                    check(source_kind="wireless_vap", vdom=vap.vdom, source_name=vap.name,
                          source_field=field, names=(val,), kinds=(ReferenceKind.RADIUS_SERVER,))
        check(source_kind="wireless_vap", vdom=vap.vdom, source_name=vap.name,
              source_field="usergroup", names=vap.usergroup, kinds=(ReferenceKind.USER_GROUP,))
        check(source_kind="wireless_vap", vdom=vap.vdom, source_name=vap.name,
              source_field="selected_usergroups", names=vap.selected_usergroups, kinds=(ReferenceKind.USER_GROUP,))
        check(source_kind="wireless_vap", vdom=vap.vdom, source_name=vap.name,
              source_field="address_group", names=vap.address_group, kinds=(ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP))

    for policy in config.identity.nac_policies:
        current_source = policy
        current_parent = None
        if policy.firewall_address:
            check(source_kind="nac_policy", vdom=policy.vdom, source_name=policy.name,
                  source_field="firewall_address", names=(policy.firewall_address,),
                  kinds=(ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP, ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6))
        if policy.user_group:
            check(source_kind="nac_policy", vdom=policy.vdom, source_name=policy.name,
                  source_field="user_group", names=(policy.user_group,),
                  kinds=(ReferenceKind.USER_GROUP,))

    if index.objects.get(ReferenceKind.WTP_PROFILE):
        for wtp in config.wireless.wireless_wtps:
            current_source = wtp
            current_parent = None
            if wtp.wtp_profile:
                check(source_kind="wireless_wtp", vdom=wtp.vdom, source_name=wtp.wtp_id,
                      source_field="wtp_profile", names=(wtp.wtp_profile,),
                      kinds=(ReferenceKind.WTP_PROFILE,))

    for port_policy in config.switching.switch_port_policies:
        current_source = port_policy
        current_parent = None
        if port_policy.qos_policy and index.objects.get(ReferenceKind.SWITCH_QOS_POLICY):
            check(source_kind="switch_port_policy", vdom=port_policy.vdom, source_name=port_policy.name,
                  source_field="qos_policy", names=(port_policy.qos_policy,),
                  kinds=(ReferenceKind.SWITCH_QOS_POLICY,))
        if port_policy.vlan_policy and index.objects.get(ReferenceKind.SWITCH_VLAN_POLICY):
            check(source_kind="switch_port_policy", vdom=port_policy.vdom, source_name=port_policy.name,
                  source_field="vlan_policy", names=(port_policy.vlan_policy,),
                  kinds=(ReferenceKind.SWITCH_VLAN_POLICY,))
        if port_policy.user_group and index.objects.get(ReferenceKind.USER_GROUP):
            check(source_kind="switch_port_policy", vdom=port_policy.vdom, source_name=port_policy.name,
                  source_field="user_group", names=port_policy.user_group,
                  kinds=(ReferenceKind.USER_GROUP,))

    for sw in config.switching.managed_switches:
        current_source = sw
        current_parent = None
        for port in sw.ports:
            current_source = port
            current_parent = sw
            current_parent_identity = None
            if port.lldp_profile and index.objects.get(ReferenceKind.SWITCH_LLDP_PROFILE):
                check(source_kind="managed_switch_port", vdom=sw.vdom, source_name=f"{sw.switch_id}:{port.port_name}",
                      source_field="lldp_profile", names=(port.lldp_profile,),
                      kinds=(ReferenceKind.SWITCH_LLDP_PROFILE,))
            if port.qos_policy and index.objects.get(ReferenceKind.SWITCH_QOS_POLICY):
                check(source_kind="managed_switch_port", vdom=sw.vdom, source_name=f"{sw.switch_id}:{port.port_name}",
                      source_field="qos_policy", names=(port.qos_policy,),
                      kinds=(ReferenceKind.SWITCH_QOS_POLICY,))
            if port.port_security_policy and index.objects.get(ReferenceKind.SWITCH_PORT_POLICY):
                check(source_kind="managed_switch_port", vdom=sw.vdom, source_name=f"{sw.switch_id}:{port.port_name}",
                      source_field="port_security_policy", names=(port.port_security_policy,),
                      kinds=(ReferenceKind.SWITCH_PORT_POLICY,))

    for sniffer in config.system.on_demand_sniffers:
        current_source = sniffer
        current_parent = None
        if sniffer.interface:
            check(source_kind="on_demand_sniffer", vdom=sniffer.vdom, source_name=sniffer.name,
                  source_field="interface", names=(sniffer.interface,), kinds=(ReferenceKind.INTERFACE,))

    # --------------------------------------------------------------
    # VPN
    # --------------------------------------------------------------

    for rule in config.identity.authentication_rules:
        current_source = rule
        current_parent = None
        for field in ("active_auth_method", "sso_auth_method"):
            scheme = getattr(rule, field)
            if scheme:
                check(source_kind="fortigate_auth_rules", vdom=rule.vdom, source_name=rule.name,
                      source_field=field, names=(scheme,), kinds=(ReferenceKind.AUTH_SCHEME,))

    for phase1 in config.vpn.ipsec_phase1:
        current_source = phase1
        current_parent = None
        for field, kinds in (
            ("authusrgrp", (ReferenceKind.USER_GROUP,)),
            ("ipv4_split_include", (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)),
            ("ipv4_split_exclude", (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)),
        ):
            target = getattr(phase1, field)
            if target:
                check(source_kind="ipsec_phase1", vdom=phase1.vdom, source_name=phase1.name,
                      source_field=field, names=(target,), kinds=kinds)
        if not phase1.interface:
            continue

        check(
            source_kind="ipsec_phase1",
            vdom=phase1.vdom,
            source_name=phase1.name,
            source_field="interface",
            names=(phase1.interface,),
            kinds=(
                ReferenceKind.INTERFACE,
            ),
        )

    for phase2 in config.vpn.ipsec_phase2:
        current_source = phase2
        current_parent = None
        if not phase2.phase1name:
            continue

        check(
            source_kind="ipsec_phase2",
            vdom=phase2.vdom,
            source_name=phase2.name,
            source_field="phase1name",
            names=(phase2.phase1name,),
            kinds=(
                ReferenceKind.IPSEC_PHASE1,
            ),
        )

    # --------------------------------------------------------------
    # SD-WAN
    # --------------------------------------------------------------

    for source_path, sdwan in chain(
        (("system sdwan", item) for item in config.network.sdwan_settings),
        (("system virtual-wan-link", item) for item in config.network.virtual_wan_links),
    ):
        sdwan_index = topology_context.sdwan_index(sdwan)
        settings_identity = FGSourceIdentity(
            source_scope("vdom", sdwan.vdom),
            source_path,
            getattr(sdwan, "source_key", None),
            tuple(getattr(sdwan, "source_parents", ()) or ()),
        )
        current_source = sdwan
        current_parent = None
        for member in sdwan.members:
            current_source = member
            current_parent = sdwan
            current_parent_identity = settings_identity
            source_name = (
                str(member.seq_num)
                if member.seq_num is not None
                else "<unknown>"
            )
            if member.interface:
                check(
                    source_kind="sdwan_member",
                    vdom=sdwan.vdom,
                    source_name=source_name,
                    source_field="interface",
                    names=(member.interface,),
                    kinds=(
                        ReferenceKind.INTERFACE,
                    ),
                )

            if member.zone:
                check(
                    source_kind="sdwan_member",
                    vdom=sdwan.vdom,
                    source_name=source_name,
                    source_field="zone",
                    names=(member.zone,),
                    kinds=(
                        ReferenceKind.SDWAN_ZONE,
                    ),
                )

        for health in sdwan.health_checks:
            current_source = health
            current_parent = sdwan
            current_parent_identity = settings_identity
            check(source_kind="sdwan_health_check", vdom=sdwan.vdom, source_name=health.name,
                  source_field="members", names=(str(n) for n in health.members or () if n != 0),
                  kinds=(ReferenceKind.SDWAN_MEMBER,))

        for service in sdwan.services:
            current_source = service
            current_parent = sdwan
            current_parent_identity = settings_identity
            for field, names, kind in (
                ("priority_members", (str(n) for n in service.priority_members or () if n != 0), ReferenceKind.SDWAN_MEMBER),
                ("priority_zone", service.priority_zone, ReferenceKind.SDWAN_ZONE),
                ("health_check", service.health_check, ReferenceKind.SDWAN_HEALTH_CHECK),
            ):
                check(source_kind="sdwan_rule", vdom=sdwan.vdom, source_name=str(service.id),
                      source_field=field, names=names, kinds=(kind,))
            for sla in service.sla:
                status, _ = resolve_sdwan_service_sla(sdwan, sla, index=sdwan_index)
                occurrences.append(
                    ReferenceOccurrence(
                        sequence=len(occurrences),
                        source_kind="sdwan_rule",
                        source_vdom=owned_vdom(sdwan),
                        source_name=str(service.id) if service.id is not None else "<unnamed>",
                        source_field="sla",
                        reference=f"{sla.health_check or '<missing>'} #{sla.id if sla.id is not None else '<missing ID>'}: {status}",
                        allowed_kinds=(ReferenceKind.SDWAN_HEALTH_CHECK_SLA,),
                        scope=source_scope("vdom", sdwan.vdom),
                        source_identity=context.identity_for(service),
                        source_parent_identity=settings_identity,
                        condition_evidence=("sdwan.service_sla.parent_scoped",),
                        rule_id="sdwan_rule.sla",
                        callback_enabled=False,
                        special_resolution_status=status,
                        source_object=service,
                        source_parent_object=sdwan,
                    )
                )

    for administrator in config.system.administrators:
        current_source = administrator
        current_parent = None
        if administrator.accprofile:
            check(
                source_kind="administrator",
                vdom="root",
                source_name=administrator.name,
                source_field="accprofile",
                names=(administrator.accprofile,),
                kinds=(ReferenceKind.ADMIN_PROFILE,),
            )
        if administrator.schedule:
            check(
                source_kind="administrator",
                vdom="root",
                source_name=administrator.name,
                source_field="schedule",
                names=(administrator.schedule,),
                kinds=schedule_like,
            )

    for route in config.routing.static_routes:
        current_source = route
        current_parent = None
        source_name = str(route.seq_num) if route.seq_num is not None else "<unknown>"
        if route.dstaddr:
            check(
                source_kind="static_route6" if route.address_family == "ipv6" else "static_route",
                vdom=route.vdom,
                source_name=source_name,
                source_field="dstaddr",
                names=(route.dstaddr,),
                kinds=(
                    (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)
                    if route.address_family == "ipv6"
                    else (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)
                ),
            )
        if route.device:
            check(
                source_kind="static_route6" if route.address_family == "ipv6" else "static_route",
                vdom=route.vdom,
                source_name=source_name,
                source_field="device",
                names=(route.device,),
                kinds=(ReferenceKind.INTERFACE, ReferenceKind.IPSEC_PHASE1),
            )
        check(
            source_kind="static_route6" if route.address_family == "ipv6" else "static_route",
            vdom=route.vdom,
            source_name=source_name,
            source_field="sdwan_zone",
            names=route.sdwan_zone,
            kinds=(ReferenceKind.SDWAN_ZONE,),
        )

    for phase2 in config.vpn.ipsec_policy_phase2:
        current_source = phase2
        current_parent = None
        if phase2.phase1name:
            check(
                source_kind="ipsec_policy_phase2", vdom=phase2.vdom, source_name=phase2.name,
                source_field="phase1name", names=(phase2.phase1name,),
                kinds=(ReferenceKind.IPSEC_POLICY_PHASE1,),
            )

    for server in ipv4_dhcp_servers(config):
        current_source = server
        current_parent = None
        if server.interface:
            check(
                source_kind="dhcp_server",
                vdom=server.vdom,
                source_name=str(server.id),
                source_field="interface",
                names=(server.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )

    for group in ipv6_vip_groups(config):
        current_source = group
        current_parent = None
        check(
            source_kind="vip_group6", vdom=group.vdom, source_name=group.name,
            source_field="members", names=group.members, kinds=(ReferenceKind.VIP6,),
        )

    for vip in ipv4_vips(config):
        current_source = vip
        current_parent = None
        if vip.extintf:
            check(
                source_kind="vip", vdom=vip.vdom, source_name=vip.name,
                source_field="extintf", names=(vip.extintf,),
                kinds=(ReferenceKind.INTERFACE,),
            )
        check(
            source_kind="vip", vdom=vip.vdom, source_name=vip.name,
            source_field="extaddr", names=vip.extaddr,
            kinds=(ReferenceKind.ADDRESS,),
        )
        if vip.mapped_addr:
            check(
                source_kind="vip", vdom=vip.vdom, source_name=vip.name,
                source_field="mapped_addr", names=(vip.mapped_addr,),
                kinds=(ReferenceKind.ADDRESS,),
            )
        check(
            source_kind="vip", vdom=vip.vdom, source_name=vip.name,
            source_field="service", names=vip.service, kinds=service_like,
        )
        for server in vip.realservers:
            current_source = server
            current_parent = vip
            current_parent_identity = None
            if server.address:
                check(
                    source_kind="vip", vdom=vip.vdom, source_name=vip.name,
                    source_field=f"realservers[{server.id}].address",
                    names=(server.address,), kinds=(ReferenceKind.ADDRESS,),
                )
            if server.monitor and index.objects.get(ReferenceKind.LDB_MONITOR):
                check(
                    source_kind="vip", vdom=vip.vdom, source_name=vip.name,
                    source_field=f"realservers[{server.id}].monitor",
                    names=server.monitor, kinds=(ReferenceKind.LDB_MONITOR,),
                )
        current_source = vip
        current_parent = None
        if vip.monitor and index.objects.get(ReferenceKind.LDB_MONITOR):
            check(
                source_kind="vip", vdom=vip.vdom, source_name=vip.name,
                source_field="monitor", names=vip.monitor, kinds=(ReferenceKind.LDB_MONITOR,),
            )

    for group in ipv4_vip_groups(config):
        current_source = group
        current_parent = None
        if group.interface:
            check(
                source_kind="vip_group", vdom=group.vdom, source_name=group.name,
                source_field="interface", names=(group.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )

    return tuple(occurrences)
