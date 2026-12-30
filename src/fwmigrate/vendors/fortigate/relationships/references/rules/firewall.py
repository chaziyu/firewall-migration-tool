"""Domain rules for firewall references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ....model.common.scope import FGSourceScope, source_scope
from ..models import ReferenceKind
from ..resolver import resolve_scoped_reference


def resolve_proxy_address_refs(index, policy) -> dict[str, object]:
    """Resolve proxy-policy address selectors with the existing family rules."""
    def resolve(name, kinds):
        if policy.vdom is None:
            return "Scope not established"
        results = [
            resolve_scoped_reference(index, kind=kind, vdom=policy.vdom, name=name)[0]
            for kind in kinds
        ]
        if "Ambiguous" in results or results.count("Resolved") > 1:
            return "Ambiguous"
        if "Resolved" in results or index.resolve_any(vdom=policy.vdom, name=name, kinds=kinds):
            return "Resolved"
        return "Missing from source (backup may be incomplete)"

    source_kinds = (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP, ReferenceKind.PROXY_ADDRESS)
    destination_kinds = (*source_kinds, ReferenceKind.VIP, ReferenceKind.VIP_GROUP)
    return {
        "srcaddr": {name: resolve(name, source_kinds) for name in policy.srcaddr},
        "dstaddr": {name: resolve(name, destination_kinds) for name in policy.dstaddr},
    }


def enumerate_firewall_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    context = builder.context
    index = builder.index
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    ipv6_address_like = builder.ipv6_address_like
    destination_address_like = builder.destination_address_like
    service_like = builder.service_like
    schedule_like = builder.schedule_like
    for policy in config.firewall.firewall_policies:
        builder.set_source(policy)
        source_name = policy.name or (
            str(policy.policy_id) if policy.policy_id is not None else "<unnamed>"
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

        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="users",
            names=policy.users or (),
            kinds=(ReferenceKind.LOCAL_USER,),
        )
        check(
            source_kind="policy",
            vdom=policy.vdom,
            source_name=source_name,
            source_field="groups",
            names=policy.groups or (),
            kinds=(ReferenceKind.USER_GROUP,),
        )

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
            kinds=(ReferenceKind.IP_POOL,),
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
                kinds=(ReferenceKind.PROFILE_GROUP,),
            )

        if policy.ips_sensor:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="ips_sensor",
                names=(policy.ips_sensor,),
                kinds=(ReferenceKind.IPS_SENSOR,),
            )

        if policy.profile_protocol_options:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="profile_protocol_options",
                names=(policy.profile_protocol_options,),
                kinds=(ReferenceKind.PROTOCOL_OPTIONS,),
            )
        for field in ("traffic_shaper", "traffic_shaper_reverse"):
            shaper = getattr(policy, field)
            if shaper:
                check(
                    source_kind="policy",
                    vdom=policy.vdom,
                    source_name=source_name,
                    source_field=field,
                    names=(shaper,),
                    kinds=(ReferenceKind.TRAFFIC_SHAPER,),
                )
        if policy.per_ip_shaper:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="per_ip_shaper",
                names=(policy.per_ip_shaper,),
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
            if val and index.has_kind(kind):
                check(
                    source_kind="policy",
                    vdom=policy.vdom,
                    source_name=source_name,
                    source_field=field,
                    names=(val,),
                    kinds=(kind,),
                )

        dlp_profile = policy.dlp_profile or policy.raw_extra.get(
            "dlp-profile", policy.raw_extra.get("dlp_profile")
        )
        if dlp_profile:
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field="dlp_profile",
                names=(dlp_profile,) if isinstance(dlp_profile, str) else dlp_profile,
                kinds=(ReferenceKind.DLP_PROFILE,),
            )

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
                ).status.value
                != "Resolved"
                and context.resolve_query(
                    scope=FGSourceScope(kind="global"),
                    name=name,
                    kinds=(ReferenceKind.INTERNET_SERVICE_NAME,),
                ).status.value
                != "Resolved"
            )
            check(
                source_kind="policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field=isdb_field,
                names=unresolved_isdb,
                kinds=(ReferenceKind.INTERNET_SERVICE_NAME,),
            )


def enumerate_shaping_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    destination_address_like = builder.destination_address_like
    service_like = builder.service_like
    schedule_like = builder.schedule_like
    for policy in config.network.shaping_policies:
        builder.set_source(policy)
        source_name = (
            str(policy.policy_id) if policy.policy_id is not None else "<unnamed>"
        )
        for field, names, kinds in (
            ("srcintf", policy.srcintf, policy_interface_like),
            ("dstintf", policy.dstintf, policy_interface_like),
            ("srcaddr", policy.srcaddr, ipv4_address_like),
            ("dstaddr", policy.dstaddr, destination_address_like),
            ("service", policy.service, service_like),
            ("schedule", (policy.schedule,) if policy.schedule else (), schedule_like),
            (
                "traffic_shaper",
                (policy.traffic_shaper,) if policy.traffic_shaper else (),
                (ReferenceKind.TRAFFIC_SHAPER,),
            ),
            (
                "traffic_shaper_reverse",
                (policy.traffic_shaper_reverse,)
                if policy.traffic_shaper_reverse
                else (),
                (ReferenceKind.TRAFFIC_SHAPER,),
            ),
            (
                "per_ip_shaper",
                (policy.per_ip_shaper,) if policy.per_ip_shaper else (),
                (ReferenceKind.PER_IP_SHAPER,),
            ),
        ):
            check(
                source_kind="shaping_policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field=field,
                names=names,
                kinds=kinds,
            )


def enumerate_dos_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    destination_address_like = builder.destination_address_like
    service_like = builder.service_like
    for policy in config.firewall.dos_policies:
        builder.set_source(policy)
        source_name = (
            str(policy.policy_id) if policy.policy_id is not None else "<unnamed>"
        )
        for field, names, kinds in (
            ("interface", policy.interface, policy_interface_like),
            ("srcaddr", policy.srcaddr, ipv4_address_like),
            ("dstaddr", policy.dstaddr, destination_address_like),
            ("service", policy.service, service_like),
        ):
            check(
                source_kind="dos_policy",
                vdom=policy.vdom,
                source_name=source_name,
                source_field=field,
                names=names,
                kinds=kinds,
            )


def enumerate_proxy_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    ipv6_address_like = builder.ipv6_address_like
    destination_address_like = builder.destination_address_like
    service_like = builder.service_like
    schedule_like = builder.schedule_like
    for proxy in config.firewall.proxy_policies:
        builder.set_source(proxy)
        pname = proxy.name or (
            str(proxy.policy_id) if proxy.policy_id is not None else "<unnamed>"
        )
        for field, names, kinds in (
            ("srcintf", proxy.srcintf, policy_interface_like),
            ("dstintf", proxy.dstintf, policy_interface_like),
            (
                "srcaddr",
                proxy.srcaddr,
                (*ipv4_address_like, ReferenceKind.PROXY_ADDRESS),
            ),
            (
                "dstaddr",
                proxy.dstaddr,
                (*destination_address_like, ReferenceKind.PROXY_ADDRESS),
            ),
            ("srcaddr6", proxy.srcaddr6, ipv6_address_like),
            ("dstaddr6", proxy.dstaddr6, ipv6_address_like),
            ("service", proxy.service, service_like),
            ("users", proxy.users, (ReferenceKind.LOCAL_USER,)),
            ("groups", proxy.groups, (ReferenceKind.USER_GROUP,)),
            ("poolname", proxy.poolname, (ReferenceKind.IP_POOL,)),
        ):
            check(
                source_kind="proxy_policy",
                vdom=proxy.vdom,
                source_name=pname,
                source_field=field,
                names=names or (),
                kinds=kinds,
            )
        if proxy.schedule:
            check(
                source_kind="proxy_policy",
                vdom=proxy.vdom,
                source_name=pname,
                source_field="schedule",
                names=(proxy.schedule,),
                kinds=schedule_like,
            )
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
            if val and (
                not gated
                or index.has_kind(kind)
                or kind == ReferenceKind.DLP_PROFILE
            ):
                check(
                    source_kind="proxy_policy",
                    vdom=proxy.vdom,
                    source_name=pname,
                    source_field=field,
                    names=(val,),
                    kinds=(kind,),
                )
