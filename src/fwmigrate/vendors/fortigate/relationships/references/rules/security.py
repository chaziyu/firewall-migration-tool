"""Domain rules for security references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind
from ..scope import owned_vdom


def enumerate_profile_groups(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for group in config.security.profile_groups:
        builder.set_source(group)
        if group.ips_sensor:
            check(
                source_kind="profile_group",
                vdom=group.vdom,
                source_name=group.name,
                source_field="ips_sensor",
                names=(group.ips_sensor,),
                kinds=(ReferenceKind.IPS_SENSOR,),
            )
        if group.profile_protocol_options:
            check(
                source_kind="profile_group",
                vdom=group.vdom,
                source_name=group.name,
                source_field="profile_protocol_options",
                names=(group.profile_protocol_options,),
                kinds=(ReferenceKind.PROTOCOL_OPTIONS,),
            )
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
                check(
                    source_kind="profile_group",
                    vdom=group.vdom,
                    source_name=group.name,
                    source_field=field,
                    names=(val,),
                    kinds=(kind,),
                )


def enumerate_auth_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    ipv6_address_like = builder.ipv6_address_like
    service_like = builder.service_like
    for auth in config.identity.auth_policies:
        builder.set_source(auth)
        aname = auth.name or (
            str(auth.policy_id) if auth.policy_id is not None else "<unnamed>"
        )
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
            check(
                source_kind="auth_policy",
                vdom=auth.vdom,
                source_name=aname,
                source_field=field,
                names=names or (),
                kinds=kinds,
            )


def enumerate_dlp_profiles_and_dependencies(
    builder: ReferenceOccurrenceBuilder,
) -> None:
    config = builder.config
    check = builder.check
    for profile in config.security.dlp_profiles:
        builder.set_source(profile)
        for rule in profile.children:
            builder.set_source(rule, parent=profile)
            for field, kind in (
                ("sensor", ReferenceKind.DLP_SENSOR),
                ("dictionary", ReferenceKind.DLP_DICTIONARY),
                ("data_type", ReferenceKind.DLP_DATA_TYPE),
                ("filepattern", ReferenceKind.DLP_FILEPATTERN),
            ):
                value = getattr(rule, field, None) or rule.values.get(field)
                if value:
                    check(
                        source_kind="dlp_rule",
                        vdom=owned_vdom(profile),
                        source_name=f"{profile.name}:{rule.name}",
                        source_field=field,
                        names=value if isinstance(value, (list, tuple)) else (value,),
                        kinds=(kind,),
                    )

    builtin_data_types = {"keyword", "regex", "hex", "credit-card", "ssn-us"}

    for dependency in config.security.dlp_dependencies:
        builder.set_source(dependency)
        references = {
            "dlp sensor": (
                ("dictionary", ReferenceKind.DLP_DICTIONARY),
                ("filepattern", ReferenceKind.DLP_FILEPATTERN),
                ("data_type", ReferenceKind.DLP_DATA_TYPE),
            ),
            "dlp dictionary": (("data_type", ReferenceKind.DLP_DATA_TYPE),),
        }.get(dependency.source_path, ())
        for field, kind in references:
            value = getattr(dependency, field, None) or dependency.values.get(field)
            if value:
                check(
                    source_kind="dlp_dependency",
                    vdom=owned_vdom(dependency),
                    source_name=dependency.name or "<unnamed>",
                    source_field=field,
                    names=value if isinstance(value, (list, tuple)) else (value,),
                    kinds=(kind,),
                )
        if dependency.source_path == "dlp dictionary":
            for entry in dependency.children:
                builder.set_source(entry, parent=dependency)
                data_type = entry.values.get("type")
                if data_type and data_type not in builtin_data_types:
                    check(
                        source_kind="dlp_dictionary_entry",
                        vdom=owned_vdom(dependency),
                        source_name=f"{dependency.name}:{entry.name}",
                        source_field="type",
                        names=(data_type,),
                        kinds=(ReferenceKind.DLP_DATA_TYPE,),
                    )
