"""Domain rules for identity references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind
from ..resolver import resolve_scoped_reference


def resolve_auth_schemes(index, rule) -> dict[str, str]:
    """Resolve configured auth-scheme selectors on one authentication rule."""
    return {
        field: resolve_scoped_reference(
            index,
            kind=ReferenceKind.AUTH_SCHEME,
            vdom=rule.vdom,
            name=getattr(rule, field),
        )[0]
        for field in ("active_auth_method", "sso_auth_method")
        if getattr(rule, field)
    }


def enumerate_local_users(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for luser in config.identity.local_users:
        builder.set_source(luser)
        for field, kind in (
            ("ldap_server", ReferenceKind.LDAP_SERVER),
            ("radius_server", ReferenceKind.RADIUS_SERVER),
            ("tacacs_server", ReferenceKind.TACACS_SERVER),
        ):
            val = getattr(luser, field, None)
            if val and index.has_kind(kind):
                check(
                    source_kind="local_user",
                    vdom=luser.vdom,
                    source_name=luser.name,
                    source_field=field,
                    names=(val,),
                    kinds=(kind,),
                )


def enumerate_user_groups(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    auth_server_kinds = tuple(
        k
        for k in (
            ReferenceKind.LDAP_SERVER,
            ReferenceKind.RADIUS_SERVER,
            ReferenceKind.TACACS_SERVER,
            ReferenceKind.SAML_SERVER,
        )
        if index.has_kind(k)
    )

    for ugroup in config.identity.user_groups:
        builder.set_source(ugroup)
        if auth_server_kinds:
            for match in ugroup.matches:
                builder.set_source(match, parent=ugroup)
                if match.server_name:
                    check(
                        source_kind="user_group",
                        vdom=ugroup.vdom,
                        source_name=ugroup.name,
                        source_field="matches.server_name",
                        names=(match.server_name,),
                        kinds=auth_server_kinds,
                    )
        builder.set_source(ugroup)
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


def enumerate_kerberos_keytabs(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for keytab in config.certificates.kerberos_keytabs:
        builder.set_source(keytab)
        if keytab.ldap_server and index.has_kind(ReferenceKind.LDAP_SERVER):
            check(
                source_kind="kerberos_keytab",
                vdom=keytab.vdom,
                source_name=keytab.name,
                source_field="ldap_server",
                names=(keytab.ldap_server,),
                kinds=(ReferenceKind.LDAP_SERVER,),
            )


def enumerate_nac_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for policy in config.identity.nac_policies:
        builder.set_source(policy)
        if policy.firewall_address:
            check(
                source_kind="nac_policy",
                vdom=policy.vdom,
                source_name=policy.name,
                source_field="firewall_address",
                names=(policy.firewall_address,),
                kinds=(
                    ReferenceKind.ADDRESS,
                    ReferenceKind.ADDRESS_GROUP,
                    ReferenceKind.ADDRESS6,
                    ReferenceKind.ADDRESS_GROUP6,
                ),
            )
        if policy.user_group:
            check(
                source_kind="nac_policy",
                vdom=policy.vdom,
                source_name=policy.name,
                source_field="user_group",
                names=(policy.user_group,),
                kinds=(ReferenceKind.USER_GROUP,),
            )


def enumerate_authentication_rules(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for rule in config.identity.authentication_rules:
        builder.set_source(rule)
        for field in ("active_auth_method", "sso_auth_method"):
            scheme = getattr(rule, field)
            if scheme:
                check(
                    source_kind="fortigate_auth_rules",
                    vdom=rule.vdom,
                    source_name=rule.name,
                    source_field=field,
                    names=(scheme,),
                    kinds=(ReferenceKind.AUTH_SCHEME,),
                )
