"""PAN-OS identity domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.identity.authentication import (
    PANAuthenticationProfile,
    PANAuthenticationSequence,
    PANKerberosServerProfile,
    PANLDAPServerProfile,
    PANMFAServerProfile,
    PANRadiusServerProfile,
    PANSAMLIdPServerProfile,
    PANTACPlusServerProfile,
)
from fwmigrate.vendors.palo_alto.model.identity.users import (
    PANDynamicUserGroup,
    PANGroupMapping,
    PANLocalUser,
    PANLocalUserGroup,
    PANUserIDAgent,
    PANUserIDSetting,
)

from ...sanitization import sanitize_panos_attributes
from ..common import extract_named, extract_structured, structured_xml_capture
from ..registry import section_spec
from .mfa import extract_mfa_server


def _user_id_setting_extractor(setting_type: str):
    def extract(el, p, c, o, s):
        return PANUserIDSetting(
            name=setting_type,
            setting_type=setting_type,
            source_path="/".join(p),
            scope=c.scope,
            source_order=o,
            settings=sanitize_panos_attributes(structured_xml_capture(el)) if len(el) else None,
            raw_extra={},
            explicit_fields={"setting_type", "settings"} if len(el) else {"setting_type"},
        )

    return extract


_LOCAL_USER_EXTRACTOR = extract_named(PANLocalUser, secret_fields=("password_configured",))
_LOCAL_USER_GROUP_EXTRACTOR = extract_named(PANLocalUserGroup)

SECTIONS = (
    section_spec(
        "local_user",
        (("local-user", "entry"),),
        "identity.local_users",
        model_type=PANLocalUser,
        scalar=("disabled", "password"),
        extractor=_LOCAL_USER_EXTRACTOR,
    ),
    section_spec(
        "local_user_database",
        (("local-user-database", "user", "entry"),),
        "identity.local_users",
        model_type=PANLocalUser,
        scalar=("disabled", "phash", "password"),
        field_map={"phash": "password_configured"},
        extractor=_LOCAL_USER_EXTRACTOR,
    ),
    section_spec(
        "local_user_group",
        (("local-user-database", "user-group", "entry"),),
        "identity.local_user_groups",
        model_type=PANLocalUserGroup,
        members=("user",),
        field_map={"user": "members"},
        extractor=_LOCAL_USER_GROUP_EXTRACTOR,
    ),
    section_spec(
        "local_user_group_compat",
        (("local-user-group", "entry"),),
        "identity.local_user_groups",
        model_type=PANLocalUserGroup,
        members=("members",),
        extractor=_LOCAL_USER_GROUP_EXTRACTOR,
    ),
    section_spec(
        "group_mapping",
        (("group-mapping", "entry"),),
        "identity.group_mappings",
        model_type=PANGroupMapping,
        scalar=(
            "server-profile", "disabled", "use-ldap-for-serialno-check", "ldap-serial-number-check",
            "use-modify-timestamp", "limited-group-search", "nested-group-level",
            "alternate-user-name-1", "alternate-user-name-2", "alternate-user-name-3",
            "last-modify-attr", "last-modify-attribute",
        ),
        members=(
            "group-object", "group-member", "group-name", "user-object", "user-name",
            "user-email", "group-email", "container-object", "group-include-list",
            "group-object-attributes", "group-member-attributes", "group-name-attributes",
            "user-object-attributes", "user-name-attributes", "user-email-attributes",
            "group-email-attributes", "container-object-attributes",
            "alternate-username-1", "alternate-username-2", "alternate-username-3",
        ),
        field_map={
            "server-profile": "server_profile", "use-ldap-for-serialno-check": "ldap_serial_number_check",
            "use-modify-timestamp": "use_modify_timestamp", "limited-group-search": "limited_group_search",
            "nested-group-level": "nested_group_level", "alternate-user-name-1": "alternate_username_1",
            "alternate-user-name-2": "alternate_username_2", "alternate-user-name-3": "alternate_username_3",
            "last-modify-attr": "last_modify_attribute", "group-object": "group_object_attributes",
            "group-member": "group_member_attributes", "group-name": "group_name_attributes",
            "user-object": "user_object_attributes", "user-name": "user_name_attributes",
            "user-email": "user_email_attributes", "group-email": "group_email_attributes",
            "container-object": "container_object_attributes", "group-include-list": "group_include_list",
        },
        extractor=extract_named(PANGroupMapping),
    ),
    section_spec(
        "dynamic_user_group",
        (("dynamic-user-group", "entry"),),
        "identity.dynamic_user_groups",
        model_type=PANDynamicUserGroup,
        scalar=("filter", "description"),
        members=("tag",),
        field_map={"tag": "tags"},
        extractor=extract_named(PANDynamicUserGroup),
    ),
    section_spec(
        "authentication_profile",
        (("authentication-profile", "entry"),),
        "identity.authentication_profiles",
        model_type=PANAuthenticationProfile,
        members=("allow-list",),
        scalar=("username-modifier", "user-domain"),
        nested=("method", "single-sign-on", "lockout", "multi-factor-auth"),
        field_map={
            "allow-list": "allow_list", "username-modifier": "username_modifier",
            "user-domain": "user_domain", "single-sign-on": "single_sign_on",
            "multi-factor-auth": "multi_factor_auth",
        },
        extractor=extract_structured(
            PANAuthenticationProfile,
            dict_fields={
                "method": "method",
                "single-sign-on": "single_sign_on",
                "lockout": "lockout",
                "multi-factor-auth": "multi_factor_auth",
            },
        ),
    ),
    section_spec(
        "authentication_sequence",
        (("authentication-sequence", "entry"),),
        "identity.authentication_sequences",
        model_type=PANAuthenticationSequence,
        members=("authentication-profiles",),
        scalar=("use-domain-find-profile",),
        field_map={"authentication-profiles": "authentication_profiles", "use-domain-find-profile": "use_domain_find_profile"},
        extractor=extract_named(PANAuthenticationSequence),
    ),
    section_spec(
        "radius_server_profile",
        (("server-profile", "radius", "entry"),),
        "identity.radius_server_profiles",
        model_type=PANRadiusServerProfile,
        scalar=("timeout", "retries"),
        nested=("protocol", "server"),
        field_map={"server": "servers"},
        extractor=extract_structured(
            PANRadiusServerProfile,
            dict_fields={"protocol": "protocol"},
            entry_list_fields={"server": "servers"},
            secret_fields=("secret_configured",),
            secret_paths={"secret_configured": ("server/entry/secret", "secret")},
        ),
    ),
    section_spec(
        "ldap_server_profile",
        (("server-profile", "ldap", "entry"),),
        "identity.ldap_server_profiles",
        model_type=PANLDAPServerProfile,
        scalar=("ldap-type", "ssl", "verify-server-certificate", "base", "bind-dn", "bind-password", "bind-timelimit", "timelimit"),
        nested=("server",),
        field_map={
            "ldap-type": "ldap_type", "verify-server-certificate": "verify_server_certificate",
            "bind-dn": "bind_dn", "bind-password": "bind_password_configured",
            "bind-timelimit": "bind_timelimit", "server": "servers",
        },
        extractor=extract_structured(
            PANLDAPServerProfile,
            entry_list_fields={"server": "servers"},
            secret_fields=("bind_password_configured",),
            secret_paths={"bind_password_configured": ("bind-password",)},
        ),
    ),
    section_spec(
        "tacplus_server_profile",
        (("server-profile", "tacplus", "entry"),),
        "identity.tacplus_server_profiles",
        model_type=PANTACPlusServerProfile,
        scalar=("protocol", "timeout", "use-single-connection"),
        nested=("server",),
        field_map={"server": "servers", "use-single-connection": "use_single_connection"},
        extractor=extract_structured(
            PANTACPlusServerProfile,
            entry_list_fields={"server": "servers"},
            secret_fields=("secret_configured",),
            secret_paths={"secret_configured": ("server/entry/secret", "secret")},
        ),
    ),
    section_spec(
        "kerberos_server_profile",
        (("server-profile", "kerberos", "entry"),),
        "identity.kerberos_server_profiles",
        model_type=PANKerberosServerProfile,
        nested=("server",),
        field_map={"server": "servers"},
        extractor=extract_structured(PANKerberosServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "saml_idp_server_profile",
        (("server-profile", "saml-idp", "entry"),),
        "identity.saml_idp_server_profiles",
        model_type=PANSAMLIdPServerProfile,
        scalar=("entity-id", "sso-url", "slo-url", "sso-binding", "slo-binding", "certificate", "max-clock-skew"),
        field_map={
            "entity-id": "entity_id", "sso-url": "sso_url", "slo-url": "slo_url",
            "sso-binding": "sso_binding", "slo-binding": "slo_binding", "max-clock-skew": "max_clock_skew",
        },
        extractor=extract_named(PANSAMLIdPServerProfile),
    ),
    section_spec(
        "mfa_server_profile",
        (("server-profile", "mfa", "entry"),),
        "identity.mfa_server_profiles",
        model_type=PANMFAServerProfile,
        scalar=("mfa-vendor-type",),
        nested=("mfa-config",),
        field_map={"mfa-vendor-type": "mfa_vendor_type", "mfa-config": "mfa_config"},
        extractor=extract_mfa_server,
    ),
    section_spec(
        "user_id_agent",
        (("user-id-agent", "entry"),),
        "identity.user_id_agents",
        model_type=PANUserIDAgent,
        scalar=("host", "port", "disabled", "ntlm-auth", "ldap-proxy"),
        field_map={"ntlm-auth": "ntlm_auth", "ldap-proxy": "ldap_proxy"},
        extractor=extract_named(PANUserIDAgent),
    ),
    section_spec(
        "user_identification",
        (("vsys", "entry", "user-identification"),),
        "identity.user_id_settings",
        model_type=PANUserIDSetting,
        extractor=_user_id_setting_extractor("user-identification"),
    ),
    section_spec(
        "user_id_collector",
        (("vsys", "entry", "user-id-collector"),),
        "identity.user_id_settings",
        model_type=PANUserIDSetting,
        extractor=_user_id_setting_extractor("user-id-collector"),
    ),
)
