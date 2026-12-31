"""FortiGate identity section declarations."""

from fwmigrate.vendors.fortigate.extraction.identity.authentication import (
    extract_auth_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.forticlient import (
    extract_forticlient_ems_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.fortitoken import (
    extract_fortitokens,
)
from fwmigrate.vendors.fortigate.extraction.identity.nac import extract_nac_settings
from fwmigrate.vendors.fortigate.extraction.identity.servers import (
    extract_fsso_pollings,
    extract_fsso_servers,
    extract_radius_servers,
    extract_tacacs_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.user import (
    extract_guest_users,
    extract_user_configuration,
)
from fwmigrate.vendors.fortigate.model.identity.authentication import (
    FGAuthenticationRule,
    FGAuthenticationScheme,
)
from fwmigrate.vendors.fortigate.model.identity.ldap import FGLDAPServer
from fwmigrate.vendors.fortigate.model.identity.nac import FGNACPolicy
from fwmigrate.vendors.fortigate.model.identity.password_policy import (
    FGPasswordPolicy,
    FGSystemPasswordPolicy,
)
from fwmigrate.vendors.fortigate.model.identity.saml import FGSAMLServer
from fwmigrate.vendors.fortigate.model.identity.user import FGUserSettings

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="authentication scheme",
        cli_fields=(
            "method",
            "user-database",
        ),
        destination=("identity", "authentication_schemes"),
        inventory_order=4,
        model=FGAuthenticationScheme,
        merge_repeated=True,
        order=(24, 0),
    )
)

register_section(
    SectionSpec(
        path="authentication rule",
        cli_fields=(
            "active-auth-method",
            "dstaddr",
            "protocol",
            "srcaddr",
            "srcintf",
            "sso-auth-method",
            "status",
        ),
        destination=("identity", "authentication_rules"),
        inventory_order=5,
        model=FGAuthenticationRule,
        merge_repeated=True,
        order=(23, 0),
    )
)

register_section(
    SectionSpec(
        path="user nac-policy",
        cli_fields=(
            "assign-vlan",
            "category",
            "description",
            "ems-tag",
            "family",
            "firewall-address",
            "fortivoice-tag",
            "host",
            "hw-vendor",
            "hw-version",
            "mac",
            "match-period",
            "match-type",
            "matched-devices",
            "os",
            "src",
            "ssid-policy",
            "status",
            "sw-version",
            "switch-fortilink",
            "switch-group",
            "switch-mac-policy",
            "type",
            "user",
            "user-group",
        ),
        cli_overrides=field_shapes(
            lists=("severity",),
        ),
        destination=("identity", "nac_policies"),
        inventory_order=51,
        filter_field="source_path",
        filter_value="user nac-policy",
        model=FGNACPolicy,
        merge_repeated=True,
        order=(26, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller nac-settings",
        cli_overrides=field_shapes(
            scalars=(
                "assign-vlan",
                "auto-auth",
                "bounce-nac-port",
                "description",
                "hw-vendor",
                "link-down-flush",
                "mode",
                "name",
                "onboarding-vlan",
                "status",
            ),
            integers=(
                "inactive-timer",
                "matched-devices",
            ),
        ),
        destination=("identity", "nac_policies"),
        identity=None,
        inventory_order=52,
        filter_field="source_path",
        filter_value="switch-controller nac-settings",
        handler=extract_nac_settings,
        order=(27, 0),
    )
)

register_section(
    SectionSpec(
        path="user local",
        cli_overrides=field_shapes(
            scalars=(
                "auth-concurrent-override",
                "email-to",
                "fortitoken",
                "ldap-server",
                "passwd-policy",
                "passwd-time",
                "ppk-identity",
                "qkd-profile",
                "radius-server",
                "sms-custom-server",
                "sms-phone",
                "sms-server",
                "status",
                "tacacs+-server",
                "two-factor",
                "two-factor-authentication",
                "two-factor-notification",
                "type",
                "username-sensitivity",
                "workstation",
            ),
            integers=(
                "auth-concurrent-value",
                "authtimeout",
                "id",
            ),
        ),
        destination=("identity", "local_users"),
        inventory_order=162,
        handler=extract_user_configuration,
        order=(132, 0),
    )
)

register_section(
    SectionSpec(
        path="user group",
        cli_overrides=field_shapes(
            scalars=(
                "auth-concurrent-override",
                "group-type",
            ),
            lists=("member",),
            integers=(
                "auth-concurrent-value",
                "authtimeout",
                "id",
            ),
        ),
        destination=("identity", "user_groups"),
        inventory_order=163,
        owner="user local",
    )
)

register_section(
    SectionSpec(
        path="user adgrp",
        cli_overrides=field_shapes(
            scalars=(
                "connector-source",
                "server-name",
            ),
            integers=("id",),
        ),
        destination=("identity", "fsso_groups"),
        inventory_order=164,
        owner="user local",
    )
)

register_section(
    SectionSpec(
        path="user group match",
        cli_overrides=field_shapes(
            scalars=(
                "group-name",
                "server-name",
            ),
        ),
        destination=("identity", "user_groups"),
        identity="id",
        inventory_order=165,
        nested_fields=("matches",),
        parent_fields=("name",),
        owner="user local",
    )
)

register_section(
    SectionSpec(
        path="user group guest",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "email",
                "expiration",
                "mobile-phone",
                "name",
                "sponsor",
                "user-id",
            ),
        ),
        destination=("identity", "user_groups"),
        identity="id",
        inventory_order=166,
        nested_fields=("guests",),
        parent_fields=("name",),
        owner="user local",
    )
)

register_section(
    SectionSpec(
        path="firewall auth-policy",
        cli_overrides=field_shapes(
            scalars=(
                "active-auth-method",
                "comments",
                "dstaddr-negate",
                "http-auth-type",
                "name",
                "service",
                "srcaddr-negate",
                "sso-auth-method",
                "status",
                "web-auth-cookie",
            ),
            lists=(
                "dstaddr",
                "dstaddr6",
                "groups",
                "srcaddr",
                "srcaddr6",
                "srcintf",
                "users",
            ),
        ),
        destination=("identity", "auth_policies"),
        identity="policy_id",
        inventory_order=232,
        handler=extract_auth_policies,
        order=(73, 0),
    )
)

register_section(
    SectionSpec(
        path="endpoint-control fctems",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "dirty-reason",
                "fortinetone-cloud-authentication",
                "interface",
                "interface-select-method",
                "name",
                "pull-malware-hash",
                "pull-sysinfo",
                "pull-tags",
                "pull-vulnerabilities",
                "send-tags-to-all-vdoms",
                "serial-number",
                "server",
                "source-ip",
                "status",
                "tenant-id",
                "trust-ca-cn",
                "verifying-ca",
                "websocket-override",
            ),
            lists=("capabilities",),
            integers=(
                "call-timeout",
                "ems-id",
                "https-port",
                "out-of-sync-threshold",
            ),
        ),
        destination=("identity", "forticlient_ems_entries"),
        identity="id",
        inventory_order=276,
        handler=extract_forticlient_ems_servers,
        order=(49, 0),
    )
)

register_section(
    SectionSpec(
        path="user ldap",
        cli_fields=(
            "account-key-filter",
            "account-key-processing",
            "account-key-upn-san",
            "ca-cert",
            "client-cert",
            "client-cert-auth",
            "cnid",
            "dn",
            "group-filter",
            "group-member-check",
            "group-object-filter",
            "group-search-base",
            "interface",
            "interface-select-method",
            "member-attr",
            "password-expiry-warning",
            "password-renewal",
            "port",
            "secondary-server",
            "secure",
            "server",
            "server-identity-check",
            "source-ip",
            "source-port",
            "tertiary-server",
            "two-factor",
            "two-factor-authentication",
            "two-factor-filter",
            "two-factor-notification",
            "type",
            "username",
        ),
        destination=("identity", "ldap_servers"),
        inventory_order=327,
        model=FGLDAPServer,
        merge_repeated=True,
        secret_flags={"password": "password_configured"},
        order=(92, 0),
    )
)

register_section(
    SectionSpec(
        path="user radius",
        cli_overrides=field_shapes(
            scalars=(
                "acct-all-servers",
                "all-usergroup",
                "auth-type",
                "ca-cert",
                "client-cert",
                "h3c-compatibility",
                "interface",
                "interface-select-method",
                "nas-id",
                "nas-id-type",
                "nas-ip",
                "nas-ip6",
                "password-encoding",
                "password-renewal",
                "rsso",
                "rsso-radius-response",
                "rsso-radius-server-port",
                "rsso-validate-request-secret",
                "secondary-server",
                "server",
                "server-identity-check",
                "source-ip",
                "source-ip6",
                "sso-attribute",
                "sso-attribute-key",
                "switch-controller-acct-fast-framedip-detect",
                "tertiary-server",
                "tls-min-proto-version",
                "transport-protocol",
                "use-management-vdom",
            ),
            lists=("class",),
            integers=(
                "acct-interim-interval",
                "radius-port",
                "timeout",
            ),
        ),
        destination=("identity", "radius_servers"),
        inventory_order=328,
        handler=extract_radius_servers,
        order=(93, 0),
    )
)

register_section(
    SectionSpec(
        path="user tacacs+",
        cli_overrides=field_shapes(
            scalars=(
                "authen-type",
                "authorization",
                "interface",
                "interface-select-method",
                "secondary-server",
                "server",
                "source-ip",
                "tertiary-server",
            ),
            integers=("port",),
        ),
        destination=("identity", "tacacs_servers"),
        inventory_order=329,
        handler=extract_tacacs_servers,
        order=(94, 0),
    )
)

register_section(
    SectionSpec(
        path="user fsso",
        cli_overrides=field_shapes(
            scalars=(
                "interface",
                "interface-select-method",
                "ldap-poll",
                "ldap-poll-filter",
                "ldap-poll-interval",
                "ldap-server",
                "logon-timeout",
                "server",
                "server2",
                "server3",
                "server4",
                "server5",
                "source-ip",
                "source-ip6",
                "ssl",
                "ssl-server-host-ip-check",
                "ssl-trusted-cert",
                "type",
                "user-info-server",
            ),
            integers=(
                "group-poll-interval",
                "port",
                "port2",
                "port3",
                "port4",
                "port5",
            ),
        ),
        destination=("identity", "fsso_servers"),
        inventory_order=330,
        handler=extract_fsso_servers,
        order=(95, 0),
    )
)

register_section(
    SectionSpec(
        path="user fsso-polling",
        cli_overrides=field_shapes(
            scalars=(
                "default-domain",
                "ldap-server",
                "logon-history",
                "server",
                "smb-ntlmv1-auth",
                "smbv1",
                "status",
                "user",
            ),
            integers=(
                "poll-frequency",
                "port",
            ),
        ),
        destination=("identity", "fsso_polling_entries"),
        identity="id",
        inventory_order=331,
        handler=extract_fsso_pollings,
        order=(96, 0),
    )
)

register_section(
    SectionSpec(
        path="user fortitoken",
        cli_overrides=field_shapes(
            scalars=(
                "comments",
                "license",
                "os-ver",
                "reg-id",
                "status",
            ),
            integers=("activation-expire",),
        ),
        destination=("identity", "fortitokens"),
        identity="serial_number",
        inventory_order=332,
        handler=extract_fortitokens,
        order=(97, 0),
    )
)

register_section(
    SectionSpec(
        path="user setting",
        cli_fields=(
            "auth-blackout-time",
            "auth-ca-cert",
            "auth-cert",
            "auth-http-basic",
            "auth-invalid-max",
            "auth-lockout-duration",
            "auth-lockout-threshold",
            "auth-on-demand",
            "auth-portal-timeout",
            "auth-secure-http",
            "auth-ssl-allow-renegotiation",
            "auth-ssl-max-proto-version",
            "auth-ssl-min-proto-version",
            "auth-timeout",
            "auth-timeout-type",
            "auth-type",
            "per-policy-disclaimer",
            "radius-ses-timeout-act",
        ),
        cli_overrides=field_shapes(
            integers=("auth-Blackout-time",),
        ),
        destination=("identity", "user_settings"),
        identity=None,
        inventory_order=333,
        model=FGUserSettings,
        mode="config",
        order=(98, 0),
    )
)

register_section(
    SectionSpec(
        path="user password-policy",
        cli_fields=(
            "change-4-characters",
            "expire-days",
            "expire-status",
            "min-change-characters",
            "min-lower-case-letter",
            "min-non-alphanumeric",
            "min-number",
            "min-upper-case-letter",
            "minimum-length",
            "reuse-password",
            "warn-days",
        ),
        destination=("identity", "password_policies"),
        inventory_order=334,
        model=FGPasswordPolicy,
        merge_repeated=True,
        order=(99, 0),
    )
)

register_section(
    SectionSpec(
        path="system password-policy",
        cli_fields=(
            "apply-to",
            "expire-day",
            "expire-status",
            "min-change-characters",
            "min-lower-case-letter",
            "min-non-alphanumeric",
            "min-number",
            "min-upper-case-letter",
            "minimum-length",
            "reuse-password",
            "status",
        ),
        destination=("identity", "system_password_policies"),
        identity=None,
        inventory_order=335,
        model=FGSystemPasswordPolicy,
        mode="config",
        order=(100, 0),
    )
)

register_section(
    SectionSpec(
        path="user guest",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "company",
                "email",
                "mobile-phone",
                "password",
                "sponsor",
                "type",
                "user-id",
            ),
            integers=("expiration",),
        ),
        destination=("identity", "guest_users"),
        identity="id",
        inventory_order=360,
        handler=extract_guest_users,
        order=(112, 0),
    )
)

register_section(
    SectionSpec(
        path="user saml",
        cli_fields=(
            "cert",
            "digest-method",
            "entity-id",
            "group-name",
            "idp-cert",
            "idp-entity-id",
            "idp-single-logout-url",
            "idp-single-sign-on-url",
            "single-logout-url",
            "single-sign-on-url",
            "user-name",
        ),
        destination=("identity", "saml_servers"),
        inventory_order=378,
        model=FGSAMLServer,
        merge_repeated=True,
        order=(124, 0),
    )
)
