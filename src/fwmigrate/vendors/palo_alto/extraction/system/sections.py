"""PAN-OS system domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.system.administration import (
    PANAdminRole,
    PANAdministrator,
    PANPasswordComplexity,
    PANPasswordProfile,
)
from fwmigrate.vendors.palo_alto.model.system.settings import (
    PANDeviceSetupSetting,
    PANHAConfig,
    PANSCPServerProfile,
    PANSSHServerProfile,
    PANSystemSettings,
)

from ..common import extract_named, extract_structured
from ..registry import section_spec
from .administration import extract_admin_role, extract_administrator
from .settings import extract_device_setup_setting, extract_system_settings

SECTIONS = (
    section_spec(
        "administrator",
        (("administrators", "entry"),),
        "system.administrators",
        model_type=PANAdministrator,
        scalar=("role-type", "built-in-role", "custom-admin-role", "authentication-profile", "password"),
        field_map={
            "role-type": "role_type", "built-in-role": "built_in_role",
            "custom-admin-role": "custom_admin_role", "authentication-profile": "authentication_profile",
        },
        extractor=extract_administrator,
    ),
    section_spec(
        "administrator_mgt_config",
        (("mgt-config", "users", "entry"),),
        "system.administrators",
        model_type=PANAdministrator,
        scalar=("role-type", "built-in-role", "custom-admin-role", "authentication-profile", "password"),
        nested=("permissions",),
        field_map={
            "role-type": "role_type", "built-in-role": "built_in_role",
            "custom-admin-role": "custom_admin_role", "authentication-profile": "authentication_profile",
        },
        extractor=extract_administrator,
    ),
    section_spec(
        "admin_role",
        (("admin-role", "entry"),),
        "system.admin_roles",
        model_type=PANAdminRole,
        scalar=("role-scope",),
        nested=("permissions",),
        field_map={"role-scope": "role_scope"},
        extractor=extract_admin_role,
    ),
    section_spec(
        "system_settings",
        (("deviceconfig", "system"),),
        "system.system_settings",
        model_type=PANSystemSettings,
        scalar=(
            "hostname", "ip-address", "netmask", "default-gateway", "ipv6-address",
            "ipv6-default-gateway", "ipv6-link-local-address", "speed-duplex",
            "timezone", "domain", "update-server", "advanced-routing", "login-banner", "type",
        ),
        nested=("dns-setting", "ntp-servers", "service", "route", "panorama", "snmp-setting", "permitted-ip", "update-schedule"),
        field_map={
            "ip-address": "ip_address", "default-gateway": "default_gateway",
            "ipv6-address": "ipv6_address", "ipv6-default-gateway": "ipv6_default_gateway",
            "ipv6-link-local-address": "ipv6_link_local_address", "speed-duplex": "speed_duplex",
            "update-server": "update_server", "advanced-routing": "advanced_routing",
            "login-banner": "login_banner", "dns-setting": "dns_setting",
            "ntp-servers": "ntp_servers", "snmp-setting": "snmp_setting",
            "permitted-ip": "permitted_ip", "update-schedule": "update_schedule",
        },
        extractor=extract_system_settings,
    ),
    section_spec(
        "ha_config",
        (("deviceconfig", "high-availability"),),
        "system.ha_configs",
        model_type=PANHAConfig,
        scalar=("enabled",),
        nested=("mode", "group", "interface", "election-option", "state-synchronization", "monitoring"),
        field_map={"election-option": "election_option", "state-synchronization": "state_synchronization"},
        extractor=extract_structured(
            PANHAConfig,
            default_name="high-availability",
            dict_fields={
                "mode": "mode", "group": "group", "interface": "interface",
                "election-option": "election_option",
                "state-synchronization": "state_synchronization",
                "monitoring": "monitoring",
            },
        ),
    ),
    section_spec(
        "device_setup_setting",
        (("deviceconfig", "setting"),),
        "system.device_setup_settings",
        model_type=PANDeviceSetupSetting,
        scalar=("gtp", "sctp"),
        nested=(
            "config", "management", "wildfire", "tcp", "session", "logging",
            "ctd", "application", "alarm", "user-id-collector", "advanced-routing",
        ),
        field_map={"user-id-collector": "user_id_collector", "advanced-routing": "advanced_routing"},
        extractor=extract_device_setup_setting,
    ),
    section_spec(
        "password_complexity",
        (("mgt-config", "password-complexity"),),
        "system.password_complexities",
        model_type=PANPasswordComplexity,
        scalar=(
            "enabled", "minimum-length", "minimum-uppercase-letters", "minimum-lowercase-letters",
            "minimum-numeric-letters", "minimum-special-characters", "block-username-inclusion",
            "new-password-differs-by-characters", "password-history-count",
        ),
        field_map={
            "minimum-length": "minimum_length",
            "minimum-uppercase-letters": "minimum_uppercase_letters",
            "minimum-lowercase-letters": "minimum_lowercase_letters",
            "minimum-numeric-letters": "minimum_numeric_letters",
            "minimum-special-characters": "minimum_special_characters",
            "block-username-inclusion": "block_username_inclusion",
            "new-password-differs-by-characters": "new_password_differs_by_characters",
            "password-history-count": "password_history_count",
        },
        extractor=extract_structured(PANPasswordComplexity, default_name="password-complexity"),
    ),
    section_spec(
        "password_profile",
        (("mgt-config", "password-profile", "entry"),),
        "system.password_profiles",
        model_type=PANPasswordProfile,
        scalar=("expiration-period", "expiration-warning-period", "post-expiration-grace-period", "post-expiration-admin-login-count"),
        field_map={
            "expiration-period": "expiration_period",
            "expiration-warning-period": "expiration_warning_period",
            "post-expiration-grace-period": "post_expiration_grace_period",
            "post-expiration-admin-login-count": "post_expiration_admin_login_count",
        },
        extractor=extract_named(PANPasswordProfile),
    ),
    section_spec(
        "scp_server_profile",
        (("server-profile", "scp", "entry"),),
        "system.scp_server_profiles",
        model_type=PANSCPServerProfile,
        scalar=("hostname", "port", "username", "password", "protocol"),
        nested=("server",),
        field_map={"password": "password_configured", "server": "servers"},
        extractor=extract_structured(
            PANSCPServerProfile,
            entry_list_fields={"server": "servers"},
            secret_fields=("password_configured",),
            secret_paths={"password_configured": ("password", "server/entry/password")},
        ),
    ),
    section_spec(
        "ssh_server_profile",
        (("server-profile", "ssh", "entry"),),
        "system.ssh_server_profiles",
        model_type=PANSSHServerProfile,
        scalar=("hostname", "port", "username", "password", "protocol"),
        nested=("server",),
        field_map={"password": "password_configured", "server": "servers"},
        extractor=extract_structured(
            PANSSHServerProfile,
            entry_list_fields={"server": "servers"},
            secret_fields=("password_configured",),
            secret_paths={"password_configured": ("password", "server/entry/password")},
        ),
    ),
)
