"""PAN-OS logging domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.logging.profiles import (
    PANEmailServerProfile,
    PANHTTPServerProfile,
    PANLogForwardingProfile,
    PANLogSettingCategory,
    PANNetflowServerProfile,
    PANSNMPTrapServerProfile,
    PANSyslogServerProfile,
)

from ..common import extract_structured
from ..registry import section_spec

_LOG_CATEGORY_SPECS = tuple(
    section_spec(
        f"log_{category}_setting",
        (("log-settings", category),),
        "logging.log_setting_categories",
        model_type=PANLogSettingCategory,
        nested=("match-list",),
        field_map={"match-list": "match_list"},
        extractor=extract_structured(
            PANLogSettingCategory,
            default_name=category,
            entry_list_fields={"match-list": "match_list"},
            static_attrs={"category": category},
        ),
    )
    for category in ("system", "config", "threat", "traffic", "wildfire", "userid")
)

SECTIONS = (
    section_spec(
        "log_forwarding_profile",
        (("log-settings", "profiles", "entry"),),
        "logging.log_forwarding_profiles",
        model_type=PANLogForwardingProfile,
        scalar=("description", "enhanced-application-logging"),
        nested=("match-list",),
        field_map={"enhanced-application-logging": "enhanced_application_logging", "match-list": "match_list"},
        extractor=extract_structured(PANLogForwardingProfile, entry_list_fields={"match-list": "match_list"}),
    ),
    section_spec(
        "syslog_server_profile",
        (("log-settings", "syslog", "entry"),),
        "logging.syslog_server_profiles",
        model_type=PANSyslogServerProfile,
        nested=("server",),
        field_map={"server": "servers"},
        extractor=extract_structured(PANSyslogServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "email_server_profile",
        (("log-settings", "email", "entry"),),
        "logging.email_server_profiles",
        model_type=PANEmailServerProfile,
        nested=("server",),
        field_map={"server": "servers"},
        extractor=extract_structured(PANEmailServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "snmptrap_server_profile",
        (("log-settings", "snmptrap", "entry"),),
        "logging.snmp_trap_server_profiles",
        model_type=PANSNMPTrapServerProfile,
        nested=("version",),
        extractor=extract_structured(PANSNMPTrapServerProfile, dict_fields={"version": "version"}),
    ),
    section_spec(
        "http_server_profile",
        (("log-settings", "http", "entry"),),
        "logging.http_server_profiles",
        model_type=PANHTTPServerProfile,
        scalar=("tag-registration",),
        nested=("server",),
        field_map={"tag-registration": "tag_registration", "server": "servers"},
        extractor=extract_structured(PANHTTPServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "syslog_server_profile_compat",
        (("server-profile", "syslog", "entry"),),
        "logging.syslog_server_profiles",
        model_type=PANSyslogServerProfile,
        nested=("server",),
        field_map={"server": "servers"},
        extractor=extract_structured(PANSyslogServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "email_server_profile_compat",
        (("server-profile", "email", "entry"),),
        "logging.email_server_profiles",
        model_type=PANEmailServerProfile,
        nested=("server",),
        field_map={"server": "servers"},
        extractor=extract_structured(PANEmailServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "snmptrap_server_profile_compat",
        (("server-profile", "snmptrap", "entry"),),
        "logging.snmp_trap_server_profiles",
        model_type=PANSNMPTrapServerProfile,
        nested=("version",),
        extractor=extract_structured(PANSNMPTrapServerProfile, dict_fields={"version": "version"}),
    ),
    section_spec(
        "http_server_profile_compat",
        (("server-profile", "http", "entry"),),
        "logging.http_server_profiles",
        model_type=PANHTTPServerProfile,
        scalar=("tag-registration",),
        nested=("server",),
        field_map={"tag-registration": "tag_registration", "server": "servers"},
        extractor=extract_structured(PANHTTPServerProfile, entry_list_fields={"server": "servers"}),
    ),
    section_spec(
        "netflow_server_profile",
        (("server-profile", "netflow", "entry"),),
        "logging.netflow_server_profiles",
        model_type=PANNetflowServerProfile,
        scalar=("active-timeout", "export-pan-fields", "export-enterprise-fields"),
        nested=("template-refresh-rate", "server"),
        field_map={
            "active-timeout": "active_timeout", "export-pan-fields": "export_pan_fields",
            "export-enterprise-fields": "export_enterprise_fields",
            "template-refresh-rate": "template_refresh_rate", "server": "servers",
        },
        extractor=extract_structured(
            PANNetflowServerProfile,
            dict_fields={"template-refresh-rate": "template_refresh_rate"},
            entry_list_fields={"server": "servers"},
        ),
    ),
    *_LOG_CATEGORY_SPECS,
)
