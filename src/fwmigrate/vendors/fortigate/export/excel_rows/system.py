"""FortiGate Excel row builders (system)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterable, Iterator, Mapping, Sequence


from fwmigrate.source_reporting.identity_names import directory_group_fields
from ...security.extraction import sanitize_source_attributes
from ...reporting.system import email_alert_records, replacement_message_rows
from ...relationships.references.rules.identity import resolve_auth_schemes
from ..excel_common import (
    _add_analysis_status,
    _additional_settings,
    _model_rows,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _local_user_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.identity.local_users,
        headers,
        {
            "Name": "name",
            "ID": "id",
            "Status": "status",
            "Type": "type",
            "Password Configured": "password_configured",
            "Password Time": "passwd_time",
            "Two Factor": "two_factor",
            "Two Factor Authentication": "two_factor_authentication",
            "Two Factor Notification": "two_factor_notification",
            "FortiToken": "fortitoken",
            "Email": "email_to",
            "LDAP Server": "ldap_server",
            "RADIUS Server": "radius_server",
            "TACACS+ Server": "tacacs_server",
            "Auth Concurrent Override": "auth_concurrent_override",
            "Auth Concurrent Value": "auth_concurrent_value",
            "Authentication Timeout": "authtimeout",
            "Password Policy": "passwd_policy",
            "Workstation": "workstation",
            "Username Sensitivity": "username_sensitivity",
            "PPK Identity": "ppk_identity",
            "PPK Secret Configured": "ppk_secret_configured",
            "VDOM": "vdom",
        },
        domains=('local_user',),
    )

def _user_group_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.identity.user_groups,
        headers,
        {
            "Name": "name",
            "ID": "id",
            "Type": "group_type",
            "Group Type": "group_type",
            "Members": "members",
            "Match Count": lambda item: len(item.matches),
            "Auth Concurrent Override": "auth_concurrent_override",
            "Auth Concurrent Value": "auth_concurrent_value",
            "Authentication Timeout": "authtimeout",
            "VDOM": "vdom",
        },
        domains=('user_group',),
    )

def _fsso_group_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    rows = list(_model_rows(context, context.config.identity.fsso_groups, headers, {
        "Distinguished Name / Identifier": "name", "FSSO Agent": "server_name", "Connector Source": "connector_source",
        "ID": "id", "VDOM": "vdom",
    }, domains=("fsso_group",)))
    for item, row, evidence in zip(context.config.identity.fsso_groups, rows, context.derived.fsso_group_evidence, strict=True):
        directory = directory_group_fields(item.name)
        row.update({
            "Group Name": directory["directory_group_name"],
            "Directory Location": directory["directory_location"],
            "Domain": directory["directory_domain"],
            "Policy References": len(set(evidence.policy_ids)),
            "Server Resolution": evidence.server_resolution,
            "Firewall User Groups": evidence.user_groups,
            "Policy IDs": evidence.policy_ids,
        })
        _add_analysis_status(row, context, vdom=item.vdom or "root", names=(item.name,), domains=("fsso_group",))
    return rows

def _user_group_match_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for group in context.config.identity.user_groups:
        for item in group.matches:
            row = {
                "User Group": group.name,
                "Match ID": item.id,
                "Server Name": item.server_name,
                "Group Name": item.group_name,
                "VDOM": group.vdom,
                "Additional Settings": _additional_settings(item, sheet_name="Remote Group Matches"),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=group.vdom, names=(group.name, item.id))
            yield row

def _administrator_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    rows = list(_model_rows(
        context,
        context.config.system.administrators,
        headers,
        {
            "Name": "name",
            "Access Profile": "accprofile",
            "VDOMs": "vdoms",
            "IPv4 Trusted Hosts": "trusthosts",
            "Two Factor": "two_factor",
            "Two Factor Authentication": "two_factor_authentication",
            "Two Factor Notification": "two_factor_notification",
            "Remote Auth": "remote_auth",
            "Remote Group": "remote_group",
            "Remote Group VDOM": lambda item: _administrator_remote_group(context, item).resolved_vdom,
            "Remote Group Status": lambda item: _administrator_remote_group(context, item).status,
            "LDAP Group Matches": lambda item: [
                {"Server Name": match.server_name, "Group Name": match.group_name}
                for match in _administrator_remote_group(context, item).ldap_matches
            ],
            "Credential Configured": lambda item: (
                bool(item.password_configured or item.ssh_key_configured)
            ),
            "FortiToken": "fortitoken",
            "Guest User Groups": "guest_usergroups",
            "Schedule": "schedule",
            "Peer Auth": "peer_auth",
            "Peer Group": "peer_group",
            "SSH Certificate": "ssh_certificate",
            "Additional Settings": "raw_extra",
        },
        domains=('administrator',), issue_vdom='root',
    ))
    for item, row in zip(context.config.system.administrators, rows):
        _add_analysis_status(
            row,
            context,
            vdom=item.cli_vdom or "global",
            names=(item.name,),
            domains=("administrator",),
        )
    return rows

def _administrator_remote_group(context: _ExcelContext, item: Any):
    return context.derived.administrator_remote_groups[(item.cli_vdom or "global", item.name)]

def _admin_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.system.admin_profiles,
        headers,
        {
            "Name": "name",
            "Additional Settings": "raw_extra",
        },
        domains=('admin_profile',), issue_vdom='root',
    )

def _admin_permission_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for profile in context.config.system.admin_profiles:
        for kind, permission in (
            ("Firewall", profile.firewall_permission),
            ("Log", profile.log_permission),
            ("Network", profile.network_permission),
            ("System", profile.system_permission),
            ("UTM", profile.utm_permission),
        ):
            if permission is None:
                continue
            values = permission.model_dump(mode="python", exclude={"raw_extra", "explicit_fields", "unset_fields"})
            for setting, value in values.items():
                if value in (None, "", [], {}):
                    continue
                row = {
                    "Profile": profile.name,
                    "Permission Group": kind,
                    "Setting": setting,
                    "Value": value,
                    "Extraction Status": "EXTRACTED",
                    "Additional Settings": _additional_settings(
                        permission,
                        represented_fields=values.keys(),
                    ),
                }
                _add_analysis_status(
                    row,
                    context,
                    vdom="root",
                    names=(profile.name, setting),
                    domains=('admin_profile',),
                )
                yield row

def _netflow_collector_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for config in context.config.logging.netflow_settings:
        for item in config.collectors:
            yield {"ID": item.id, "Collector IP": item.collector_ip, "Collector Port": item.collector_port,
                   "Source IP": item.source_ip, "Interface Selection": item.interface_select_method,
                   "Interface": item.interface, "VDOM": config.vdom, "Additional Settings": _additional_settings(item)}

def _system_global_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.system.global_settings, headers, {
        "Hostname": "hostname", "VDOM Mode": "vdom_mode", "Admin HTTP Port": "admin_port",
        "Admin HTTPS Port": "admin_sport", "Admin SSH Port": "admin_ssh_port",
        "Admin HTTPS Redirect": "admin_https_redirect", "Admin Timeout": "admintimeout",
        "Admin Lockout Threshold": "admin_lockout_threshold", "Admin Lockout Duration": "admin_lockout_duration",
        "Management Port Uses Admin HTTPS": "management_port_use_admin_sport", "IKE SAML Port": "auth_ike_saml_port",
        "SSL VPN Web Mode": "sslvpn_web_mode", "SNAT Route Change": "snat_route_change",
        "Source Port Range": "ip_src_port_range",
    })

def _system_settings_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.system.system_settings:
        yield {
            "VDOM": item.vdom, "Operation Mode": item.opmode, "NGFW Mode": item.ngfw_mode,
            "Inspection Mode": item.inspection_mode, "Central NAT": item.central_nat,
            "VoIP ALG Mode": item.default_voip_alg_mode, "SIP NAT Trace": item.sip_nat_trace,
            "H323 Direct Model": item.h323_direct_model,
            "Management IPv4": item.manageip or item.ip, "Management IPv6": item.manageip6 or item.ip6,
            "Additional Settings": _additional_settings(item),
        }

def _automation_stitch_rows(context, headers):
    return [{"Name": item.name, "Status": item.status, "Trigger": item.trigger, "Action Count": len(item.actions), "CLI Scope": item.cli_scope, "VDOM": item.vdom, "Source Values": item.values} for item in context.config.automation.automation_stitches]

def _automation_trigger_rows(context, headers):
    return [{"Name": item.name, "Trigger Type": item.trigger_type, "Event Type": item.event_type, "Field Count": len(item.fields), "CLI Scope": item.cli_scope, "VDOM": item.vdom, "Source Values": item.values} for item in context.config.automation.automation_triggers]

def _automation_action_rows(context, headers):
    return [{"Name": item.name, "Action Type": item.action_type, "Status": item.status, "Delay": item.delay, "Script Configured": item.script_configured, "HTTP URL Configured": item.http_url_configured, "HTTP Headers Configured": item.http_headers_configured, "HTTP Body Configured": item.http_body_configured, "Email Recipient Configured": item.email_to_configured, "Email Sender Configured": item.email_from_configured, "URI Configured": item.uri_configured, "AWS Key Configured": item.aws_api_key_configured, "Alicloud Key Configured": item.alicloud_access_key_secret_configured, "CLI Scope": item.cli_scope, "VDOM": item.vdom, "Safe Metadata": item.values} for item in context.config.automation.automation_actions]

def _automation_chain_rows(context, headers):
    return [{"Stitch": item.name, "Status": item.status, "Trigger": item.trigger, "Order": action.order, "Action ID": action.id, "Action": action.action, "Required": action.required, "Delay": action.delay, "VDOM": item.vdom, "CLI Scope": item.cli_scope} for item in context.config.automation.automation_stitches for action in item.actions]

def _ha_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.system.ha_settings, headers,
        {"Mode": "mode", "Group ID": "group_id", "Group Name": "group_name", "Priority": "priority", "Heartbeat Interfaces": "hbdev", "Session Pickup": "session_pickup", "Override": "override", "Schedule": "schedule", "Monitors": "monitor", "Password Configured": "password_configured", "VDOM": "vdom"},
        domains=("ha",),
    )

def _snmp_community_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.system.snmp_communities, headers,
        {"ID": "id", "Name": "name", "Status": "status", "Query V1 Status": "query_v1_status", "Query V2c Status": "query_v2c_status", "Trap V1 Status": "trap_v1_status", "Trap V2c Status": "trap_v2c_status", "Host Count": lambda item: len(item.hosts), "VDOM": "vdom"},
        domains=("snmp_community",),
    )

def _snmp_user_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.system.snmp_users, headers,
        {"Name": "name", "Status": "status", "Security Level": "security_level", "Auth Proto": "auth_proto", "Priv Proto": "priv_proto", "Queries": "queries", "Trap Status": "trap_status", "Notify Hosts": "notify_hosts", "VDOM": "vdom"},
        domains=("snmp_user",),
    )

def _fortiguard_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.system.fortiguard, headers,
        {"FortiGuard Anycast": "fortiguard_anycast", "Protocol": "protocol", "Port": "port", "Webfilter Cache": "webfilter_cache", "Antispam Cache": "antispam_cache", "Update Server Location": "update_server_location", "DDNS Enable": "ddns_enable", "VDOM": "vdom"},
        domains=("fortiguard",),
    )

def _password_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.identity.password_policies, headers,
        {"Name": "name", "Expire Status": "expire_status", "Expire Days": "expire_days", "Minimum Length": "minimum_length", "Min Lowercase": "min_lower_case_letter", "Min Uppercase": "min_upper_case_letter", "Min Non-Alphanumeric": "min_non_alphanumeric", "Min Number": "min_number", "Reuse Password": "reuse_password", "VDOM": "vdom"},
        domains=("password_policy",),
    )

def _guest_user_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.identity.guest_users, headers,
        {"ID": "id", "User ID": "user_id", "Type": "type", "Sponsor": "sponsor", "Company": "company", "Email": "email", "Mobile Phone": "mobile_phone", "Expiration": "expiration", "Password Configured": "password_configured", "Comments": "comment", "VDOM": "vdom"},
        domains=("guest_user",),
    )

def _fortigate_auth_rules_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.identity.authentication_rules, headers, {
        "Name": "name",
        "Status": "status",
        "Source Interfaces": "srcintf",
        "Source Addresses": "srcaddr",
        "Destination Addresses": "dstaddr",
        "Protocol": "protocol",
        "Active Scheme": "active_auth_method",
        "SSO Scheme": "sso_auth_method",
        "Scheme Resolution": lambda rule: resolve_auth_schemes(context.derived.references, rule),
        "VDOM": "vdom",
    }, domains=("fortigate_auth_rules",))

def _auth_schemes_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.identity.authentication_schemes, headers, {
        "Name": "name",
        "Method": "method",
        "User Databases": "user_database",
        "VDOM": "vdom",
    }, domains=("auth_schemes",))

def _session_ttl_ports_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.system.session_ttl_ports, headers, {
        "ID": "id",
        "Protocol": "protocol",
        "Start Port": "start_port",
        "End Port": "end_port",
        "Timeout": "timeout",
        "VDOM": "vdom",
    }, domains=("session_ttl_ports",))

def _syslog_setting_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.logging.syslog_settings, headers,
        {"Syslog Name": "syslog_name", "Status": "status", "Server": "server", "Mode": "mode", "Port": "port", "Facility": "facility", "Source IP": "source_ip", "Format": "format", "Interface": "interface", "VDOM": "vdom"},
        domains=("syslog_setting",),
    )

def _external_resource_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.objects.external_resources,
        headers,
        {
            "Name": "name",
            "Resource": "resource",
            "Type": "type",
            "Refresh Rate": "refresh_rate",
            "Comments": "comments",
            "VDOM": "vdom",
        },
        domains=('external_resource',),
    )

def _ntp_setting_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterable[Mapping[str, Any]]:
    del headers
    rows: list[dict[str, Any]] = []

    for record in context.source_by_path.get("system ntp", ()):
        values = sanitize_source_attributes(record.values)
        for setting, value in values.items():
            row = {
                "Setting": setting,
                "Value": value,
                "Source Path": record.source_path,
            }
            _add_analysis_status(
                row,
                context,
                vdom=record.vdom,
                names=(None,),
            )
            rows.append(row)

    return rows

def _ntp_server_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    del headers
    rows: list[dict[str, Any]] = []

    for record in context.source_by_path.get("system ntp ntpserver", ()):
        values = sanitize_source_attributes(record.values)
        for setting, value in values.items():
            row = {
                "Server ID": record.object_name,
                "Setting": setting,
                "Value": value,
                "Source Path": record.source_path,
            }
            _add_analysis_status(
                row,
                context,
                vdom=record.vdom,
                names=(record.object_name,),
            )
            rows.append(row)

    return rows


def _email_alert_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    del headers
    for path, name, item in email_alert_records(context.config):
        for key, value in item.model_dump(exclude_none=True, exclude={"vdom", "raw_extra", "explicit_fields", "unset_fields"}).items():
            yield {
                "Configuration": name, "VDOM": item.vdom, "Source Path": path,
                "Setting": key.replace("_", " ").title(), "Value": value,
            }
        if item.raw_extra:
            yield {
                "Configuration": name, "VDOM": item.vdom, "Source Path": path,
                "Setting": "Additional Settings", "Value": sanitize_source_attributes(item.raw_extra),
            }


def _replacement_message_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    del headers
    for row in replacement_message_rows(context.extracted.source_objects):
        yield {
            "Name": row["name"], "Category": row["category"], "VDOM": row["vdom"],
            "Source Path": row["source_path"], "Format": row["format"], "Header": row["header"],
            "Extraction Status": "Source Only", "Additional Settings": row["settings"],
            "Line Start": row["start_line_number"], "Line End": row["end_line_number"],
        }
