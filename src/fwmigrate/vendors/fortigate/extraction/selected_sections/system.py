"""FortiGate selected section extractors (system)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...model.system.email import FGEmailAlertSettings, FGEmailServer
from ...model.certificates.kerberos import FGKerberosKeytab
from ...model.system.ntp import FGNTPSettings, FGNTPServerEntry
from ...model.logging.netflow import FGSystemNetflow, FGNetflowCollector
from ...model.system.ha import FGHASettings, FGHAMgmtInterface
from ...model.system.snmp import FGSNMPCommunity, FGSNMPCommunityHost, FGSNMPUser
from ...model.identity.ldap import FGLDAPServer
from ...model.identity.radius import FGRADIUSServer
from ...model.identity.tacacs import FGTACACSServer
from ...model.identity.fsso import FGFSSOServer, FGFSSOPollingEntry
from ...model.identity.fortitoken import FGFortiToken
from ...model.logging.syslog import FGSyslogSettings
from ...model.logging.settings import FGLogDiskSettings
from ...model.identity.user import FGGuestUser
from ...model.logging.fortianalyzer import FGFortiAnalyzerSettings
from ...nodes import ConfigNode
from ...model.common.scope import source_scope
from ..common import (
    evaluate_config, evaluate_edit, evaluate_edit_sequence, get_child_config,
    iter_grouped_section_edits, iter_section_configs, iter_section_edits, source_model_kwargs,
)

if TYPE_CHECKING:
    pass


from .shared import (
    _assign_numeric_id,
    _extract_config_settings,
    _secret_present,
)


def _extract_keytabs(tree, config):
    path = "user krb-keytab"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGKerberosKeytab, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["keytab_configured"] = _secret_present(source.edit, "keytab")
        values["raw_extra"].pop("keytab", None)
        config.certificates.kerberos_keytabs.append(FGKerberosKeytab(**values))

def _extract_system_netflow(tree, config):
    path = "system netflow"
    groups = {}
    for source in iter_section_configs(tree, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        values = source_model_kwargs(evaluate_config(path, combined), model_type=FGSystemNetflow, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        collector_edits = {}
        for block in blocks:
            for child in block.children:
                if child.name == "collectors":
                    for edit in child.edits:
                        collector_edits.setdefault(edit.name, []).append(edit)
        for name, edits in collector_edits.items():
            evaluation = evaluate_edit_sequence(f"{path} collectors", edits)
            attrs = source_model_kwargs(evaluation, model_type=FGNetflowCollector)
            _assign_numeric_id(attrs, name)
            values.setdefault("collectors", []).append(FGNetflowCollector(**attrs))
        config.logging.netflow_settings.append(FGSystemNetflow(**values))

def _extract_system_ntp(tree, config):
    path = "system ntp"
    items = list(config.system.ntp_settings)
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGNTPSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["key_configured"] = _secret_present(source.config, "key")
        values["raw_extra"].pop("key", None)
        ntpserver = get_child_config(source.config, "ntpserver")
        if ntpserver is not None:
            values["ntpservers"] = []
            for edit in ntpserver.edits:
                child_eval = evaluate_edit(f"{path} ntpserver", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGNTPServerEntry)
                _assign_numeric_id(child_values, edit.name)
                child_values["key_configured"] = _secret_present(edit, "key")
                child_values["raw_extra"].pop("key", None)
                values["ntpservers"].append(FGNTPServerEntry(**child_values))
        items.append(FGNTPSettings(**values))
    config.system.ntp_settings = tuple(items)

def _extract_system_ha(tree, config):
    path = "system ha"
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGHASettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["password_configured"] = _secret_present(source.config, "password")
        values["raw_extra"].pop("password", None)
        mgmt_interfaces = get_child_config(source.config, "ha-mgmt-interfaces")
        if mgmt_interfaces is not None:
            values["ha_mgmt_interfaces"] = []
            for edit in mgmt_interfaces.edits:
                child_eval = evaluate_edit(f"{path} ha-mgmt-interfaces", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGHAMgmtInterface)
                _assign_numeric_id(child_values, edit.name)
                values["ha_mgmt_interfaces"].append(FGHAMgmtInterface(**child_values))
        config.system.ha_settings.append(FGHASettings(**values))

def _extract_snmp_communities(tree, config):
    path = "system snmp community"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSNMPCommunity, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        values["community_configured"] = _secret_present(source.edit, "name")
        # Community name in SNMP v1/v2c acts as a shared secret, so redact raw name value
        values["name"] = None
        values["raw_extra"].pop("name", None)
        hosts = get_child_config(source.edit, "hosts")
        if hosts is not None:
            values["hosts"] = []
            for edit in hosts.edits:
                child_eval = evaluate_edit(f"{path} hosts", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGSNMPCommunityHost)
                _assign_numeric_id(child_values, edit.name)
                values["hosts"].append(FGSNMPCommunityHost(**child_values))
        config.system.snmp_communities.append(FGSNMPCommunity(**values))

def _extract_snmp_users(tree, config):
    path = "system snmp user"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSNMPUser, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["auth_pwd_configured"] = _secret_present(source.edit, "auth-pwd")
        values["priv_pwd_configured"] = _secret_present(source.edit, "priv-pwd")
        values["raw_extra"].pop("auth-pwd", None)
        values["raw_extra"].pop("priv-pwd", None)
        config.system.snmp_users.append(FGSNMPUser(**values))

def _extract_ldap_servers(tree, config):
    path = "user ldap"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGLDAPServer, name=source.edit.name, vdom=source.vdom,
                                     secret_flags={"password": "password_configured"}, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.identity.ldap_servers.append(FGLDAPServer(**values))

def _extract_radius_servers(tree, config):
    path = "user radius"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(
            evaluation, model_type=FGRADIUSServer, name=source.edit.name, vdom=source.vdom,
            field_map={"class": "radius_class"},
            secret_flags={"secret": "secret_configured", "secondary-secret": "secondary_secret_configured",
                          "tertiary-secret": "tertiary_secret_configured"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["raw_extra"].pop("rsso-secret", None)
        config.identity.radius_servers.append(FGRADIUSServer(**values))

def _extract_tacacs_servers(tree, config):
    path = "user tacacs+"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGTACACSServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["secret_configured"] = _secret_present(source.edit, "key")
        values["secondary_secret_configured"] = _secret_present(source.edit, "secondary-key")
        values["tertiary_secret_configured"] = _secret_present(source.edit, "tertiary-key")
        for secret_key in ("key", "secondary-key", "tertiary-key"):
            values["raw_extra"].pop(secret_key, None)
        config.identity.tacacs_servers.append(FGTACACSServer(**values))

def _extract_fsso_servers(tree, config):
    path = "user fsso"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = any(
            _secret_present(source.edit, key)
            for key in ("password", "password2", "password3", "password4", "password5")
        )
        for secret_key in ("password", "password2", "password3", "password4", "password5"):
            values["raw_extra"].pop(secret_key, None)
        config.identity.fsso_servers.append(FGFSSOServer(**values))

def _extract_fsso_pollings(tree, config):
    path = "user fsso-polling"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOPollingEntry, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.identity.fsso_polling_entries.append(FGFSSOPollingEntry(**values))

def _extract_fortitokens(tree, config):
    path = "user fortitoken"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiToken, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["serial_number"] = source.edit.name
        values["seed_configured"] = _secret_present(source.edit, "seed")
        values["activation_code_configured"] = _secret_present(source.edit, "activation-code")
        values["raw_extra"].pop("seed", None)
        values["raw_extra"].pop("activation-code", None)
        config.identity.fortitokens.append(FGFortiToken(**values))

def _extract_syslog_setting(tree, config, path: str, syslog_name: str):
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGSyslogSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["syslog_name"] = syslog_name
        config.logging.syslog_settings.append(FGSyslogSettings(**values))

def _extract_log_disk_settings(tree, config):
    path = "log disk setting"
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGLogDiskSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["upload_password_configured"] = _secret_present(source.config, "uploadpass")
        values["raw_extra"].pop("uploadpass", None)
        config.logging.log_disk_settings.append(FGLogDiskSettings(**values))

def _extract_guest_users(tree, config):
    path = "user guest"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGGuestUser, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["id"] = source.edit.name
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.identity.guest_users.append(FGGuestUser(**values))

def _extract_fortianalyzer_setting(tree, config, path: str, target_name: str):
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGFortiAnalyzerSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["target_name"] = target_name
        config.logging.fortianalyzer_settings.append(FGFortiAnalyzerSettings(**values))


def _extract_email_settings(tree, config):
    _extract_config_settings(
        tree, config, "alertemail setting", "email_alert_settings", FGEmailAlertSettings,
        field_map={"IPS-logs": "ips_logs", "HA-logs": "ha_logs", "IPsec-errors-logs": "ipsec_errors_logs", "FDS-update-logs": "fds_update_logs", "PPP-errors-logs": "ppp_errors_logs", "FDS-license-expiring-warning": "fds_license_expiring_warning", "FIPS-CC-errors": "fips_cc_errors", "FSSO-disconnect-logs": "fsso_disconnect_logs", "FDS-license-expiring-days": "fds_license_expiring_days"},
        skip_empty=True,
    )
    path = "system email-server"
    for source in iter_section_configs(tree, path):
        if not source.config.commands:
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGEmailServer, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        # Only report the presence of SMTP credentials, never the credential.
        if "password" in evaluation.explicit_fields or "password" in evaluation.unset_fields:
            values["password_configured"] = _secret_present(source.config, "password")
        for key in ("password", "unparsed_password", "unsupported_append_password"):
            values["raw_extra"].pop(key, None)
        config.system.email_servers.append(FGEmailServer(**values))
