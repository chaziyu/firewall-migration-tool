from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
    _extract_config_settings,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.system.snmp import (
    FGSNMPCommunity,
    FGSNMPCommunityHost,
    FGSNMPSysinfo,
    FGSNMPUser,
)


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


def _extract_selected_snmp_sysinfo(tree, config):
    _extract_config_settings(tree, config, 'system snmp sysinfo', 'snmp_sysinfo', FGSNMPSysinfo)
