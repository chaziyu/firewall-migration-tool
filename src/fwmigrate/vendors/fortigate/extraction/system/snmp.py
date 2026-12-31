from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    extract_settings,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.snmp import (
    FGSNMPCommunity,
    FGSNMPCommunityHost,
    FGSNMPSysinfo,
    FGSNMPUser,
)


def extract_snmp_communities(index: SectionIndex, config: FGSystemConfig) -> None:
    path = "system snmp community"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_nodes(path, (source.edit,))
        values = source_model_kwargs(evaluation, model_type=FGSNMPCommunity, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        assign_numeric_id(values, source.edit.name)
        values["community_configured"] = secret_present(source.edit, "name")
        # Community name in SNMP v1/v2c acts as a shared secret, so redact raw name value
        values["name"] = None
        values["raw_extra"].pop("name", None)
        hosts = get_child_config(source.edit, "hosts")
        if hosts is not None:
            values["hosts"] = []
            for edit in hosts.edits:
                child_eval = evaluate_nodes(f"{path} hosts", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGSNMPCommunityHost)
                assign_numeric_id(child_values, edit.name)
                values["hosts"].append(FGSNMPCommunityHost(**child_values))
        config.snmp_communities.append(FGSNMPCommunity(**values))


def extract_snmp_users(index: SectionIndex, config: FGSystemConfig) -> None:
    path = "system snmp user"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_nodes(path, (source.edit,))
        values = source_model_kwargs(evaluation, model_type=FGSNMPUser, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["auth_pwd_configured"] = secret_present(source.edit, "auth-pwd")
        values["priv_pwd_configured"] = secret_present(source.edit, "priv-pwd")
        values["raw_extra"].pop("auth-pwd", None)
        values["raw_extra"].pop("priv-pwd", None)
        config.snmp_users.append(FGSNMPUser(**values))


def extract_snmp_sysinfo_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_settings(index, config, 'system snmp sysinfo', 'snmp_sysinfo', FGSNMPSysinfo)
