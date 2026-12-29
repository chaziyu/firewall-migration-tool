from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    evaluate_edit,
    get_child_config,
    iter_section_configs,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.security.antivirus import (
    FGAntivirusProfile,
    FGAntivirusSettings,
    FGAVProtocolConfig,
)
from fwmigrate.vendors.fortigate.nodes import ConfigNode


def _extract_antivirus_settings(tree, config):
    path = "antivirus settings"
    groups = {}
    for source in iter_section_configs(tree, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        evaluation = evaluate_config(path, combined)
        values = source_model_kwargs(evaluation, model_type=FGAntivirusSettings, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        values["unset_fields"] = set(evaluation.unset_fields)
        config.security.antivirus_settings.append(FGAntivirusSettings(**values))


def _extract_antivirus_profiles(tree, config):
    path = "antivirus profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGAntivirusProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        protocols = []
        for proto in ("http", "ftp", "imap", "pop3", "smtp", "mapi", "nntp", "cifs", "ssh"):
            child = get_child_config(source.edit, proto)
            if child is not None:
                child_eval = evaluate_config(f"{path} {proto}", child)
                child_values = source_model_kwargs(child_eval, model_type=FGAVProtocolConfig)
                child_values["protocol"] = proto
                protocols.append(FGAVProtocolConfig(**child_values))
        values["protocols"] = protocols
        config.security.antivirus_profiles.append(FGAntivirusProfile(**values))
