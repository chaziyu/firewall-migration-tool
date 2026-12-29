from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
    _extract_config_settings,
    _extract_tuple_config_settings,
)
from fwmigrate.vendors.fortigate.model.system.settings import (
    FGGlobalSettings,
    FGSessionTTLPort,
    FGSystemSettings,
)


def _extract_session_ttl_ports(tree, config):
    for source in iter_section_configs(tree, "system session-ttl"):
        for child in source.config.children:
            if child.name != "port":
                continue
            for edit in child.edits:
                evaluation = evaluate_edit("system session-ttl port", edit)
                values = source_model_kwargs(evaluation, model_type=FGSessionTTLPort, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
                _assign_numeric_id(values, edit.name)
                config.system.session_ttl_ports.append(FGSessionTTLPort(**values))


def _extract_selected_global_settings(tree, config):
    _extract_tuple_config_settings(tree, config, 'system global', 'global_settings', FGGlobalSettings)


def _extract_selected_system_settings(tree, config):
    _extract_config_settings(tree, config, 'system settings', 'system_settings', FGSystemSettings)
