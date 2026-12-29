from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    evaluate_edit,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.identity.nac import FGNACPolicy


def _extract_nac_settings(tree, config):
    path = "switch-controller nac-settings"
    for source in iter_section_configs(tree, path):
        if source.config.edits:
            for edit in source.config.edits:
                evaluation = evaluate_edit(path, edit)
                values = source_model_kwargs(evaluation, model_type=FGNACPolicy, name=edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=edit.name)
                values["source_path"] = path
                config.identity.nac_policies.append(FGNACPolicy(**values))
        elif source.config.commands:
            evaluation = evaluate_config(path, source.config)
            values = source_model_kwargs(evaluation, model_type=FGNACPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
            values["name"] = values.get("name") or "nac-settings"
            values["source_path"] = path
            config.identity.nac_policies.append(FGNACPolicy(**values))


def _extract_selected_nac_policies(tree, config):
    _simple_edits(tree, config, 'user nac-policy', 'nac_policies', FGNACPolicy)
