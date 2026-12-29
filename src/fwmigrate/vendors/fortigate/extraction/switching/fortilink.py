from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    evaluate_edit,
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.model.switching.fortilink import (
    FGFortiLinkNACPorts,
    FGFortiLinkSettings,
)


def _extract_fortilink_settings(tree, config):
    path = "switch-controller fortilink-settings"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit),
            model_type=FGFortiLinkSettings,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        nac_ports_cfg = get_child_config(source.edit, "nac-ports")
        if nac_ports_cfg is not None:
            nac_evaluation = evaluate_config(f"{path} nac-ports", nac_ports_cfg)
            values["nac_ports"] = FGFortiLinkNACPorts(**source_model_kwargs(
                nac_evaluation, model_type=FGFortiLinkNACPorts,
            ))
        config.switching.fortilink_settings.append(FGFortiLinkSettings(**values))
