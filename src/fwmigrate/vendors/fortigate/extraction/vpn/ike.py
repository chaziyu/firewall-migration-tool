from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.vpn.config import FGVPNConfig
from fwmigrate.vendors.fortigate.model.vpn.ike import FGIKESettings, FGSystemIKEDHGroup


def extract_ike_settings(index: SectionIndex, config: FGVPNConfig) -> None:
    path = "system ike"
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGIKESettings, source_scope=source.source_scope, source_parents=source.parent_objects)
        for child in source.config.children:
            if not child.name.startswith("dh-group-"):
                continue
            child_path = f"{path} {child.name}"
            child_values = source_model_kwargs(
                evaluate_config(child_path, child), model_type=FGSystemIKEDHGroup,
            )
            child_values["group"] = child.name.removeprefix("dh-group-")
            values.setdefault("dh_groups", []).append(FGSystemIKEDHGroup(**child_values))
        config.ike_settings.append(FGIKESettings(**values))
