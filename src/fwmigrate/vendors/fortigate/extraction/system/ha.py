from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.ha import FGHAMgmtInterface, FGHASettings


def extract_ha_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    path = "system ha"
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGHASettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["password_configured"] = secret_present(source.config, "password")
        values["raw_extra"].pop("password", None)
        mgmt_interfaces = get_child_config(source.config, "ha-mgmt-interfaces")
        if mgmt_interfaces is not None:
            values["ha_mgmt_interfaces"] = []
            for edit in mgmt_interfaces.edits:
                child_eval = evaluate_edit(f"{path} ha-mgmt-interfaces", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGHAMgmtInterface)
                assign_numeric_id(child_values, edit.name)
                values["ha_mgmt_interfaces"].append(FGHAMgmtInterface(**child_values))
        config.ha_settings.append(FGHASettings(**values))
