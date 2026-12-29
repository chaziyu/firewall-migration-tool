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
from fwmigrate.vendors.fortigate.model.system.ntp import FGNTPServerEntry, FGNTPSettings


def extract_ntp_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    path = "system ntp"
    items = list(config.ntp_settings)
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGNTPSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["key_configured"] = secret_present(source.config, "key")
        values["raw_extra"].pop("key", None)
        ntpserver = get_child_config(source.config, "ntpserver")
        if ntpserver is not None:
            values["ntpservers"] = []
            for edit in ntpserver.edits:
                child_eval = evaluate_edit(f"{path} ntpserver", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGNTPServerEntry)
                assign_numeric_id(child_values, edit.name)
                child_values["key_configured"] = secret_present(edit, "key")
                child_values["raw_extra"].pop("key", None)
                values["ntpservers"].append(FGNTPServerEntry(**child_values))
        items.append(FGNTPSettings(**values))
    config.ntp_settings = tuple(items)
