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
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.logging.config import FGLoggingConfig
from fwmigrate.vendors.fortigate.model.logging.threat_weight import (
    FGLogThreatWeight,
    FGThreatWeightCategoryEntry,
    FGThreatWeightIPS,
    FGThreatWeightLevel,
    FGThreatWeightMalware,
)


def extract_log_threat_weight(index: SectionIndex, config: FGLoggingConfig) -> None:
    path = "log threat-weight"
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGLogThreatWeight, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        for child_name, model_cls in (
            ("level", FGThreatWeightLevel),
            ("ips", FGThreatWeightIPS),
            ("malware", FGThreatWeightMalware),
        ):
            child_cfg = get_child_config(source.config, child_name)
            if child_cfg is not None:
                child_eval = evaluate_config(f"{path} {child_name}", child_cfg)
                values[child_name] = model_cls(**source_model_kwargs(child_eval, model_type=model_cls))
        for cat_name in ("web", "application"):
            cat_cfg = get_child_config(source.config, cat_name)
            if cat_cfg is not None:
                entries = []
                for edit in cat_cfg.edits:
                    edit_eval = evaluate_edit(f"{path} {cat_name}", edit)
                    edit_vals = source_model_kwargs(edit_eval, model_type=FGThreatWeightCategoryEntry)
                    assign_numeric_id(edit_vals, edit.name)
                    entries.append(FGThreatWeightCategoryEntry(**edit_vals))
                values[cat_name] = entries
        config.log_threat_weights.append(FGLogThreatWeight(**values))
