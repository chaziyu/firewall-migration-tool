from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.file_filter import (
    FGFileFilterProfile,
    FGFileFilterRule,
)


def extract_file_filter_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "file-filter profile"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_nodes(path, (source.edit,))
        values = source_model_kwargs(evaluation, model_type=FGFileFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rules_cfg = get_child_config(source.edit, "rules")
        if rules_cfg is not None:
            values["rules"] = []
            for edit in rules_cfg.edits:
                child_eval = evaluate_nodes(f"{path} rules", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGFileFilterRule, name=edit.name)
                values["rules"].append(FGFileFilterRule(**child_values))
        config.file_filter_profiles.append(FGFileFilterProfile(**values))
