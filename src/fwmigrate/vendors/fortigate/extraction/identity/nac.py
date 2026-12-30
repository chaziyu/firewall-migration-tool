from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.nac import FGNACPolicy


def extract_nac_settings(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "switch-controller nac-settings"
    for source in iter_section_configs(index, path):
        if source.config.edits:
            for edit in source.config.edits:
                evaluation = evaluate_edit(path, edit)
                values = source_model_kwargs(evaluation, model_type=FGNACPolicy, name=edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=edit.name)
                values["source_path"] = path
                config.nac_policies.append(FGNACPolicy(**values))
        elif source.config.commands:
            evaluation = evaluate_config(path, source.config)
            values = source_model_kwargs(evaluation, model_type=FGNACPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
            values["name"] = values.get("name") or "nac-settings"
            values["source_path"] = path
            config.nac_policies.append(FGNACPolicy(**values))


def extract_nac_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'user nac-policy', 'nac_policies', FGNACPolicy)
