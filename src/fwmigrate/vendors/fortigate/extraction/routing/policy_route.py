from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
)
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.policy_route import FGPolicyRoute


def extract_policy_routes(index: SectionIndex, config: FGRoutingConfig, path: str, address_family: str) -> None:
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGPolicyRoute, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        _assign_numeric_id(values, source.edit.name, "seq_num")
        config.policy_routes.append(FGPolicyRoute(**values))
