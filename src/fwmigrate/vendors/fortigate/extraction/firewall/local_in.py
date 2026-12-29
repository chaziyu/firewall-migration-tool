from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
)
from fwmigrate.vendors.fortigate.model.firewall.local_in import FGLocalInPolicy


def _extract_local_in_policies(tree, config, path: str, address_family: str):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGLocalInPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        _assign_numeric_id(values, source.edit.name, "policy_id")
        config.firewall.local_in_policies.append(FGLocalInPolicy(**values))
