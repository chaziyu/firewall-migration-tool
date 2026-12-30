from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)


def _extract_numbered_policies(index, config, path: str, destination: str, model_type):
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(
            evaluation, model_type=model_type, vdom=source.vdom,
            field_map={"policyid": "policy_id"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        if values.get("policy_id") is None:
            assign_numeric_id(values, source.edit.name, "policy_id")
        getattr(config, destination).append(model_type(**values))
