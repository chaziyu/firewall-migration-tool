from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
)
from fwmigrate.vendors.fortigate.model._collections import (
    COLLECTION_DOMAINS,
    collection_at,
)


def _extract_numbered_policies(tree, config, path: str, destination: str, model_type):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(
            evaluation, model_type=model_type, vdom=source.vdom,
            field_map={"policyid": "policy_id"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        if values.get("policy_id") is None:
            _assign_numeric_id(values, source.edit.name, "policy_id")
        collection_at(config, (COLLECTION_DOMAINS[destination], destination)).append(model_type(**values))
