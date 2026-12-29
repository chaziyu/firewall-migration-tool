from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
)
from fwmigrate.vendors.fortigate.model.security.application_control import (
    FGApplicationList,
    FGApplicationListEntry,
)


def _extract_application_lists(tree, config):
    path = "application list"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGApplicationList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = []
            for edit in entries_cfg.edits:
                child_eval = evaluate_edit(f"{path} entries", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGApplicationListEntry)
                _assign_numeric_id(child_values, edit.name)
                values["entries"].append(FGApplicationListEntry(**child_values))
        config.security.application_lists.append(FGApplicationList(**values))
