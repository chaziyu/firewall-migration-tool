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
from fwmigrate.vendors.fortigate.model.security.icap import FGICAPHeader, FGICAPProfile


def _extract_icap_profiles(tree, config):
    path = "icap profile"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGICAPProfile,
            name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        headers = get_child_config(source.edit, "icap-headers")
        if headers is not None:
            values["headers"] = []
            for edit in headers.edits:
                child = source_model_kwargs(
                    evaluate_edit(f"{path} icap-headers", edit), model_type=FGICAPHeader,
                )
                _assign_numeric_id(child, edit.name)
                values["headers"].append(FGICAPHeader(**child))
        config.security.icap_profiles.append(FGICAPProfile(**values))
