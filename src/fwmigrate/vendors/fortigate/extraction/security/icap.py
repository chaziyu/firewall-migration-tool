from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.icap import FGICAPHeader, FGICAPProfile


def extract_icap_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "icap profile"
    for source in iter_section_edits(index, path):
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
                assign_numeric_id(child, edit.name)
                values["headers"].append(FGICAPHeader(**child))
        config.icap_profiles.append(FGICAPProfile(**values))
