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
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.endpoint import FGFCTEMSEntry


def extract_forticlient_ems_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "endpoint-control fctems"
    for source in iter_section_edits(index, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGFCTEMSEntry,
            source_scope=source.source_scope, source_key=source.edit.name, source_parents=source.parent_objects,
            secret_flags={"cloud-authentication-access-key": "access_key_configured"},
        )
        assign_numeric_id(values, source.edit.name)
        values["source_has_content"] = bool(source.edit.commands or source.edit.children)
        config.forticlient_ems_entries.append(FGFCTEMSEntry(**values))
