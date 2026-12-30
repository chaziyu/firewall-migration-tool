from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.external_resource import (
    FGExternalResource,
)


def extract_external_resources(
    index: SectionIndex,
    config: FGObjectConfig,
) -> None:
    section_path = "system external-resource"

    for source in iter_section_edits(
        index,
        section_path,
    ):
        evaluation = evaluate_edit(
            section_path,
            source.edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGExternalResource,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        # Never retain credential material.
        attributes["raw_extra"].pop(
            "password",
            None,
        )

        config.external_resources.append(
            FGExternalResource(**attributes)
        )
