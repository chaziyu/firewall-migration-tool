from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.external_resource import (
    FGExternalResource,
)


class ExternalResourceConfig(Protocol):
    external_resources: list[FGExternalResource]


def extract_external_resources(
    tree: SectionIndex,
    config: ExternalResourceConfig,
) -> None:
    section_path = "system external-resource"

    for source in iter_section_edits(
        tree,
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
