from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.service import (
    FGService,
    FGServiceCategory,
    FGServiceGroup,
)


def extract_services(
    index: SectionIndex,
    config: FGObjectConfig,
) -> None:
    """Extract FortiGate service-domain source objects."""

    _extract_categories(index, config)
    _extract_custom_services(index, config)
    _extract_service_groups(index, config)


def _extract_categories(
    index: SectionIndex,
    config: FGObjectConfig,
) -> None:
    section_path = "firewall service category"

    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGServiceCategory,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        config.service_categories.append(
            FGServiceCategory(**attributes)
        )


def _extract_custom_services(
    index: SectionIndex,
    config: FGObjectConfig,
) -> None:
    section_path = "firewall service custom"

    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGService,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        config.services.append(
            FGService(**attributes)
        )


def _extract_service_groups(
    index: SectionIndex,
    config: FGObjectConfig,
) -> None:
    section_path = "firewall service group"

    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGServiceGroup,
            name=source.edit.name,
            vdom=source.vdom,
            field_map={
                "member": "members",
            },
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        config.service_groups.append(
            FGServiceGroup(**attributes)
        )
