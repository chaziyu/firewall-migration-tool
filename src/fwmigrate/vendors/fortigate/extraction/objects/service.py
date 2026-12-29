from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.service import (
    FGService,
    FGServiceCategory,
    FGServiceGroup,
)


class ServiceConfig(Protocol):
    """
    Minimal destination required by service extraction.

    Keeps this extractor independent from the aggregate configuration model.
    """

    service_categories: list[FGServiceCategory]
    services: list[FGService]
    service_groups: list[FGServiceGroup]


def extract_services(
    tree: SectionIndex,
    config: ServiceConfig,
) -> None:
    """Extract FortiGate service-domain source objects."""

    _extract_categories(tree, config)
    _extract_custom_services(tree, config)
    _extract_service_groups(tree, config)


def _extract_categories(
    tree: SectionIndex,
    config: ServiceConfig,
) -> None:
    section_path = "firewall service category"

    for source, edits in iter_grouped_section_edits(tree, section_path):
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
    tree: SectionIndex,
    config: ServiceConfig,
) -> None:
    section_path = "firewall service custom"

    for source, edits in iter_grouped_section_edits(tree, section_path):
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
    tree: SectionIndex,
    config: ServiceConfig,
) -> None:
    section_path = "firewall service group"

    for source, edits in iter_grouped_section_edits(tree, section_path):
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
