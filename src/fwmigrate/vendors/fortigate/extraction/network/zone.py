from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.network.config import FGNetworkConfig
from fwmigrate.vendors.fortigate.model.network.zone import FGZone, FGZoneTaggingEntry
from fwmigrate.vendors.fortigate.compact_ast import CompactConfigNode


def extract_zones(
    index: SectionIndex,
    config: FGNetworkConfig,
) -> None:
    """Extract FortiGate system-zone source objects."""

    section_path = "system zone"

    for source in iter_section_edits(
        index,
        section_path,
    ):
        evaluation = evaluate_nodes(
            section_path,
            (source.edit,),
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGZone,
            name=source.edit.name,
            vdom=source.vdom,
            field_map={
                "interface": "members",
            },
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        tagging = get_child_config(
            source.edit,
            "tagging",
        )

        if tagging is not None:
            attributes["tagging"] = (
                _extract_tagging(tagging)
            )

        config.zones.append(
            FGZone(**attributes)
        )


def _extract_tagging(
    section: CompactConfigNode,
) -> list[FGZoneTaggingEntry]:
    result: list[FGZoneTaggingEntry] = []

    section_path = "system zone tagging"

    for edit in section.edits:
        evaluation = evaluate_nodes(
            section_path,
            (edit,),
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGZoneTaggingEntry,
            name=edit.name,
        )

        result.append(
            FGZoneTaggingEntry(**attributes)
        )

    return result
