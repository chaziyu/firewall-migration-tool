from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.network.traffic_shaping import (
    FGPerIPShaper,
    FGShapingPolicy,
    FGShapingProfile,
    FGShapingProfileEntry,
    FGTrafficClass,
    FGTrafficShaper,
)


class ShaperConfig(Protocol):
    per_ip_shapers: list[FGPerIPShaper]
    shaping_policies: list[FGShapingPolicy]
    shaping_profiles: list[FGShapingProfile]
    traffic_classes: list[FGTrafficClass]


def extract_per_ip_shapers(tree: SectionIndex, config: ShaperConfig) -> None:
    section_path = "firewall shaper per-ip-shaper"
    for source in iter_section_edits(tree, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(
            evaluation, model_type=FGPerIPShaper, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.per_ip_shapers.append(FGPerIPShaper(**attributes))


def extract_shaping_policies(tree: SectionIndex, config: ShaperConfig) -> None:
    section_path = "firewall shaping-policy"
    order_by_vdom: dict[str | None, int] = {}
    for source, edits in iter_grouped_section_edits(tree, section_path):
        order = order_by_vdom.get(source.vdom, 0) + 1
        order_by_vdom[source.vdom] = order
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGShapingPolicy, vdom=source.vdom
        , source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)
        attributes["order"] = order
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["policy_id"] = None
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        config.shaping_policies.append(FGShapingPolicy(**attributes))


def extract_shaping_profiles(tree: SectionIndex, config: ShaperConfig) -> None:
    section_path = "firewall shaping-profile"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGShapingProfile, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries: list[FGShapingProfileEntry] = []
        for edit in edits:
            for child in edit.children:
                if child.name != "shaping-entries":
                    continue
                for entry_edit in child.edits:
                    entry_eval = evaluate_edit(f"{section_path} shaping-entries", entry_edit)
                    entry_attrs = source_model_kwargs(entry_eval, model_type=FGShapingProfileEntry, source_key=entry_edit.name)
                    try:
                        entry_attrs["id"] = int(entry_edit.name)
                    except ValueError:
                        entry_attrs["id"] = None
                        entry_attrs["raw_extra"]["unparsed_id"] = entry_edit.name
                    entries.append(FGShapingProfileEntry(**entry_attrs))
        attributes["shaping_entries"] = entries
        config.shaping_profiles.append(FGShapingProfile(**attributes))


def extract_traffic_classes(tree: SectionIndex, config: ShaperConfig) -> None:
    section_path = "firewall traffic-class"
    for source in iter_section_edits(tree, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(evaluation, model_type=FGTrafficClass, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        try:
            attributes["class_id"] = int(source.edit.name)
        except ValueError:
            attributes["class_id"] = None
            attributes["raw_extra"]["unparsed_class_id"] = source.edit.name
        config.traffic_classes.append(FGTrafficClass(**attributes))


def _extract_selected_traffic_shapers(tree, config):
    _simple_edits(tree, config, 'firewall shaper traffic-shaper', 'traffic_shapers', FGTrafficShaper)
