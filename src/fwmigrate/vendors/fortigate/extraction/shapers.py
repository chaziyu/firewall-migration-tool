from __future__ import annotations

from typing import Protocol

from ..model.firewall_policy_extra import FGPerIPShaper, FGShapingPolicy
from .common import evaluate_edit, evaluate_edit_sequence, iter_grouped_section_edits, iter_section_edits, source_model_kwargs
from .section_index import SectionIndex


class ShaperConfig(Protocol):
    per_ip_shapers: list[FGPerIPShaper]
    shaping_policies: list[FGShapingPolicy]


def extract_per_ip_shapers(tree: SectionIndex, config: ShaperConfig) -> None:
    section_path = "firewall shaper per-ip-shaper"
    for source in iter_section_edits(tree, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(
            evaluation, model_type=FGPerIPShaper, name=source.edit.name, vdom=source.vdom
        )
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
        )
        attributes["order"] = order
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["policy_id"] = None
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        config.shaping_policies.append(FGShapingPolicy(**attributes))
