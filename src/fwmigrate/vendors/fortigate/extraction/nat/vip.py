from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.nat.vip import (
    FGVIP,
    FGLDBMonitor,
    FGVIPGroup,
    FGVIPRealServer,
)
from fwmigrate.vendors.fortigate.model.nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
from fwmigrate.vendors.fortigate.nodes import ConfigNode


class VIPConfig(Protocol):
    """Minimal destination required by VIP extraction."""

    vips: list[FGVIP | FGIPv6VIP]
    vip_groups: list[FGVIPGroup | FGIPv6VIPGroup]


def extract_vips(
    tree: SectionIndex,
    config: VIPConfig,
) -> None:
    """Extract FortiGate VIP and VIP-group source objects."""

    _extract_vip_objects(tree, config)
    _extract_vip_groups(tree, config)
    _extract_vip6_objects(tree, config)
    _extract_vip6_groups(tree, config)


def _extract_vip6_objects(tree: SectionIndex, config: VIPConfig) -> None:
    section_path = "firewall vip6"
    for source in iter_section_edits(tree, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(
            evaluation, model_type=FGIPv6VIP, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.vips.append(FGIPv6VIP(**attributes))


def _extract_vip6_groups(tree: SectionIndex, config: VIPConfig) -> None:
    section_path = "firewall vipgrp6"
    for source in iter_section_edits(tree, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(
            evaluation, model_type=FGIPv6VIPGroup, name=source.edit.name, vdom=source.vdom,
            field_map={"member": "members"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.vip_groups.append(FGIPv6VIPGroup(**attributes))


def _extract_vip_objects(
    tree: SectionIndex,
    config: VIPConfig,
) -> None:
    section_path = "firewall vip"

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
            model_type=FGVIP,
            review_keys=("portmapping-type",),
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        realservers = get_child_config(
            source.edit,
            "realservers",
        )

        attributes["realservers"] = (
            _extract_realservers(realservers)
            if realservers is not None
            else []
        )

        config.vips.append(
            FGVIP(**attributes)
        )


def _extract_realservers(
    section: ConfigNode,
) -> list[FGVIPRealServer]:
    result: list[FGVIPRealServer] = []

    section_path = "firewall vip realservers"

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGVIPRealServer, source_key=edit.name,
        )

        try:
            attributes["id"] = int(edit.name)
        except ValueError:
            attributes["id"] = None
            attributes["raw_extra"]["unparsed_id"] = (
                edit.name
            )

        result.append(
            FGVIPRealServer(**attributes)
        )

    return result


def _extract_vip_groups(
    tree: SectionIndex,
    config: VIPConfig,
) -> None:
    section_path = "firewall vipgrp"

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
            model_type=FGVIPGroup,
            name=source.edit.name,
            vdom=source.vdom,
            field_map={
                "member": "members",
            },
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        config.vip_groups.append(
            FGVIPGroup(**attributes)
        )


def _extract_selected_ldb_monitors(tree, config):
    _simple_edits(tree, config, 'firewall ldb-monitor', 'ldb_monitors', FGLDBMonitor)
