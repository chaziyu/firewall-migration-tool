from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.nat.config import FGNATConfig
from fwmigrate.vendors.fortigate.model.nat.vip import (
    FGVIP,
    FGLDBMonitor,
    FGVIPGroup,
    FGVIPRealServer,
)
from fwmigrate.vendors.fortigate.model.nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
from fwmigrate.vendors.fortigate.compact_ast import CompactConfigNode


def extract_vips(
    index: SectionIndex,
    config: FGNATConfig,
) -> None:
    """Extract FortiGate VIP and VIP-group source objects."""

    _extract_vip_objects(index, config)
    _extract_vip_groups(index, config, "firewall vipgrp", FGVIPGroup)
    _extract_vip6_objects(index, config)
    _extract_vip_groups(index, config, "firewall vipgrp6", FGIPv6VIPGroup)


def _extract_vip6_objects(index: SectionIndex, config: FGNATConfig) -> None:
    section_path = "firewall vip6"
    for source in iter_section_edits(index, section_path):
        evaluation = evaluate_nodes(section_path, (source.edit,))
        attributes = source_model_kwargs(
            evaluation, model_type=FGIPv6VIP, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.vips.append(FGIPv6VIP(**attributes))




def _extract_vip_objects(
    index: SectionIndex,
    config: FGNATConfig,
) -> None:
    section_path = "firewall vip"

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
    section: CompactConfigNode,
) -> list[FGVIPRealServer]:
    result: list[FGVIPRealServer] = []

    section_path = "firewall vip realservers"

    for edit in section.edits:
        evaluation = evaluate_nodes(
            section_path,
            (edit,),
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGVIPRealServer, source_key=edit.name,
        )

        assign_numeric_id(attributes, edit.name, set_source_key=False)

        result.append(
            FGVIPRealServer(**attributes)
        )

    return result


def _extract_vip_groups(index, config, path, model_type) -> None:
    for source in iter_section_edits(index, path):
        attributes = source_model_kwargs(
            evaluate_nodes(path, (source.edit,)), model_type=model_type,
            name=source.edit.name, vdom=source.vdom, field_map={"member": "members"},
            source_scope=source.source_scope, source_parents=source.parent_objects,
            source_key=source.edit.name,
        )
        config.vip_groups.append(model_type(**attributes))




def extract_ldb_monitors(index: SectionIndex, config: FGNATConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'firewall ldb-monitor', 'ldb_monitors', FGLDBMonitor)
