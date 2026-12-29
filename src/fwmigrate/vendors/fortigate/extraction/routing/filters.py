from __future__ import annotations

from typing import TYPE_CHECKING

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig

if TYPE_CHECKING:
    from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.filters import (
    FGASPathList,
    FGASPathListRule,
    FGCommunityList,
    FGCommunityListRule,
    FGPrefixList,
    FGPrefixListRule,
    FGRouteMap,
    FGRouteMapRule,
    FGRouterAccessList,
    FGRouterAccessListRule,
)


def extract_router_access_lists(
    index: SectionIndex,
    config: FGRoutingConfig,
) -> None:
    section_path = "router access-list"
    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGRouterAccessList, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rules: list[FGRouterAccessListRule] = []
        for edit in edits:
            for child in edit.children:
                if child.name != "rule":
                    continue
                for rule_edit in child.edits:
                    rule_eval = evaluate_edit(f"{section_path} rule", rule_edit)
                    rule_attrs = source_model_kwargs(rule_eval, model_type=FGRouterAccessListRule, source_key=rule_edit.name)
                    try:
                        rule_attrs["id"] = int(rule_edit.name)
                    except ValueError:
                        rule_attrs["id"] = None
                        rule_attrs["raw_extra"]["unparsed_id"] = rule_edit.name
                    rules.append(FGRouterAccessListRule(**rule_attrs))
        attributes["rules"] = rules
        config.router_access_lists.append(FGRouterAccessList(**attributes))


def extract_prefix_lists(index: SectionIndex, config: FGRoutingConfig, path: str, address_family: str) -> None:
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGPrefixList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGPrefixListRule)
                assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGPrefixListRule(**child_values))
        config.prefix_lists.append(FGPrefixList(**values))


def extract_route_maps(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router route-map"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGRouteMap, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGRouteMapRule)
                assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGRouteMapRule(**child_values))
        config.route_maps.append(FGRouteMap(**values))


def extract_as_path_lists(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router aspath-list"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGASPathList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGASPathListRule)
                assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGASPathListRule(**child_values))
        config.as_path_lists.append(FGASPathList(**values))


def extract_community_lists(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router community-list"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGCommunityList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGCommunityListRule)
                assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGCommunityListRule(**child_values))
        config.community_lists.append(FGCommunityList(**values))
