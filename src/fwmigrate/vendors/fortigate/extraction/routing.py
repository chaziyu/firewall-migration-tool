from __future__ import annotations

from typing import Protocol

from ..model.routing.filters import FGRouterAccessList, FGRouterAccessListRule
from ..model.routing.static_route import FGStaticRoute

from .common import (
    evaluate_edit,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from .section_index import SectionIndex


class RouteConfig(Protocol):
    """Minimal destination required by route extraction."""

    static_routes: list[FGStaticRoute]
    router_access_lists: list[FGRouterAccessList]


def extract_routes(
    tree: SectionIndex,
    config: RouteConfig,
) -> None:
    """Extract FortiGate static-route source objects."""

    _extract_static_routes(
        tree,
        config,
        section_path="router static",
        address_family="ipv4",
    )
    _extract_static_routes(
        tree,
        config,
        section_path="router static6",
        address_family="ipv6",
    )
    _extract_router_access_lists(tree, config)


def _extract_static_routes(
    tree: SectionIndex,
    config: RouteConfig,
    *,
    section_path: str,
    address_family: str,
) -> None:
    for source, edits in iter_grouped_section_edits(
        tree,
        section_path,
    ):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGStaticRoute,
            vdom=source.vdom,
            source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)

        # Route identity comes from:
        #
        #   edit <seq-num>
        #
        # Preserve malformed source rather than dropping the route.
        try:
            attributes["seq_num"] = int(
                source.edit.name
            )
        except ValueError:
            attributes["seq_num"] = None
            attributes["raw_extra"][
                "unparsed_seq_num"
            ] = source.edit.name

        # Derived from the source section rather than a FortiOS field.
        attributes["address_family"] = (
            address_family
        )

        config.static_routes.append(
            FGStaticRoute(**attributes)
        )


def _extract_router_access_lists(
    tree: SectionIndex,
    config: RouteConfig,
) -> None:
    section_path = "router access-list"
    for source, edits in iter_grouped_section_edits(tree, section_path):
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
