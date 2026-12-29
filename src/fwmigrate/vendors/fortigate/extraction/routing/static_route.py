from __future__ import annotations

from typing import TYPE_CHECKING

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    _extract_router_access_lists,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute

if TYPE_CHECKING:
    from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig

def extract_routes(
    tree: SectionIndex,
    config: FGRoutingConfig,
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
    config: FGRoutingConfig,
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
