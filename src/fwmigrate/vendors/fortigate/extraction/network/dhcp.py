from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    extract_numbered_children,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.network.config import FGNetworkConfig
from fwmigrate.vendors.fortigate.model.network.dhcp import (
    FGDHCPExcludeRange,
    FGDHCPIPRange,
    FGDHCPReservedAddress,
    FGDHCPServer,
)
from fwmigrate.vendors.fortigate.model.network.dhcp_ipv6 import (
    FGDHCPv6Option,
    FGDHCPv6PrefixRange,
    FGDHCPv6Range,
    FGDHCPv6Server,
)


def extract_dhcp_servers(
    index: SectionIndex,
    config: FGNetworkConfig,
) -> None:
    """Extract FortiGate DHCP server source objects."""

    section_path = "system dhcp server"

    for source in iter_section_edits(
        index,
        section_path,
    ):
        evaluation = evaluate_edit(
            section_path,
            source.edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGDHCPServer,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        assign_numeric_id(attributes, source.edit.name)
        for child_name, field, model_type in (
            ("ip-range", "ip_ranges", FGDHCPIPRange),
            ("exclude-range", "exclude_ranges", FGDHCPExcludeRange),
            ("reserved-address", "reserved_addresses", FGDHCPReservedAddress),
        ):
            child = get_child_config(source.edit, child_name)
            if child is not None:
                attributes[field] = extract_numbered_children(
                    child.edits, f"{section_path} {child_name}", model_type,
                )

        config.dhcp_servers.append(
            FGDHCPServer(**attributes)
        )


def extract_dhcp6_servers(index: SectionIndex, config: FGNetworkConfig) -> None:
    path = "system dhcp6 server"
    for source in iter_section_edits(index, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGDHCPv6Server, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        assign_numeric_id(values, source.edit.name)
        for child_name, field, model_type in (
            ("ip-range", "ip_ranges", FGDHCPv6Range),
            ("prefix-range", "prefix_ranges", FGDHCPv6PrefixRange),
            ("options", "options", FGDHCPv6Option),
        ):
            child = get_child_config(source.edit, child_name)
            if child is None:
                continue
            values[field] = extract_numbered_children(
                child.edits, f"{path} {child_name}", model_type,
            )
        config.dhcp_servers.append(FGDHCPv6Server(**values))
