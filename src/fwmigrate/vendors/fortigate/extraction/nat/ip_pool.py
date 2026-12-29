from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.nat.config import FGNATConfig
from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
from fwmigrate.vendors.fortigate.model.nat.ip_pool_ipv6 import FGIPv6Pool


def extract_ip_pools(
    index: SectionIndex,
    config: FGNATConfig,
) -> None:
    """Extract FortiGate firewall IP-pool source objects."""

    section_path = "firewall ippool"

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
            model_type=FGIPPool,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        config.ip_pools.append(
            FGIPPool(**attributes)
        )

    section_path = "firewall ippool6"
    for source in iter_section_edits(index, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(
            evaluation, model_type=FGIPv6Pool, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.ip_pools.append(FGIPv6Pool(**attributes))
