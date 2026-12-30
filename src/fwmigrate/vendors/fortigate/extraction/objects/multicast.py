from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.address import FGMulticastAddress
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig


def extract_multicast_addresses(index: SectionIndex, config: FGObjectConfig) -> None:
    for path, family in (("firewall multicast-address", "ipv4"), ("firewall multicast-address6", "ipv6")):
        for source, edits in iter_grouped_section_edits(index, path):
            evaluation = evaluate_edit_sequence(path, edits)
            values = source_model_kwargs(
                evaluation, model_type=FGMulticastAddress,
                name=source.edit.name, vdom=source.vdom,
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["family"] = family
            config.multicast_addresses.append(FGMulticastAddress(**values))
