from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.primitives import assign_numeric_id
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.firewall.multicast import FGMulticastPolicy


def extract_multicast_policies(index: SectionIndex, config: FGFirewallConfig) -> None:
    path = "firewall multicast-policy"
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGMulticastPolicy, vdom=source.vdom, source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)
        assign_numeric_id(values, source.edit.name, "policy_id")
        config.multicast_policies.append(FGMulticastPolicy(**values))
