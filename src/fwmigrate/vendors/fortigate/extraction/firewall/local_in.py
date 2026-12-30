from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.firewall.local_in import FGLocalInPolicy


def extract_local_in_policies(index: SectionIndex, config: FGFirewallConfig, path: str, address_family: str) -> None:
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGLocalInPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        assign_numeric_id(values, source.edit.name, "policy_id")
        config.local_in_policies.append(FGLocalInPolicy(**values))
