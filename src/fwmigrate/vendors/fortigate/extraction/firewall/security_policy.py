from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGSecurityPolicy


def extract_security_policies(index: SectionIndex, config: FGFirewallConfig) -> None:
    section_path = "firewall security-policy"
    for source in iter_section_edits(index, section_path):
        evaluation = evaluate_edit(section_path, source.edit)
        attributes = source_model_kwargs(evaluation, model_type=FGSecurityPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["policy_id"] = None
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        config.security_policies.append(FGSecurityPolicy(**attributes))
