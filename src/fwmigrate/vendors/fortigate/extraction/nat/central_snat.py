from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT
from fwmigrate.vendors.fortigate.model.nat.config import FGNATConfig


def extract_central_snat(index: SectionIndex, config: FGNATConfig) -> None:
    section = "firewall central-snat-map"
    for source, edits in iter_grouped_section_edits(index, section):
        attributes = source_model_kwargs(
            evaluate_edit_sequence(section, edits),
            model_type=FGCentralSNAT,
            vdom=source.vdom,
            source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        config.central_snat_rules.append(FGCentralSNAT(**attributes))
