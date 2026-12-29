from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.network.config import FGNetworkConfig
from fwmigrate.vendors.fortigate.model.network.ipam import (
    FGIPAMExclusion,
    FGIPAMPool,
    FGIPAMRule,
    FGSystemIPAM,
)
from fwmigrate.vendors.fortigate.nodes import ConfigNode


def extract_ipam_settings(index: SectionIndex, config: FGNetworkConfig) -> None:
    path = "system ipam"
    groups = {}
    for source in iter_section_configs(index, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        values = source_model_kwargs(evaluate_config(path, combined), model_type=FGSystemIPAM, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        for section, model, field in (("pools", FGIPAMPool, "pools"), ("rules", FGIPAMRule, "rules")):
            grouped = {}
            for block in blocks:
                for child in block.children:
                    if child.name == section:
                        for edit in child.edits:
                            grouped.setdefault(edit.name, []).append(edit)
            for name, edits in grouped.items():
                attrs = source_model_kwargs(evaluate_edit_sequence(f"{path} {section}", edits), model_type=model, name=name)
                if section == "pools":
                    exclusions = {}
                    for edit in edits:
                        for child in edit.children:
                            if child.name == "exclude":
                                for subedit in child.edits:
                                    exclusions.setdefault(subedit.name, []).append(subedit)
                    for subname, subedits in exclusions.items():
                        sub = source_model_kwargs(evaluate_edit_sequence(f"{path} pools exclude", subedits), model_type=FGIPAMExclusion)
                        assign_numeric_id(sub, subname)
                        attrs.setdefault("exclusions", []).append(FGIPAMExclusion(**sub))
                values.setdefault(field, []).append(model(**attrs))
        config.ipam_settings.append(FGSystemIPAM(**values))
