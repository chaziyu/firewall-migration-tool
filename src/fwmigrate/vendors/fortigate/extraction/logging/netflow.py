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
from fwmigrate.vendors.fortigate.model.logging.config import FGLoggingConfig
from fwmigrate.vendors.fortigate.model.logging.netflow import (
    FGNetflowCollector,
    FGSystemNetflow,
)
from fwmigrate.vendors.fortigate.nodes import ConfigNode


def extract_netflow_settings(index: SectionIndex, config: FGLoggingConfig) -> None:
    path = "system netflow"
    groups = {}
    for source in iter_section_configs(index, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        values = source_model_kwargs(evaluate_config(path, combined), model_type=FGSystemNetflow, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        collector_edits = {}
        for block in blocks:
            for child in block.children:
                if child.name == "collectors":
                    for edit in child.edits:
                        collector_edits.setdefault(edit.name, []).append(edit)
        for name, edits in collector_edits.items():
            evaluation = evaluate_edit_sequence(f"{path} collectors", edits)
            attrs = source_model_kwargs(evaluation, model_type=FGNetflowCollector)
            assign_numeric_id(attrs, name)
            values.setdefault("collectors", []).append(FGNetflowCollector(**attrs))
        config.netflow_settings.append(FGSystemNetflow(**values))
