from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.waf import FGWAFChild, FGWAFProfile
from fwmigrate.vendors.fortigate.nodes import ConfigNode
from fwmigrate.vendors.fortigate.security.extraction import sanitize_source_attributes


def extract_waf_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "waf profile"
    combined_configs = []
    for source, edits in iter_grouped_section_edits(index, path):
        values = source_model_kwargs(evaluate_edit_sequence(path, edits), model_type=FGWAFProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        children = []
        blocks = {}
        def walk(node, parent_path):
            child_path = f"{parent_path} {node.name}"
            if node.commands:
                blocks.setdefault(child_path, []).append(node)
            for child in node.children:
                walk(child, child_path)
        for edit in edits:
            for child in edit.children:
                walk(child, path)
        for child_path, nodes in blocks.items():
            combined = ConfigNode(name=child_path, commands=[command for node in nodes for command in node.commands])
            combined_configs.append(combined)
            result = evaluate_config(child_path, combined)
            children.append(FGWAFChild(source_path=child_path,
                values=sanitize_source_attributes(result.values, preserve_keys=True),
                raw_extra=sanitize_source_attributes(result.untyped_values, preserve_keys=True),
                explicit_fields=set(result.explicit_fields), unset_fields=set(result.unset_fields)))
        values["children"] = children
        config.waf_profiles.append(FGWAFProfile(**values))
