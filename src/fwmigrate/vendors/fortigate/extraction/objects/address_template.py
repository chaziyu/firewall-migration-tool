from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.address_templates import (
    FGAddress6Template,
    FGAddress6TemplateSegment,
    FGAddress6TemplateValue,
)
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig


def extract_address6_templates(index: SectionIndex, config: FGObjectConfig) -> None:
    path = "firewall address6-template"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_nodes(path, (source.edit,))
        values = source_model_kwargs(evaluation, model_type=FGAddress6Template, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        segments = get_child_config(source.edit, "subnet-segment")
        if segments is not None:
            values["segments"] = []
            for edit in segments.edits:
                segment_path = f"{path} subnet-segment"
                segment_eval = evaluate_nodes(segment_path, (edit,))
                segment_values = source_model_kwargs(segment_eval, model_type=FGAddress6TemplateSegment)
                assign_numeric_id(segment_values, edit.name)
                child = get_child_config(edit, "values")
                if child is not None:
                    segment_values["values"] = []
                    for value_edit in child.edits:
                        value_eval = evaluate_nodes(f"{segment_path} values", (value_edit,))
                        value_attributes = source_model_kwargs(value_eval, model_type=FGAddress6TemplateValue, name=value_edit.name)
                        segment_values["values"].append(FGAddress6TemplateValue(**value_attributes))
                values["segments"].append(FGAddress6TemplateSegment(**segment_values))
        config.address_templates_ipv6.append(FGAddress6Template(**values))
