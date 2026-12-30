from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    combine_source_edits,
    get_child_config,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.dlp import FGDLPRecord
from fwmigrate.vendors.fortigate.security.extraction import sanitize_source_attributes


def _record_fields(evaluation, name, vdom, *, scope=None, parents=()):
    fields = source_model_kwargs(
        evaluation, model_type=FGDLPRecord, name=name, vdom=vdom,
        source_scope=scope, source_key=name, source_parents=parents,
        field_map={"proto": "protocol", "file-pattern": "filepattern"},
    )
    # Older exports can carry a single protocol instead of a proto list.
    if isinstance(fields.get("protocol"), str):
        fields["protocol"] = [fields["protocol"]]
    return fields


def extract_dlp_configuration(index: SectionIndex, config: FGSecurityConfig) -> None:
    for path in ("dlp profile", "dlp sensor", "dlp dictionary", "dlp data-type", "dlp filepattern", "dlp sensitivity"):
        destination = config.dlp_profiles if path == "dlp profile" else config.dlp_dependencies
        for source, edits in iter_grouped_section_edits(index, path):
            combined = combine_source_edits(edits)
            evaluation = evaluate_edit_sequence(path, edits)
            values = sanitize_source_attributes(evaluation.values, preserve_keys=True)
            children = []
            child_names = {
                "dlp profile": ("rule",),
                "dlp sensor": ("entries", "filter"),
                "dlp dictionary": ("entries",),
                "dlp filepattern": ("entries",),
            }.get(path, ())
            for child_name in child_names:
                child_config = get_child_config(combined, child_name)
                if child_config is not None:
                    for edit in child_config.edits:
                        child_path = f"{path} {child_name}"
                        child_eval = evaluate_edit_sequence(child_path, [edit])
                        child_values = _record_fields(child_eval, edit.name, source.vdom, scope=source.source_scope, parents=(*source.parent_objects, source.edit.name))
                        if child_path == "dlp filepattern entries" and "file_type" in child_values:
                            child_values["file_type"] = [int(value) if value.isdecimal() else value for value in child_values["file_type"]]
                        child_values["id"] = int(edit.name) if edit.name.isdigit() else None
                        child_values["source_path"] = child_path
                        child_values["values"] = sanitize_source_attributes(
                            child_eval.values, preserve_keys=True
                        )
                        child_values["explicit_fields"] = set(child_eval.explicit_fields)
                        children.append(FGDLPRecord(**child_values))
            record_values = _record_fields(evaluation, source.edit.name, source.vdom, scope=source.source_scope, parents=source.parent_objects)
            record_values["id"] = int(source.edit.name) if source.edit.name.isdigit() else None
            record_values["source_path"] = path
            record_values.update(values=values, explicit_fields=set(evaluation.explicit_fields), children=children)
            destination.append(FGDLPRecord(**record_values))
