from __future__ import annotations

from ..model.dlp import FGDLPRecord
from .common import evaluate_edit, get_child_config, iter_section_edits, source_model_kwargs


def extract_dlp(tree, config) -> None:
    for path in ("dlp profile", "dlp sensor", "dlp dictionary", "dlp data-type", "dlp filepattern"):
        destination = config.dlp_profiles if path == "dlp profile" else config.dlp_dependencies
        for source in iter_section_edits(tree, path):
            evaluation = evaluate_edit(path, source.edit)
            values = dict(evaluation.values)
            children = []
            child_name = {"dlp profile": "rule", "dlp sensor": "entries", "dlp dictionary": "entries", "dlp filepattern": "entries"}.get(path)
            child_config = get_child_config(source.edit, child_name) if child_name else None
            if child_config is not None:
                for edit in child_config.edits:
                    child_path = f"{path} {child_name}"
                    child_eval = evaluate_edit(child_path, edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGDLPRecord, name=edit.name, vdom=source.vdom)
                    if child_path == "dlp filepattern entries" and "file_type" in child_values:
                        child_values["file_type"] = [int(value) if value.isdecimal() else value for value in child_values["file_type"]]
                    child_values["id"] = int(edit.name) if edit.name.isdigit() else None
                    child_values["source_path"] = child_path
                    child_values["values"] = dict(child_eval.values)
                    child_values["explicit_fields"] = set(child_eval.explicit_fields)
                    children.append(FGDLPRecord(**child_values))
            record_values = source_model_kwargs(evaluation, model_type=FGDLPRecord, name=source.edit.name, vdom=source.vdom)
            record_values["id"] = int(source.edit.name) if source.edit.name.isdigit() else None
            record_values["source_path"] = path
            record_values.update(values=values, explicit_fields=set(evaluation.explicit_fields), children=children)
            destination.append(FGDLPRecord(**record_values))
