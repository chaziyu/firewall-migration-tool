from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.identity.fortitoken import FGFortiToken


def _extract_fortitokens(tree, config):
    path = "user fortitoken"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiToken, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["serial_number"] = source.edit.name
        values["seed_configured"] = _secret_present(source.edit, "seed")
        values["activation_code_configured"] = _secret_present(source.edit, "activation-code")
        values["raw_extra"].pop("seed", None)
        values["raw_extra"].pop("activation-code", None)
        config.identity.fortitokens.append(FGFortiToken(**values))
