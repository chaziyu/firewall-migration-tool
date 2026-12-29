from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.network.fortiextender import FGFortiExtender


def _extract_fortiextenders(tree, config):
    path = "extender-controller extender"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiExtender, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["login_password_configured"] = _secret_present(source.edit, "login-password")
        values["raw_extra"].pop("login-password", None)
        config.network.fortiextenders.append(FGFortiExtender(**values))
