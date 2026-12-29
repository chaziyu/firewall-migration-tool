from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.network.sdn import FGSDNProxy


def _extract_sdn_proxy(tree, config):
    path = "system sdn-proxy"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSDNProxy, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.network.sdn_proxies.append(FGSDNProxy(**values))
