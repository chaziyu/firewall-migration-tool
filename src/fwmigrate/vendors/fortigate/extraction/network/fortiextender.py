from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.network.config import FGNetworkConfig
from fwmigrate.vendors.fortigate.model.network.fortiextender import FGFortiExtender


def extract_fortiextenders(index: SectionIndex, config: FGNetworkConfig) -> None:
    path = "extender-controller extender"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiExtender, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["login_password_configured"] = secret_present(source.edit, "login-password")
        values["raw_extra"].pop("login-password", None)
        config.fortiextenders.append(FGFortiExtender(**values))
