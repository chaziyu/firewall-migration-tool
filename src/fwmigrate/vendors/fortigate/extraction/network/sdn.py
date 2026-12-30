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
from fwmigrate.vendors.fortigate.model.network.sdn import FGSDNProxy


def extract_sdn_proxies(index: SectionIndex, config: FGNetworkConfig) -> None:
    path = "system sdn-proxy"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSDNProxy, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.sdn_proxies.append(FGSDNProxy(**values))
