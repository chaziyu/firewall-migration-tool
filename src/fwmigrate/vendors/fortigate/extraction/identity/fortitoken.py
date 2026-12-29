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
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.fortitoken import FGFortiToken


def extract_fortitokens(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user fortitoken"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiToken, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["serial_number"] = source.edit.name
        values["seed_configured"] = secret_present(source.edit, "seed")
        values["activation_code_configured"] = secret_present(source.edit, "activation-code")
        values["raw_extra"].pop("seed", None)
        values["raw_extra"].pop("activation-code", None)
        config.fortitokens.append(FGFortiToken(**values))
