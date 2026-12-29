from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.certificates.kerberos import FGKerberosKeytab


def _extract_keytabs(tree, config):
    path = "user krb-keytab"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGKerberosKeytab, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["keytab_configured"] = _secret_present(source.edit, "keytab")
        values["raw_extra"].pop("keytab", None)
        config.certificates.kerberos_keytabs.append(FGKerberosKeytab(**values))
