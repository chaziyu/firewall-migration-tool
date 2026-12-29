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
from fwmigrate.vendors.fortigate.model.certificates.config import FGCertificateConfig
from fwmigrate.vendors.fortigate.model.certificates.kerberos import FGKerberosKeytab


def extract_keytabs(index: SectionIndex, config: FGCertificateConfig) -> None:
    path = "user krb-keytab"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGKerberosKeytab, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["keytab_configured"] = secret_present(source.edit, "keytab")
        values["raw_extra"].pop("keytab", None)
        config.kerberos_keytabs.append(FGKerberosKeytab(**values))
