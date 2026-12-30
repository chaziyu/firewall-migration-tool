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
from fwmigrate.vendors.fortigate.model.certificates.certificate import FGCertificate
from fwmigrate.vendors.fortigate.model.certificates.config import FGCertificateConfig


def extract_certificates(index: SectionIndex, config: FGCertificateConfig, store: str) -> None:
    for prefix in ("vpn certificate", "certificate"):
        path = f"{prefix} {store}"
        for source in iter_section_edits(index, path):
            evaluation = evaluate_edit(path, source.edit)
            values = source_model_kwargs(evaluation, model_type=FGCertificate, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["store"] = store
            values["private_key_configured"] = secret_present(source.edit, "private-key")
            values["password_configured"] = secret_present(source.edit, "password") or secret_present(source.edit, "passphrase")
            for secret_key in ("private-key", "password", "passphrase"):
                values["raw_extra"].pop(secret_key, None)
            config.certificates.append(FGCertificate(**values))
