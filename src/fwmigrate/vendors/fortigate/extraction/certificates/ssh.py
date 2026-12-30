from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.certificates.config import FGCertificateConfig
from fwmigrate.vendors.fortigate.model.certificates.ssh import (
    FGSSHLocalCredential,
    FGSSHSetting,
)


def extract_ssh_configuration(index: SectionIndex, config: FGCertificateConfig) -> None:
    for source in iter_section_configs(index, "firewall ssh setting"):
        values = source_model_kwargs(
            evaluate_config("firewall ssh setting", source.config), model_type=FGSSHSetting,
            source_scope=source.source_scope, source_parents=source.parent_objects,
        )
        config.ssh_settings.append(FGSSHSetting(vdom=source.vdom, **values))
    for path, destination in (
        ("firewall ssh local-ca", config.ssh_local_cas),
        ("firewall ssh local-key", config.ssh_local_keys),
    ):
        for source in iter_section_edits(index, path):
            values = source_model_kwargs(
                evaluate_edit(path, source.edit), model_type=FGSSHLocalCredential,
                name=source.edit.name,
                secret_flags={"private-key": "private_key_configured", "password": "password_configured"},
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["public_key_configured"] = secret_present(source.edit, "public-key")
            values["raw_extra"].pop("public-key", None)
            destination.append(FGSSHLocalCredential(**values))
