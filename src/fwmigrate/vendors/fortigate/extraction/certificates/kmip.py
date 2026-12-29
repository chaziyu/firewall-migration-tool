from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.certificates.config import FGCertificateConfig
from fwmigrate.vendors.fortigate.model.certificates.kmip import (
    FGKMIPServer,
    FGKMIPServerEntry,
)


def extract_kmip_servers(index: SectionIndex, config: FGCertificateConfig) -> None:
    path = "vpn kmip-server"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGKMIPServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        server_list = get_child_config(source.edit, "server-list")
        if server_list is not None:
            values["server_list"] = []
            for edit in server_list.edits:
                child_eval = evaluate_edit(f"{path} server-list", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGKMIPServerEntry)
                _assign_numeric_id(child_values, edit.name)
                values["server_list"].append(FGKMIPServerEntry(**child_values))
        config.kmip_servers.append(FGKMIPServer(**values))
