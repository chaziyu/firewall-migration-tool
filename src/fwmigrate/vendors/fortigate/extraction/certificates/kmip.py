from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.certificates.config import FGCertificateConfig
from fwmigrate.vendors.fortigate.model.certificates.kmip import (
    FGKMIPServer,
    FGKMIPServerEntry,
)


def extract_kmip_servers(index: SectionIndex, config: FGCertificateConfig) -> None:
    path = "vpn kmip-server"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_nodes(path, (source.edit,))
        values = source_model_kwargs(evaluation, model_type=FGKMIPServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        server_list = get_child_config(source.edit, "server-list")
        if server_list is not None:
            values["server_list"] = []
            for edit in server_list.edits:
                child_eval = evaluate_nodes(f"{path} server-list", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGKMIPServerEntry)
                assign_numeric_id(child_values, edit.name)
                values["server_list"].append(FGKMIPServerEntry(**child_values))
        config.kmip_servers.append(FGKMIPServer(**values))
