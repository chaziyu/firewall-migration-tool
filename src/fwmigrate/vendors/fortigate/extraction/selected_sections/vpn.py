"""FortiGate selected section extractors (vpn)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...model.certificates.kmip import FGKMIPServer, FGKMIPServerEntry
from ...model.certificates.certificate import FGCertificate
from ...model.vpn.ike import FGIKESettings, FGSystemIKEDHGroup
from ..common import (
    evaluate_config, evaluate_edit, get_child_config,
    iter_section_configs, iter_section_edits, source_model_kwargs,
)

if TYPE_CHECKING:
    pass


from .shared import (
    _assign_numeric_id,
    _secret_present,
)


def _extract_kmip(tree, config):
    path = "vpn kmip-server"
    for source in iter_section_edits(tree, path):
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
        config.certificates.kmip_servers.append(FGKMIPServer(**values))

def _extract_system_ike(tree, config):
    path = "system ike"
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGIKESettings, source_scope=source.source_scope, source_parents=source.parent_objects)
        for child in source.config.children:
            if not child.name.startswith("dh-group-"):
                continue
            child_path = f"{path} {child.name}"
            child_values = source_model_kwargs(
                evaluate_config(child_path, child), model_type=FGSystemIKEDHGroup,
            )
            child_values["group"] = child.name.removeprefix("dh-group-")
            values.setdefault("dh_groups", []).append(FGSystemIKEDHGroup(**child_values))
        config.vpn.ike_settings.append(FGIKESettings(**values))

def _extract_certificates(tree, config, store: str):
    for prefix in ("vpn certificate", "certificate"):
        path = f"{prefix} {store}"
        for source in iter_section_edits(tree, path):
            evaluation = evaluate_edit(path, source.edit)
            values = source_model_kwargs(evaluation, model_type=FGCertificate, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["store"] = store
            values["private_key_configured"] = _secret_present(source.edit, "private-key")
            values["password_configured"] = _secret_present(source.edit, "password") or _secret_present(source.edit, "passphrase")
            for secret_key in ("private-key", "password", "passphrase"):
                values["raw_extra"].pop(secret_key, None)
            config.certificates.certificates.append(FGCertificate(**values))
