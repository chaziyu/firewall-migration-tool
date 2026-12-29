from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.ssl_ssh import (
    FGSSLSSHExemption,
    FGSSLSSHProfile,
    FGSSLSSHProtocolConfig,
)


def extract_ssl_ssh_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "firewall ssl-ssh-profile"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSSLSSHProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        protocols = []
        for proto in ("ssl", "https", "ftps", "imaps", "pop3s", "smtps", "ssh", "dot"):
            child = get_child_config(source.edit, proto)
            if child is not None:
                child_eval = evaluate_config(f"{path} {proto}", child)
                child_values = source_model_kwargs(child_eval, model_type=FGSSLSSHProtocolConfig)
                child_values["protocol"] = proto
                protocols.append(FGSSLSSHProtocolConfig(**child_values))
        values["protocols"] = protocols
        exemptions_cfg = get_child_config(source.edit, "ssl-exempt")
        if exemptions_cfg is not None:
            values["exemptions"] = []
            for edit in exemptions_cfg.edits:
                child_eval = evaluate_edit(f"{path} ssl-exempt", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGSSLSSHExemption)
                assign_numeric_id(child_values, edit.name)
                values["exemptions"].append(FGSSLSSHExemption(**child_values))
        config.ssl_ssh_profiles.append(FGSSLSSHProfile(**values))
