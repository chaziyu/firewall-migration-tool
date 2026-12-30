from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    combine_source_edits,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.protocol_options import (
    FGProtocolOptionsProfile,
    FGProtocolOptionsProtocol,
)


def extract_protocol_options(index: SectionIndex, config: FGSecurityConfig) -> None:
    section_path = "firewall profile-protocol-options"
    combined_edits = []
    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGProtocolOptionsProfile,
            name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        protocols = []
        combined = combine_source_edits(edits)
        combined_edits.append(combined)
        for child in combined.children:
            protocol = child.name
            if protocol not in (
                "cifs", "dns", "ftp", "ftps", "http", "https", "imap", "imaps",
                "mapi", "nntp", "pop3", "pop3s", "smtp", "smtps", "ssh",
            ):
                continue
            child_eval = evaluate_config(f"{section_path} {protocol}", child)
            child_values = source_model_kwargs(child_eval, model_type=FGProtocolOptionsProtocol)
            child_values.update(protocol=protocol, unset_fields=set(child_eval.unset_fields))
            protocols.append(FGProtocolOptionsProtocol(**child_values))
        attributes["protocols"] = protocols
        config.protocol_options_profiles.append(FGProtocolOptionsProfile(**attributes))
