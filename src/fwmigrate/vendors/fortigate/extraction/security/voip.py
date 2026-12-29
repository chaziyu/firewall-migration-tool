from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    combine_source_edits,
    get_child_config,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.voip import FGSIPSettings, FGVoIPProfile
from fwmigrate.vendors.fortigate.security.extraction import sanitize_source_attributes


def extract_voip_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "voip profile"
    combined_edits = []
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGVoIPProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        combined = combine_source_edits(edits)
        combined_edits.append(combined)
        sip_child = get_child_config(combined, "sip")
        if sip_child is not None:
            sip_eval = evaluate_config(f"{path} sip", sip_child)
            values["sip"] = FGSIPSettings(
                values=sanitize_source_attributes(sip_eval.values, preserve_keys=True),
                raw_extra=sanitize_source_attributes(sip_eval.untyped_values, preserve_keys=True),
                explicit_fields=set(sip_eval.explicit_fields), unset_fields=set(sip_eval.unset_fields),
            )
            for key, target in (
                ("status", "sip_status"),
                ("rtp", "sip_rtp"),
                ("strict-register", "sip_strict_register"),
                ("invite-rate", "sip_invite_rate"),
                ("register-rate", "sip_register_rate"),
                ("log-violations", "sip_log_violations"),
            ):
                if key in sip_eval.values:
                    values[target] = sip_eval.values[key]
                    values["explicit_fields"].add(target)
        config.voip_profiles.append(FGVoIPProfile(**values))
