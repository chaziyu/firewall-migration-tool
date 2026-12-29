from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.firewall.dos import FGDoSAnomaly, FGDoSPolicy


def _extract_anomalies(edits, section_path: str) -> list[FGDoSAnomaly]:
    anomalies: list[FGDoSAnomaly] = []
    anomaly_path = f"{section_path} anomaly"
    for edit in edits:
        for child in edit.children:
            if child.name != "anomaly":
                continue
            for anomaly_edit in child.edits:
                anomaly_eval = evaluate_edit_sequence(anomaly_path, [anomaly_edit])
                anomaly_attrs = source_model_kwargs(
                    anomaly_eval, model_type=FGDoSAnomaly, name=anomaly_edit.name
                )
                anomalies.append(FGDoSAnomaly(**anomaly_attrs))
    return anomalies


def extract_dos_policies(index: SectionIndex, config: FGFirewallConfig) -> None:
    section_path = "firewall DoS-policy"
    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(evaluation, model_type=FGDoSPolicy, vdom=source.vdom, source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["policy_id"] = None
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        anomalies = _extract_anomalies(edits, section_path)
        if anomalies:
            attributes["anomalies"] = anomalies
        config.dos_policies.append(FGDoSPolicy(**attributes))
