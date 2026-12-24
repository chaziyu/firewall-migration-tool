from __future__ import annotations

from typing import Protocol

from ..model.dos_policy import FGDoSAnomaly, FGDoSPolicy
from .common import evaluate_edit_sequence, iter_grouped_section_edits, source_model_kwargs
from .section_index import SectionIndex


class DoSPolicyConfig(Protocol):
    dos_policies: list[FGDoSPolicy]


def extract_dos_policies(tree: SectionIndex, config: DoSPolicyConfig) -> None:
    section_path = "firewall DoS-policy"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(evaluation, model_type=FGDoSPolicy, vdom=source.vdom)
        try:
            attributes["policy_id"] = int(source.edit.name)
        except ValueError:
            attributes["policy_id"] = None
            attributes["raw_extra"]["unparsed_policy_id"] = source.edit.name
        for edit in edits:
            for child in edit.children:
                if child.name != "anomaly":
                    continue
                for anomaly_edit in child.edits:
                    anomaly_path = f"{section_path} anomaly"
                    anomaly_eval = evaluate_edit_sequence(anomaly_path, [anomaly_edit])
                    anomaly_attrs = source_model_kwargs(
                        anomaly_eval, model_type=FGDoSAnomaly, name=anomaly_edit.name
                    )
                    config_policy_anomalies = attributes.setdefault("anomalies", [])
                    config_policy_anomalies.append(FGDoSAnomaly(**anomaly_attrs))
        config.dos_policies.append(FGDoSPolicy(**attributes))
