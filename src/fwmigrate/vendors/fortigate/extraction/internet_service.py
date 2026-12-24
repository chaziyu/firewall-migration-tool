from __future__ import annotations

from typing import Protocol

from ..model.internet_service import FGInternetServiceName
from .common import evaluate_edit_sequence, iter_grouped_section_edits, source_model_kwargs
from .section_index import SectionIndex


class InternetServiceConfig(Protocol):
    internet_service_names: list[FGInternetServiceName]


def extract_internet_service_names(tree: SectionIndex, config: InternetServiceConfig) -> None:
    section_path = "firewall internet-service-name"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGInternetServiceName, name=source.edit.name, vdom=source.vdom
        )
        try:
            attributes["internet_service_id"] = int(attributes["internet_service_id"])
        except (KeyError, TypeError, ValueError):
            attributes["internet_service_id"] = None
            value = evaluation.values.get("internet-service-id", [None])[0]
            if value is not None:
                attributes["raw_extra"]["unparsed_internet_service_id"] = value
        config.internet_service_names.append(FGInternetServiceName(**attributes))
