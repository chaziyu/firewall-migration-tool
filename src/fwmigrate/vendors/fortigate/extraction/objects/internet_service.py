from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.internet_service import (
    FGInternetServiceCustom,
    FGInternetServiceCustomEntry,
    FGInternetServiceCustomPortRange,
    FGInternetServiceName,
)


class InternetServiceConfig(Protocol):
    internet_service_names: list[FGInternetServiceName]
    custom_internet_services: list[FGInternetServiceCustom]


def _parse_optional_int(raw_value: str) -> int | None:
    try:
        return int(raw_value)
    except (TypeError, ValueError):
        return None


def extract_internet_service_names(tree: SectionIndex, config: InternetServiceConfig) -> None:
    section_path = "firewall internet-service-name"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGInternetServiceName, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        try:
            attributes["internet_service_id"] = int(attributes["internet_service_id"])
        except (KeyError, TypeError, ValueError):
            attributes["internet_service_id"] = None
            value = evaluation.values.get("internet-service-id", [None])[0]
            if value is not None:
                attributes["raw_extra"]["unparsed_internet_service_id"] = value
        config.internet_service_names.append(FGInternetServiceName(**attributes))

    extract_internet_service_custom(tree, config)


def extract_internet_service_custom(tree: SectionIndex, config: InternetServiceConfig) -> None:
    section_path = "firewall internet-service-custom"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGInternetServiceCustom, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries: list[FGInternetServiceCustomEntry] = []
        for edit in edits:
            for child in edit.children:
                if child.name != "entry":
                    continue
                for entry_edit in child.edits:
                    entry_eval = evaluate_edit(f"{section_path} entry", entry_edit)
                    entry_attrs = source_model_kwargs(entry_eval, model_type=FGInternetServiceCustomEntry, source_key=entry_edit.name)
                    entry_id = _parse_optional_int(entry_edit.name)
                    if entry_id is None:
                        entry_attrs["raw_extra"]["unparsed_id"] = entry_edit.name
                    entry_attrs["id"] = entry_id
                    port_ranges: list[FGInternetServiceCustomPortRange] = []
                    for pr_child in entry_edit.children:
                        if pr_child.name != "port-range":
                            continue
                        for pr_edit in pr_child.edits:
                            pr_eval = evaluate_edit(f"{section_path} entry port-range", pr_edit)
                            pr_attrs = source_model_kwargs(pr_eval, model_type=FGInternetServiceCustomPortRange, source_key=pr_edit.name)
                            pr_id = _parse_optional_int(pr_edit.name)
                            if pr_id is None:
                                pr_attrs["raw_extra"]["unparsed_id"] = pr_edit.name
                            pr_attrs["id"] = pr_id
                            port_ranges.append(FGInternetServiceCustomPortRange(**pr_attrs))
                    entry_attrs["port_ranges"] = port_ranges
                    entries.append(FGInternetServiceCustomEntry(**entry_attrs))
        attributes["entries"] = entries
        config.custom_internet_services.append(FGInternetServiceCustom(**attributes))
