from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
    _extract_tuple_config_settings,
)
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.dns import (
    FGDNSDatabase,
    FGDNSDatabaseEntry,
    FGDNSSettings,
)


def extract_dns_databases(index: SectionIndex, config: FGSystemConfig) -> None:
    path = "system dns-database"
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGDNSDatabase, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries: list[FGDNSDatabaseEntry] = []
        for edit in edits:
            for child in edit.children:
                if child.name != "dns-entry":
                    continue
                for entry_edit in child.edits:
                    entry_eval = evaluate_edit(f"{path} dns-entry", entry_edit)
                    entry_vals = source_model_kwargs(entry_eval, model_type=FGDNSDatabaseEntry)
                    _assign_numeric_id(entry_vals, entry_edit.name)
                    entries.append(FGDNSDatabaseEntry(**entry_vals))
        values["dns_entries"] = entries
        config.dns_databases.append(FGDNSDatabase(**values))


def extract_dns_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    _extract_tuple_config_settings(index, config, 'system dns', 'dns_settings', FGDNSSettings)
