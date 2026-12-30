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
    extract_numbered_children,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.dns_filter import (
    FGDNSDomainFilterEntry,
    FGDNSDomainFilterTable,
    FGDNSDomainSettings,
    FGDNSFilterFTGDFilter,
    FGDNSFilterProfile,
    FGDNSFortiGuardSettings,
)


def extract_dns_domain_filter_tables(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "dnsfilter domain-filter"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGDNSDomainFilterTable, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        assign_numeric_id(values, source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = extract_numbered_children(
                entries_cfg.edits, f"{path} entries", FGDNSDomainFilterEntry,
            )
        config.dns_domain_filter_tables.append(FGDNSDomainFilterTable(**values))


def extract_dns_filter_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "dnsfilter profile"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGDNSFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        dom_child = get_child_config(source.edit, "domain-filter")
        if dom_child is not None:
            dom_eval = evaluate_config(f"{path} domain-filter", dom_child)
            values["domain_filter"] = FGDNSDomainSettings(**source_model_kwargs(dom_eval, model_type=FGDNSDomainSettings))
            if "domain-filter-table" in dom_eval.values:
                values["domain_filter_table"] = dom_eval.values["domain-filter-table"]
                values["explicit_fields"].add("domain_filter_table")
        ftgd_child = get_child_config(source.edit, "ftgd-dns")
        if ftgd_child is not None:
            ftgd_eval = evaluate_config(f"{path} ftgd-dns", ftgd_child)
            # A filters-only container has no settings record of its own.
            if ftgd_child.commands:
                values["ftgd_dns"] = FGDNSFortiGuardSettings(**source_model_kwargs(
                    ftgd_eval, model_type=FGDNSFortiGuardSettings,
                ))
            if "options" in ftgd_eval.values:
                values["ftgd_options"] = ftgd_eval.values["options"]
                values["explicit_fields"].add("ftgd_options")
            filters_child = get_child_config(ftgd_child, "filters")
            if filters_child is not None:
                values["ftgd_filters"] = extract_numbered_children(
                    filters_child.edits, f"{path} ftgd-dns filters", FGDNSFilterFTGDFilter,
                )
        config.dns_filter_profiles.append(FGDNSFilterProfile(**values))
