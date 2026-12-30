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
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.web_filter import (
    FGURLFilterEntry,
    FGURLFilterTable,
    FGWebFilterFTGDFilter,
    FGWebFilterFTGDSettings,
    FGWebFilterLocalCategory,
    FGWebFilterLocalRating,
    FGWebFilterOverride,
    FGWebFilterOverrideSettings,
    FGWebFilterProfile,
    FGWebFilterSearchEngine,
    FGWebFilterWebSettings,
)


def extract_web_filter_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "webfilter profile"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWebFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        web_child = get_child_config(source.edit, "web")
        if web_child is not None:
            web_eval = evaluate_config(f"{path} web", web_child)
            values["web_settings"] = FGWebFilterWebSettings(**source_model_kwargs(
                web_eval, model_type=FGWebFilterWebSettings, vdom=source.vdom,
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name))
            for key, target in (
                ("urlfilter-table", "urlfilter_table"),
                ("block-invalid-url", "block_invalid_url"),
                ("safe-search", "safe_search"),
                ("youtube-restrict", "youtube_restrict"),
            ):
                if key in web_eval.values:
                    values[target] = web_eval.values[key]
                    values["explicit_fields"].add(target)
        override = get_child_config(source.edit, "override")
        if override is not None:
            values["override_settings"] = FGWebFilterOverrideSettings(**source_model_kwargs(
                evaluate_config(f"{path} override", override), model_type=FGWebFilterOverrideSettings,
            ))
        ftgd_child = get_child_config(source.edit, "ftgd-wf")
        if ftgd_child is not None:
            ftgd_eval = evaluate_config(f"{path} ftgd-wf", ftgd_child)
            settings = source_model_kwargs(
                ftgd_eval,
                model_type=FGWebFilterFTGDSettings,
                field_map={"ovrd": "overrides"},
            )
            values["ftgd_wf"] = FGWebFilterFTGDSettings(**settings)
            for key, target in (("options", "ftgd_options"), ("ovrd", "ftgd_ovrd")):
                if key in ftgd_eval.values:
                    values[target] = ftgd_eval.values[key]
                    values["explicit_fields"].add(target)
            filters_child = get_child_config(ftgd_child, "filters")
            if filters_child is not None:
                values["ftgd_filters"] = []
                for edit in filters_child.edits:
                    child_eval = evaluate_edit(f"{path} ftgd-wf filters", edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGWebFilterFTGDFilter)
                    assign_numeric_id(child_values, edit.name)
                    values["ftgd_filters"].append(FGWebFilterFTGDFilter(**child_values))
        config.web_filter_profiles.append(FGWebFilterProfile(**values))


def extract_url_filter_tables(index: SectionIndex, config: FGSecurityConfig) -> None:
    path = "webfilter urlfilter"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGURLFilterTable, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        assign_numeric_id(values, source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = []
            for edit in entries_cfg.edits:
                child_eval = evaluate_edit(f"{path} entries", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGURLFilterEntry)
                assign_numeric_id(child_values, edit.name)
                values["entries"].append(FGURLFilterEntry(**child_values))
        config.url_filter_tables.append(FGURLFilterTable(**values))


def extract_web_filter_search_engines(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'webfilter search-engine', 'web_filter_search_engines', FGWebFilterSearchEngine)


def extract_web_filter_local_categories(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'webfilter ftgd-local-cat', 'web_filter_local_categories', FGWebFilterLocalCategory)


def extract_web_filter_local_ratings(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'webfilter ftgd-local-rating', 'web_filter_local_ratings', FGWebFilterLocalRating, id_field='url')


def extract_web_filter_overrides(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'webfilter override', 'web_filter_overrides', FGWebFilterOverride, numeric_id=True)
