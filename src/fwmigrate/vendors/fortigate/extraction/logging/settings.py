from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.logging.fortianalyzer import (
    FGFortiAnalyzerSettings,
)
from fwmigrate.vendors.fortigate.model.logging.settings import (
    FGLogDiskSettings,
    FGLogMemorySettings,
    FGLogSettings,
)
from fwmigrate.vendors.fortigate.model.logging.syslog import FGSyslogSettings


def _extract_syslog_setting(tree, config, path: str, syslog_name: str):
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGSyslogSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["syslog_name"] = syslog_name
        config.logging.syslog_settings.append(FGSyslogSettings(**values))


def _extract_log_disk_settings(tree, config):
    path = "log disk setting"
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGLogDiskSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["upload_password_configured"] = _secret_present(source.config, "uploadpass")
        values["raw_extra"].pop("uploadpass", None)
        config.logging.log_disk_settings.append(FGLogDiskSettings(**values))


def _extract_fortianalyzer_setting(tree, config, path: str, target_name: str):
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGFortiAnalyzerSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["target_name"] = target_name
        config.logging.fortianalyzer_settings.append(FGFortiAnalyzerSettings(**values))


def _extract_selected_log_memory_settings(tree, config):
    _extract_config_settings(tree, config, 'log memory setting', 'log_memory_settings', FGLogMemorySettings)


def _extract_selected_log_settings(tree, config):
    _extract_config_settings(tree, config, 'log setting', 'log_settings', FGLogSettings)
