from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.logging.config import FGLoggingConfig
from fwmigrate.vendors.fortigate.model.logging.fortianalyzer import (
    FGFortiAnalyzerSettings,
)
from fwmigrate.vendors.fortigate.model.logging.settings import (
    FGLogDiskSettings,
    FGLogMemorySettings,
    FGLogSettings,
)
from fwmigrate.vendors.fortigate.model.logging.syslog import FGSyslogSettings


def extract_syslog_settings(index: SectionIndex, config: FGLoggingConfig, path: str, syslog_name: str) -> None:
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGSyslogSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["syslog_name"] = syslog_name
        config.syslog_settings.append(FGSyslogSettings(**values))


def extract_log_disk_settings(index: SectionIndex, config: FGLoggingConfig) -> None:
    path = "log disk setting"
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGLogDiskSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["upload_password_configured"] = secret_present(source.config, "uploadpass")
        values["raw_extra"].pop("uploadpass", None)
        config.log_disk_settings.append(FGLogDiskSettings(**values))


def extract_fortianalyzer_settings(index: SectionIndex, config: FGLoggingConfig, path: str, target_name: str) -> None:
    for source in iter_section_configs(index, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGFortiAnalyzerSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        values["target_name"] = target_name
        config.fortianalyzer_settings.append(FGFortiAnalyzerSettings(**values))


def extract_log_memory_settings(index: SectionIndex, config: FGLoggingConfig) -> None:
    extract_settings(index, config, 'log memory setting', 'log_memory_settings', FGLogMemorySettings)


def extract_log_settings(index: SectionIndex, config: FGLoggingConfig) -> None:
    extract_settings(index, config, 'log setting', 'log_settings', FGLogSettings)
