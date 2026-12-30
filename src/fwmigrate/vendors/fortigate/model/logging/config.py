from __future__ import annotations

from pydantic import BaseModel, Field

from .fortianalyzer import FGFortiAnalyzerSettings
from .fortiguard import FGLogFortiGuardSettings
from .netflow import FGSystemNetflow
from .settings import FGLogDiskSettings, FGLogMemorySettings, FGLogSettings
from .syslog import FGSyslogSettings
from .threat_weight import FGLogThreatWeight


class FGLoggingConfig(BaseModel):
    """Own the logging source collections."""

    netflow_settings: list[FGSystemNetflow] = Field(default_factory=list)
    syslog_settings: list[FGSyslogSettings] = Field(default_factory=list)
    log_memory_settings: list[FGLogMemorySettings] = Field(default_factory=list)
    log_disk_settings: list[FGLogDiskSettings] = Field(default_factory=list)
    log_settings: list[FGLogSettings] = Field(default_factory=list)
    log_threat_weights: list[FGLogThreatWeight] = Field(default_factory=list)
    fortianalyzer_settings: list[FGFortiAnalyzerSettings] = Field(default_factory=list)
    log_fortiguard_settings: list[FGLogFortiGuardSettings] = Field(default_factory=list)
