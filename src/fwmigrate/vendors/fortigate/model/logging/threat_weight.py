from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGThreatWeightLevel(FGScopedSourceModel):
    low: int | None = None
    medium: int | None = None
    high: int | None = None
    critical: int | None = None


class FGThreatWeightIPS(FGScopedSourceModel):
    info_severity: str | None = None
    low_severity: str | None = None
    medium_severity: str | None = None
    high_severity: str | None = None
    critical_severity: str | None = None


class FGThreatWeightMalware(FGScopedSourceModel):
    virus_infected: str | None = None
    virus_file_type_executable: str | None = None
    virus_outbreak_prevention: str | None = None
    virus_scan_error: str | None = None
    botnet_connection: str | None = None
    command_blocked: str | None = None
    file_blocked: str | None = None
    oversize: str | None = None
    switch_proto: str | None = None
    mimefragmented: str | None = None
    content_disarm: str | None = None
    fortisandbox: str | None = None
    fortindr: str | None = None
    malware_list: str | None = None
    ems_threat_feed: str | None = None
    fsa_malicious: str | None = None
    fsa_high_risk: str | None = None
    fsa_medium_risk: str | None = None
    inline_block: str | None = None


class FGThreatWeightCategoryEntry(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    level: str | None = None


class FGLogThreatWeight(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    blocked_connection: str | None = None
    failed_connection: str | None = None
    url_block_detected: str | None = None
    url_block_detect: str | None = None
    botnet_connection_detected: str | None = None
    level: FGThreatWeightLevel | None = None
    ips: FGThreatWeightIPS | None = None
    malware: FGThreatWeightMalware | None = None
    web: list[FGThreatWeightCategoryEntry] = Field(default_factory=list)
    application: list[FGThreatWeightCategoryEntry] = Field(default_factory=list)
