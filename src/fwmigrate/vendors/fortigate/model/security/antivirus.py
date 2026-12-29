from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGAntivirusSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    machine_learning_detection: str | None = None
    grayware: str | None = None


class FGAVProtocolConfig(FGScopedSourceModel):
    protocol: str
    av_scan: str | None = None
    options: str | None = None
    archive_block: list[str] = Field(default_factory=list)
    archive_log: list[str] = Field(default_factory=list)
    outbreak_prevention: str | None = None
    quarantine: str | None = None
    emulator: str | None = None
    executables: str | None = None
    external_blocklist: str | None = None
    content_disarm: str | None = None


class FGAntivirusProfile(FGScopedSourceModel):
    external_blocklist_enable_all: str | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    inspection_mode: str | None = None
    ftgd_analytics: str | None = None
    analytics_db: str | None = None
    mobile_malware_db: str | None = None
    av_virus_log: str | None = None
    av_block_log: str | None = None
    extended_log: str | None = None
    scan_mode: str | None = None
    replacemsg_group: str | None = None
    ems_threat_feed: str | None = None
    outbreak_prevention: str | None = None
    outbreak_prevention_archive_scan: str | None = None
    scan_botnet_connections: str | None = None
    protocols: list[FGAVProtocolConfig] = Field(default_factory=list)
