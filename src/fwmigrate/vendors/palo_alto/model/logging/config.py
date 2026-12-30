from __future__ import annotations

from pydantic import BaseModel, Field

from .profiles import (
    PANEmailServerProfile,
    PANHTTPServerProfile,
    PANLogForwardingProfile,
    PANLogSettingCategory,
    PANNetflowServerProfile,
    PANSNMPTrapServerProfile,
    PANSyslogServerProfile,
)


class PANLoggingConfig(BaseModel):
    """Aggregate of extracted PAN-OS logging domain source models."""

    log_forwarding_profiles: list[PANLogForwardingProfile] = Field(default_factory=list)
    log_setting_categories: list[PANLogSettingCategory] = Field(default_factory=list)
    syslog_server_profiles: list[PANSyslogServerProfile] = Field(default_factory=list)
    email_server_profiles: list[PANEmailServerProfile] = Field(default_factory=list)
    snmp_trap_server_profiles: list[PANSNMPTrapServerProfile] = Field(default_factory=list)
    http_server_profiles: list[PANHTTPServerProfile] = Field(default_factory=list)
    netflow_server_profiles: list[PANNetflowServerProfile] = Field(default_factory=list)
