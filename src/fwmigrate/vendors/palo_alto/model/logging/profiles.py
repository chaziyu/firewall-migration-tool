from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANLogForwardingProfile(PANNamedSourceModel):
    description: str | None = None
    enhanced_application_logging: str | None = None
    match_list: list[dict[str, Any]] | None = None


class PANLogSettingCategory(PANNamedSourceModel):
    category: str | None = None
    match_list: list[dict[str, Any]] | None = None


class PANSyslogServerProfile(PANNamedSourceModel):
    servers: list[dict[str, Any]] | None = None


class PANEmailServerProfile(PANNamedSourceModel):
    servers: list[dict[str, Any]] | None = None


class PANSNMPTrapServerProfile(PANNamedSourceModel):
    version: dict[str, Any] | None = None


class PANHTTPServerProfile(PANNamedSourceModel):
    servers: list[dict[str, Any]] | None = None
    tag_registration: str | None = None


class PANNetflowServerProfile(PANNamedSourceModel):
    template_refresh_rate: dict[str, Any] | None = None
    active_timeout: str | None = None
    export_pan_fields: str | None = None
    export_enterprise_fields: str | None = None
    servers: list[dict[str, Any]] | None = None
