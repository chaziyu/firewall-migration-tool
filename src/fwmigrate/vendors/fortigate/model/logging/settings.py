from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGLogMemorySettings(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    diskfull: str | None = None


class FGLogDiskSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    ips_archive: str | None = None
    maximum_log_age: int | None = None
    upload: str | None = None
    upload_destination: str | None = None
    upload_ip: str | None = None
    upload_user: str | None = None
    upload_password_configured: bool = False
    upload_folder: str | None = None
    upload_format: str | None = None
    upload_time: int | None = None
    upload_ssl_conn: str | None = None
    diskfull: str | None = None
    log_quota: str | None = None
    dlp_archive_quota: str | None = None
    report_quota: str | None = None
    max_log_file_size: int | None = None
    roll_schedule: str | None = None
    roll_day: int | None = None
    roll_time: str | None = None
    full_first_warning_threshold: int | None = None
    full_second_warning_threshold: int | None = None
    full_final_warning_threshold: int | None = None
    interface: str | None = None
    interface_select_method: str | None = None


class FGLogSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    resolve_ip: str | None = None
    resolve_port: str | None = None
    log_user_in_upper: str | None = None
    fwpolicy_implicit_log: str | None = None
    fwpolicy6_implicit_log: str | None = None
    log_invalid_packet: str | None = None
    local_in_allow: str | None = None
    local_in_deny_unicast: str | None = None
    local_in_deny_broadcast: str | None = None
    local_out: str | None = None
    local_out_ioc_detection: str | None = None
    daemon_log: str | None = None
    neighbor_event: str | None = None
    expolicy_implicit_log: str | None = None
    faz_override: str | None = None
    syslog_override: str | None = None
    rest_api_set: str | None = None
    rest_api_get: str | None = None
    custom_log_fields: list[str] = Field(default_factory=list)
    brief_traffic_format: str | None = None
    user_anonymize: str | None = None
