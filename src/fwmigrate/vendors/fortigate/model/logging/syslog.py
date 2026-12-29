from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSyslogSettings(FGScopedSourceModel):
    syslog_name: str = "syslogd"
    vdom: str | None = "root"
    status: str | None = None
    server: str | None = None
    mode: str | None = None
    port: int | None = None
    facility: str | None = None
    source_ip: str | None = None
    format: str | None = None
    priority: str | None = None
    max_log_rate: int | None = None
    enc_algorithm: str | None = None
    ssl_min_proto_version: str | None = None
    certificate: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
