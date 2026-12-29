from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGFortiAnalyzerSettings(FGScopedSourceModel):
    target_name: str = "fortianalyzer"
    vdom: str | None = "root"
    status: str | None = None
    server: str | None = None
    source_ip: str | None = None
    upload_option: str | None = None
    reliable: str | None = None
    enc_algorithm: str | None = None
    ssl_min_proto_version: str | None = None
    certificate: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
