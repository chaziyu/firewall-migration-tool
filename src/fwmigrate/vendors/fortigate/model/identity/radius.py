from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGRADIUSServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    server: str | None = None
    secret_configured: bool = False
    secondary_server: str | None = None
    secondary_secret_configured: bool = False
    tertiary_server: str | None = None
    tertiary_secret_configured: bool = False
    timeout: int | None = None
    radius_port: int | None = None
    auth_type: str | None = None
    nas_ip: str | None = None
    nas_ip6: str | None = None
    nas_id: str | None = None
    nas_id_type: str | None = None
    all_usergroup: str | None = None
    use_management_vdom: str | None = None
    sso_attribute: str | None = None
    sso_attribute_key: str | None = None
    rsso: str | None = None
    rsso_radius_server_port: str | None = None
    rsso_radius_response: str | None = None
    rsso_validate_request_secret: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    h3c_compatibility: str | None = None
    password_renewal: str | None = None
    password_encoding: str | None = None
    acct_all_servers: str | None = None
    acct_interim_interval: int | None = None
    switch_controller_acct_fast_framedip_detect: str | None = None
    transport_protocol: str | None = None
    ca_cert: str | None = None
    client_cert: str | None = None
    tls_min_proto_version: str | None = None
    server_identity_check: str | None = None
    radius_class: list[str] = Field(default_factory=list)
