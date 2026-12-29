from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGLDAPServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    server: str | None = None
    secondary_server: str | None = None
    tertiary_server: str | None = None
    server_identity_check: str | None = None
    port: int | None = None
    cnid: str | None = None
    dn: str | None = None
    type: str | None = None
    username: str | None = None
    password_configured: bool = False
    group_member_check: str | None = None
    group_search_base: str | None = None
    group_object_filter: str | None = None
    group_filter: str | None = None
    secure: str | None = None
    ca_cert: str | None = None
    client_cert: str | None = None
    client_cert_auth: str | None = None
    member_attr: str | None = None
    account_key_processing: str | None = None
    account_key_filter: str | None = None
    account_key_upn_san: int | None = None
    source_ip: str | None = None
    source_port: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    two_factor: str | None = None
    two_factor_authentication: str | None = None
    two_factor_notification: str | None = None
    two_factor_filter: str | None = None
    password_expiry_warning: str | None = None
    password_renewal: str | None = None
