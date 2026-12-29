from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGFSSOGroup(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    server_name: str | None = None
    id: int | None = None
    connector_source: str | None = None


class FGFSSOServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    server: str | None = None
    port: int | None = None
    password_configured: bool = False
    server2: str | None = None
    port2: int | None = None
    server3: str | None = None
    port3: int | None = None
    server4: str | None = None
    port4: int | None = None
    server5: str | None = None
    port5: int | None = None
    ldap_server: str | None = None
    ldap_poll: str | None = None
    ldap_poll_interval: str | None = None
    ldap_poll_filter: str | None = None
    group_poll_interval: int | None = None
    user_info_server: str | None = None
    ssl: str | None = None
    ssl_trusted_cert: str | None = None
    ssl_server_host_ip_check: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    type: str | None = None
    logon_timeout: str | None = None


class FGFSSOPollingEntry(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    server: str | None = None
    default_domain: str | None = None
    user: str | None = None
    password_configured: bool = False
    ldap_server: str | None = None
    poll_frequency: int | None = None
    port: int | None = None
    logon_history: str | None = None
    smb_ntlmv1_auth: str | None = None
    smbv1: str | None = None
