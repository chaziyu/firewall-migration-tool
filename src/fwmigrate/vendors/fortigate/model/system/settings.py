from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSystemSettings(FGScopedSourceModel):
    default_voip_alg_mode: str | None = None
    sip_nat_trace: str | None = None
    h323_direct_model: str | None = None
    vdom: str | None = "root"
    opmode: str | None = None
    ngfw_mode: str | None = None
    inspection_mode: str | None = None
    central_nat: str | None = None
    manageip: str | None = None
    manageip6: str | None = None
    ip: str | None = None
    ip6: str | None = None
    device: str | None = None
    gateway: str | None = None
    gateway6: str | None = None


class FGSessionTTLPort(FGScopedSourceModel):
    id: int | None = None
    protocol: int | None = None
    start_port: int | None = None
    end_port: int | None = None
    timeout: int | None = None
    vdom: str | None = "root"


class FGGlobalSettings(FGScopedSourceModel):
    snat_route_change: str | None = None
    auth_ike_saml_port: int | None = None
    sslvpn_web_mode: str | None = None
    ip_src_port_range: str | None = None
    management_port_use_admin_sport: str | None = None
    vdom: str | None = "root"
    hostname: str | None = None
    alias: str | None = None
    timezone: str | None = None
    gui_theme: str | None = None
    admin_port: int | None = None
    admin_sport: int | None = None
    admin_ssh_port: int | None = None
    admin_telnet_port: int | None = None
    admintimeout: int | None = None
    admin_https_redirect: str | None = None
    admin_ssh_v1: str | None = None
    admin_scp: str | None = None
    admin_server_cert: str | None = None
    admin_login_max: str | None = None
    admin_lockout_threshold: int | None = None
    admin_lockout_duration: int | None = None
    forticloud_account_enforcement: str | None = None
    admin_password_policy: str | None = None
    password_policy_scope: str | None = None
    management_mode: str | None = None
    switch_controller: str | None = None
    wireless_mode: str | None = None
    vdom_mode: str | None = None
    vdom_admin: str | None = None
    internal_switch_mode: str | None = None
    cfg_save: str | None = None
    revision_backup_on_logout: str | None = None
    pre_login_banner: str | None = None
    post_login_banner: str | None = None
    language: str | None = None
    dh_params: int | None = None
    ldapconntimeout: int | None = None
    remoteauthtimeout: int | None = None
