from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGEmailAlertSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    username: str | None = None
    mailto1: str | None = None
    mailto2: str | None = None
    mailto3: str | None = None
    filter_mode: str | None = None
    severity: str | None = None
    ips_logs: str | None = None
    firewall_authentication_failure_logs: str | None = None
    ha_logs: str | None = None
    ipsec_errors_logs: str | None = None
    fds_update_logs: str | None = None
    ppp_errors_logs: str | None = None
    sslvpn_authentication_errors_logs: str | None = None
    antivirus_logs: str | None = None
    webfilter_logs: str | None = None
    configuration_changes_logs: str | None = None
    violation_traffic_logs: str | None = None
    admin_login_logs: str | None = None
    fds_license_expiring_warning: str | None = None
    log_disk_usage_warning: str | None = None
    fortiguard_log_quota_warning: str | None = None
    amc_interface_bypass_mode: str | None = None
    fips_cc_errors: str | None = None
    fsso_disconnect_logs: str | None = None
    ssh_logs: str | None = None
    email_interval: int | None = None
    fds_license_expiring_days: int | None = None
    local_disk_usage: int | None = None
    emergency_interval: int | None = None
    alert_interval: int | None = None
    critical_interval: int | None = None
    error_interval: int | None = None
    warning_interval: int | None = None
    notification_interval: int | None = None
    information_interval: int | None = None
    debug_interval: int | None = None


class FGEmailServer(FGScopedSourceModel):
    vdom: str | None = "root"
    type: str | None = None
    server: str | None = None
    authenticate: str | None = None
    username: str | None = None
    security: str | None = None
    ssl_min_proto_version: str | None = None
    reply_to: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    interface_select_method: str | None = None
    interface: str | None = None
    validate_server: str | None = None
    port: int | None = None
    password_configured: bool | None = None
