"""FortiGate selected section models (system)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGNetflowCollector(BaseModel):
    id: int | None = None
    collector_ip: str | None = None
    collector_port: int | None = None
    source_ip: str | None = None
    interface_select_method: str | None = None
    interface: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemNetflow(BaseModel):
    vdom: str | None = "root"
    collectors: list[FGNetflowCollector] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGAuthenticationRule(BaseModel):
    name: str
    status: str | None = None
    srcintf: list[str] | None = None
    srcaddr: list[str] | None = None
    dstaddr: list[str] | None = None
    protocol: str | None = None
    active_auth_method: str | None = None
    sso_auth_method: str | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGAuthenticationScheme(BaseModel):
    name: str
    method: str | None = None
    user_database: list[str] | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSessionTTLPort(BaseModel):
    id: int | None = None
    protocol: int | None = None
    start_port: int | None = None
    end_port: int | None = None
    timeout: int | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGKerberosKeytab(BaseModel):
    name: str
    vdom: str | None = "root"
    keytab_configured: bool = False
    ldap_server: list[str] = Field(default_factory=list)
    pac_data: str | None = None
    principal: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGOnDemandSniffer(BaseModel):
    name: str
    vdom: str | None = "root"
    advanced_filter: str | None = None
    hosts: str | None = None
    interface: str | None = None
    max_packet_count: int | None = None
    non_ip_packet: str | None = None
    ports: list[int] = Field(default_factory=list)
    protocols: list[int] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGAffinityInterrupt(BaseModel):
    id: int | None = None
    affinity_cpumask: str | None = None
    default_affinity_cpumask: str | None = None
    interrupt: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSerialPort(BaseModel):
    name: str
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemGlobal(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGEmailAlertSettings(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGEmailServer(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGSystemDNS(BaseModel):
    vdom: str | None = "root"
    primary: str | None = None
    secondary: str | None = None
    protocol: str | None = None
    ssl_certificate: str | None = None
    server_hostname: str | None = None
    domain: list[str] = Field(default_factory=list)
    ip6_primary: str | None = None
    ip6_secondary: str | None = None
    timeout: int | None = None
    retry: int | None = None
    dns_cache_limit: int | None = None
    dns_cache_ttl: int | None = None
    source_ip: str | None = None
    interface_select_method: str | None = None
    interface: list[str] = Field(default_factory=list)
    dns_over_tls: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGNTPServerEntry(BaseModel):
    id: int | None = None
    server: str | None = None
    ntpv3: str | None = None
    authentication: str | None = None
    key_id: int | None = None
    key_configured: bool = False
    interface: str | None = None
    interface_select_method: str | None = None
    ip_type: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemNTP(BaseModel):
    vdom: str | None = "root"
    ntpsync: str | None = None
    type: str | None = None
    syncinterval: int | None = None
    server_mode: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    authentication: str | None = None
    key_configured: bool = False
    interface: list[str] = Field(default_factory=list)
    ntpservers: list[FGNTPServerEntry] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGHAMgmtInterface(BaseModel):
    id: int | None = None
    interface: str | None = None
    gateway: str | None = None
    gateway6: str | None = None
    dst: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemHA(BaseModel):
    vdom: str | None = "root"
    mode: str | None = None
    group_id: int | None = None
    group_name: str | None = None
    priority: int | None = None
    hbdev: str | None = None
    session_pickup: str | None = None
    session_pickup_connectionless: str | None = None
    session_pickup_expectation: str | None = None
    session_pickup_nat: str | None = None
    session_pickup_delay: str | None = None
    override: str | None = None
    override_wait_time: str | None = None
    schedule: str | None = None
    load_balance_all: str | None = None
    monitor: list[str] = Field(default_factory=list)
    pingserver_monitor_interface: list[str] = Field(default_factory=list)
    secondary_vcluster: list[str] = Field(default_factory=list)
    ha_mgmt_status: str | None = None
    ha_mgmt_interfaces: list[FGHAMgmtInterface] = Field(default_factory=list)
    ha_direct: str | None = None
    unicast_hb: str | None = None
    unicast_hb_peerip: str | None = None
    unicast_hb_netmask: str | None = None
    encryption: str | None = None
    authentication: str | None = None
    password_configured: bool = False
    hb_interval: int | None = None
    hb_lost_threshold: int | None = None
    hello_holddown: int | None = None
    arps: int | None = None
    arps_interval: int | None = None
    sync_packet_balance: int | None = None
    weight: int | None = None
    cpu_threshold: int | None = None
    memory_threshold: int | None = None
    route_ttl: str | None = None
    route_wait: str | None = None
    route_hold: str | None = None
    multicast_ttl: str | None = None
    link_failed_signal: str | None = None
    standalone_mgmt_vdom: str | None = None
    standalone_config_sync: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSNMPSysinfo(BaseModel):
    vdom: str | None = "root"
    status: str | None = None
    description: str | None = None
    location: str | None = None
    contact_info: str | None = None
    engine_id: str | None = None
    trap_high_cpu_threshold: int | None = None
    trap_low_memory_threshold: int | None = None
    trap_log_full_threshold: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSNMPCommunityHost(BaseModel):
    id: int | None = None
    ip: str | None = None
    source_ip: str | None = None
    ha_direct: str | None = None
    host_type: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSNMPCommunity(BaseModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    community_configured: bool = False
    status: str | None = None
    query_v1_status: str | None = None
    query_v1_port: int | None = None
    query_v2c_status: str | None = None
    query_v2c_port: int | None = None
    trap_v1_status: str | None = None
    trap_v1_lport: int | None = None
    trap_v1_rport: int | None = None
    trap_v2c_status: str | None = None
    trap_v2c_lport: int | None = None
    trap_v2c_rport: int | None = None
    events: list[str] = Field(default_factory=list)
    mib_view: str | None = None
    vdoms: str | None = None
    hosts: list[FGSNMPCommunityHost] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSNMPUser(BaseModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    security_level: str | None = None
    auth_proto: str | None = None
    auth_pwd_configured: bool = False
    priv_proto: str | None = None
    priv_pwd_configured: bool = False
    queries: str | None = None
    query_port: str | None = None
    notify_hosts: list[str] = Field(default_factory=list)
    notify_hosts6: list[str] = Field(default_factory=list)
    notify_port: int | None = None
    source_ip: str | None = None
    source_ipv6: str | None = None
    ha_direct: str | None = None
    events: list[str] = Field(default_factory=list)
    mib_view: str | None = None
    vdoms: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiGuard(BaseModel):
    vdom: str | None = "root"
    fortiguard_anycast: str | None = None
    fortiguard_anycast_source: str | None = None
    protocol: str | None = None
    port: int | None = None
    service_account_id: str | None = None
    load_balance_servers: str | None = None
    auto_join_forticloud: int | None = None
    update_server_location: str | None = None
    sandbox_region: str | None = None
    webfilter_sdns_server_ip: str | None = None
    webfilter_sdns_server_port: str | None = None
    webfilter_cache: str | None = None
    webfilter_cache_ttl: int | None = None
    webfilter_timeout: int | None = None
    antispam_cache: str | None = None
    antispam_cache_ttl: int | None = None
    antispam_timeout: int | None = None
    outbreak_prevention_cache: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    ddns_server_ip: str | None = None
    ddns_server_port: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLDAPServer(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRADIUSServer(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGTACACSServer(BaseModel):
    name: str
    vdom: str | None = "root"
    server: str | None = None
    secret_configured: bool = False
    secondary_server: str | None = None
    secondary_secret_configured: bool = False
    tertiary_server: str | None = None
    tertiary_secret_configured: bool = False
    port: int | None = None
    authen_type: str | None = None
    authorization: str | None = None
    source_ip: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFSSOServer(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFSSOPolling(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiToken(BaseModel):
    serial_number: str
    vdom: str | None = "root"
    status: str | None = None
    comments: str | None = None
    license: str | None = None
    os_ver: str | None = None
    reg_id: str | None = None
    activation_expire: int | None = None
    seed_configured: bool = False
    activation_code_configured: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGUserSetting(BaseModel):
    vdom: str | None = "root"
    auth_type: str | None = None
    auth_cert: str | None = None
    auth_ca_cert: str | None = None
    auth_secure_http: str | None = None
    auth_http_basic: str | None = None
    auth_ssl_allow_renegotiation: str | None = None
    auth_timeout: int | None = None
    auth_timeout_type: str | None = None
    auth_portal_timeout: int | None = None
    auth_blackout_time: int | None = None
    auth_invalid_max: str | None = None
    auth_lockout_threshold: str | None = None
    auth_lockout_duration: str | None = None
    per_policy_disclaimer: str | None = None
    radius_ses_timeout_act: str | None = None
    auth_on_demand: str | None = None
    auth_ssl_min_proto_version: str | None = None
    auth_ssl_max_proto_version: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGPasswordPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    expire_status: str | None = None
    expire_days: int | None = None
    warn_days: str | None = None
    min_lower_case_letter: int | None = None
    min_upper_case_letter: int | None = None
    min_non_alphanumeric: int | None = None
    min_number: int | None = None
    minimum_length: int | None = None
    min_change_characters: int | None = None
    change_4_characters: str | None = None
    reuse_password: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemPasswordPolicy(BaseModel):
    vdom: str | None = "root"
    status: str | None = None
    apply_to: list[str] = Field(default_factory=list)
    minimum_length: int | None = None
    min_lower_case_letter: int | None = None
    min_upper_case_letter: int | None = None
    min_non_alphanumeric: int | None = None
    min_number: int | None = None
    min_change_characters: int | None = None
    expire_status: str | None = None
    expire_day: int | None = None
    reuse_password: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSyslogSetting(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLogMemorySetting(BaseModel):
    vdom: str | None = "root"
    status: str | None = None
    diskfull: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLogDiskSetting(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLogSetting(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGUserGuest(BaseModel):
    id: str
    vdom: str | None = "root"
    user_id: str | None = None
    type: str | None = None
    sponsor: str | None = None
    company: str | None = None
    email: str | None = None
    mobile_phone: str | None = None
    expiration: int | None = None
    password_configured: bool = False
    comment: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiAnalyzerSetting(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLogFortiGuardSetting(BaseModel):
    vdom: str | None = "root"
    status: str | None = None
    upload_option: str | None = None
    upload_interval: str | None = None
    upload_day: str | None = None
    upload_time: str | None = None
    enc_algorithm: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemStorage(BaseModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    media_status: str | None = None
    order: int | None = None
    partition: str | None = None
    device: str | None = None
    size: int | None = None
    usage: str | None = None
    wanopt_mode: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
