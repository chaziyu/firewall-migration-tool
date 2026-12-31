"""FortiGate system section declarations."""

from fwmigrate.vendors.fortigate.extraction.system.admin import (
    extract_admin_configuration,
)
from fwmigrate.vendors.fortigate.extraction.system.dns import extract_dns_databases
from fwmigrate.vendors.fortigate.extraction.system.email import extract_email_settings
from fwmigrate.vendors.fortigate.extraction.system.ha import extract_ha_settings
from fwmigrate.vendors.fortigate.extraction.system.ntp import extract_ntp_settings
from fwmigrate.vendors.fortigate.extraction.system.settings import (
    extract_session_ttl_ports,
)
from fwmigrate.vendors.fortigate.extraction.system.snmp import (
    extract_snmp_communities,
    extract_snmp_users,
)
from fwmigrate.vendors.fortigate.model.system.diagnostics import (
    FGAffinityInterrupt,
    FGOnDemandSniffer,
    FGSerialPort,
)
from fwmigrate.vendors.fortigate.model.system.dns import FGDNSSettings
from fwmigrate.vendors.fortigate.model.system.fortiguard import FGFortiGuard
from fwmigrate.vendors.fortigate.model.system.settings import (
    FGGlobalSettings,
    FGSystemSettings,
)
from fwmigrate.vendors.fortigate.model.system.snmp import FGSNMPSysinfo
from fwmigrate.vendors.fortigate.model.system.storage import FGSystemStorage

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system session-ttl port",
        cli_overrides=field_shapes(
            integers=(
                "end-port",
                "protocol",
                "start-port",
                "timeout",
            ),
        ),
        destination=("system", "session_ttl_ports"),
        identity="id",
        inventory_order=3,
        handler=extract_session_ttl_ports,
        order=(25, 0),
    )
)

register_section(
    SectionSpec(
        path="system settings",
        cli_fields=(
            "central-nat",
            "default-voip-alg-mode",
            "device",
            "gateway",
            "gateway6",
            "h323-direct-model",
            "inspection-mode",
            "ip",
            "ip6",
            "manageip",
            "manageip6",
            "ngfw-mode",
            "opmode",
            "sip-nat-trace",
        ),
        destination=("system", "system_settings"),
        identity=None,
        inventory_order=9,
        model=FGSystemSettings,
        mode="config",
        order=(45, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall on-demand-sniffer",
        cli_fields=(
            "advanced-filter",
            "hosts",
            "interface",
            "max-packet-count",
            "non-ip-packet",
        ),
        cli_overrides=field_shapes(
            lists=(
                "ports",
                "protocols",
            ),
        ),
        destination=("system", "on_demand_sniffers"),
        inventory_order=62,
        model=FGOnDemandSniffer,
        merge_repeated=True,
        order=(34, 0),
    )
)

register_section(
    SectionSpec(
        path="system affinity-interrupt",
        cli_fields=(
            "affinity-cpumask",
            "default-affinity-cpumask",
            "interrupt",
        ),
        destination=("system", "affinity_interrupts"),
        identity="id",
        inventory_order=63,
        model=FGAffinityInterrupt,
        merge_repeated=True,
        order=(35, 0),
    )
)

register_section(
    SectionSpec(
        path="system serial-port",
        destination=("system", "serial_ports"),
        inventory_order=64,
        model=FGSerialPort,
        merge_repeated=True,
        order=(36, 0),
    )
)

register_section(
    SectionSpec(
        path="system dns-database",
        cli_overrides=field_shapes(
            scalars=(
                "authoritative",
                "domain",
                "status",
                "type",
                "view",
            ),
            lists=("forwarder",),
        ),
        destination=("system", "dns_databases"),
        inventory_order=102,
        handler=extract_dns_databases,
        order=(41, 0),
    )
)

register_section(
    SectionSpec(
        path="system dns-database dns-entry",
        cli_overrides=field_shapes(
            scalars=(
                "canonical-name",
                "hostname",
                "ip",
                "ipv6",
                "status",
                "type",
            ),
            integers=(
                "preference",
                "ttl",
            ),
        ),
        destination=("system", "dns_databases"),
        identity="id",
        inventory_order=103,
        nested_fields=("dns_entries",),
        parent_fields=("name",),
        owner="system dns-database",
    )
)

register_section(
    SectionSpec(
        path="system admin",
        cli_overrides=field_shapes(
            scalars=(
                "accprofile",
                "accprofile-override",
                "comments",
                "email-to",
                "fortitoken",
                "guest-auth",
                "password-expire",
                "peer-auth",
                "peer-group",
                "remote-auth",
                "remote-group",
                "schedule",
                "sms-custom-server",
                "sms-phone",
                "sms-server",
                "ssh-certificate",
                "two-factor",
                "two-factor-authentication",
                "two-factor-notification",
                "wildcard",
            ),
            lists=(
                "guest-usergroups",
                "vdom",
            ),
        ),
        destination=("system", "administrators"),
        inventory_order=167,
        handler=extract_admin_configuration,
        order=(133, 0),
    )
)

register_section(
    SectionSpec(
        path="system accprofile",
        cli_overrides=field_shapes(
            scalars=(
                "admintimeout-override",
                "authgrp",
                "cli-config",
                "cli-diagnose",
                "cli-exec",
                "cli-get",
                "cli-show",
                "comments",
                "ftviewgrp",
                "fwgrp",
                "loggrp",
                "netgrp",
                "scope",
                "secfabgrp",
                "sysgrp",
                "system-execute-ssh",
                "system-execute-telnet",
                "utmgrp",
                "vpngrp",
                "wanoptgrp",
                "wifi",
            ),
            integers=("admintimeout",),
        ),
        destination=("system", "admin_profiles"),
        inventory_order=168,
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system accprofile fwgrp-permission",
        cli_overrides=field_shapes(
            scalars=(
                "address",
                "others",
                "policy",
                "schedule",
                "service",
            ),
        ),
        destination=("system", "admin_profiles"),
        identity=None,
        inventory_order=169,
        nested_fields=("firewall_permission",),
        parent_fields=("name",),
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system accprofile loggrp-permission",
        cli_overrides=field_shapes(
            scalars=(
                "config",
                "data-access",
                "report-access",
                "threat-weight",
            ),
        ),
        destination=("system", "admin_profiles"),
        identity=None,
        inventory_order=170,
        nested_fields=("log_permission",),
        parent_fields=("name",),
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system accprofile netgrp-permission",
        cli_overrides=field_shapes(
            scalars=(
                "cfg",
                "packet-capture",
                "route-cfg",
            ),
        ),
        destination=("system", "admin_profiles"),
        identity=None,
        inventory_order=171,
        nested_fields=("network_permission",),
        parent_fields=("name",),
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system accprofile sysgrp-permission",
        cli_overrides=field_shapes(
            scalars=(
                "admin",
                "cfg",
                "mnt",
                "upd",
            ),
        ),
        destination=("system", "admin_profiles"),
        identity=None,
        inventory_order=172,
        nested_fields=("system_permission",),
        parent_fields=("name",),
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system accprofile utmgrp-permission",
        cli_overrides=field_shapes(
            scalars=(
                "antivirus",
                "application-control",
                "casb",
                "dlp",
                "dnsfilter",
                "emailfilter",
                "endpoint-control",
                "file-filter",
                "icap",
                "ips",
                "videofilter",
                "virtual-patch",
                "voip",
                "waf",
                "webfilter",
            ),
        ),
        destination=("system", "admin_profiles"),
        identity=None,
        inventory_order=173,
        nested_fields=("utm_permission",),
        parent_fields=("name",),
        owner="system admin",
    )
)

register_section(
    SectionSpec(
        path="system ha",
        cli_overrides=field_shapes(
            scalars=(
                " standalone-config-sync",
                "authentication",
                "encryption",
                "group-name",
                "ha-direct",
                "ha-mgmt-status",
                "hbdev",
                "link-failed-signal",
                "load-balance-all",
                "mode",
                "multicast-ttl",
                "override",
                "override-wait-time",
                "route-hold",
                "route-ttl",
                "route-wait",
                "schedule",
                "session-pickup",
                "session-pickup-connectionless",
                "session-pickup-delay",
                "session-pickup-expectation",
                "session-pickup-nat",
                "standalone-config-sync",
                "standalone-mgmt-vdom",
                "unicast-hb",
                "unicast-hb-netmask",
                "unicast-hb-peerip",
            ),
            lists=(
                "monitor",
                "pingserver-monitor-interface",
                "secondary-vcluster",
            ),
            integers=(
                "arps",
                "arps-interval",
                "cpu-threshold",
                "group-id",
                "hb-interval",
                "hb-lost-threshold",
                "hello-holddown",
                "memory-threshold",
                "priority",
                "sync-packet-balance",
                "weight",
            ),
        ),
        destination=("system", "ha_settings"),
        identity=None,
        inventory_order=179,
        handler=extract_ha_settings,
        order=(54, 0),
    )
)

register_section(
    SectionSpec(
        path="system global",
        cli_fields=(
            "admin-https-redirect",
            "admin-lockout-duration",
            "admin-lockout-threshold",
            "admin-login-max",
            "admin-password-policy",
            "admin-port",
            "admin-scp",
            "admin-server-cert",
            "admin-sport",
            "admin-ssh-port",
            "admin-ssh-v1",
            "admin-telnet-port",
            "admintimeout",
            "alias",
            "auth-ike-saml-port",
            "cfg-save",
            "dh-params",
            "forticloud-account-enforcement",
            "gui-theme",
            "hostname",
            "internal-switch-mode",
            "ip-src-port-range",
            "language",
            "ldapconntimeout",
            "management-mode",
            "management-port-use-admin-sport",
            "password-policy-scope",
            "post-login-banner",
            "pre-login-banner",
            "remoteauthtimeout",
            "revision-backup-on-logout",
            "snat-route-change",
            "sslvpn-web-mode",
            "switch-controller",
            "timezone",
            "vdom-mode",
            "wireless-mode",
        ),
        cli_overrides=field_shapes(
            scalars=(
                " revision-backup-on-logout",
                "vdom-Admin",
            ),
        ),
        destination=("system", "global_settings"),
        identity=None,
        inventory_order=180,
        model=FGGlobalSettings,
        destination_policy="tuple",
        mode="config",
        order=(39, 0),
    )
)

register_section(
    SectionSpec(
        path="system dns",
        cli_fields=(
            "dns-cache-limit",
            "dns-cache-ttl",
            "dns-over-tls",
            "domain",
            "interface",
            "interface-select-method",
            "ip6-primary",
            "ip6-secondary",
            "primary",
            "protocol",
            "retry",
            "secondary",
            "server-hostname",
            "source-ip",
            "ssl-certificate",
            "timeout",
        ),
        destination=("system", "dns_settings"),
        identity=None,
        inventory_order=181,
        model=FGDNSSettings,
        destination_policy="tuple",
        mode="config",
        order=(40, 0),
    )
)

register_section(
    SectionSpec(
        path="alertemail setting",
        cli_overrides=field_shapes(
            scalars=(
                "FDS-license-expiring-warning",
                "FDS-update-logs",
                "FIPS-CC-errors",
                "FSSO-disconnect-logs",
                "HA-logs",
                "IPS-logs",
                "IPsec-errors-logs",
                "PPP-errors-logs",
                "admin-login-logs",
                "amc-interface-bypass-mode",
                "antivirus-logs",
                "configuration-changes-logs",
                "filter-mode",
                "firewall-authentication-failure-logs",
                "fortiguard-log-quota-warning",
                "log-disk-usage-warning",
                "mailto1",
                "mailto2",
                "mailto3",
                "severity",
                "ssh-logs",
                "sslvpn-authentication-errors-logs",
                "username",
                "violation-traffic-logs",
                "webfilter-logs",
            ),
            integers=(
                "FDS-license-expiring-days",
                "alert-interval",
                "critical-interval",
                "debug-interval",
                "email-interval",
                "emergency-interval",
                "error-interval",
                "information-interval",
                "local-disk-usage",
                "notification-interval",
                "warning-interval",
            ),
        ),
        destination=("system", "email_alert_settings"),
        identity=None,
        inventory_order=182,
        handler=extract_email_settings,
        order=(43, 0),
    )
)

register_section(
    SectionSpec(
        path="system email-server",
        cli_overrides=field_shapes(
            scalars=(
                "authenticate",
                "interface",
                "interface-select-method",
                "password",
                "reply-to",
                "security",
                "server",
                "source-ip",
                "source-ip6",
                "ssl-min-proto-version",
                "type",
                "username",
                "validate-server",
            ),
            integers=("port",),
        ),
        destination=("system", "email_servers"),
        identity=None,
        inventory_order=183,
        owner="alertemail setting",
    )
)

register_section(
    SectionSpec(
        path="system ntp",
        cli_overrides=field_shapes(
            scalars=(
                "authentication",
                "ntpsync",
                "server-mode",
                "source-ip",
                "source-ip6",
                "type",
            ),
            lists=("interface",),
            integers=("syncinterval",),
        ),
        destination=("system", "ntp_settings"),
        identity=None,
        inventory_order=184,
        handler=extract_ntp_settings,
        order=(42, 0),
    )
)

register_section(
    SectionSpec(
        path="system ntp ntpserver",
        cli_overrides=field_shapes(
            scalars=(
                "authentication",
                "interface",
                "interface-select-method",
                "ip-type",
                "ntpv3",
                "server",
            ),
            integers=("key-id",),
        ),
        destination=("system", "ntp_settings"),
        identity="id",
        inventory_order=185,
        nested_fields=("ntpservers",),
        owner="system ntp",
    )
)

register_section(
    SectionSpec(
        path="system ha ha-mgmt-interfaces",
        cli_overrides=field_shapes(
            scalars=(
                "dst",
                "gateway",
                "gateway6",
                "interface",
            ),
        ),
        destination=("system", "ha_settings"),
        identity="id",
        inventory_order=188,
        nested_fields=("ha_mgmt_interfaces",),
        owner="system ha",
    )
)

register_section(
    SectionSpec(
        path="system snmp sysinfo",
        cli_fields=(
            "contact-info",
            "description",
            "engine-id",
            "location",
            "status",
            "trap-high-cpu-threshold",
            "trap-log-full-threshold",
            "trap-low-memory-threshold",
        ),
        destination=("system", "snmp_sysinfo"),
        identity=None,
        inventory_order=189,
        model=FGSNMPSysinfo,
        mode="config",
        order=(55, 0),
    )
)

register_section(
    SectionSpec(
        path="system snmp community",
        cli_overrides=field_shapes(
            scalars=(
                "mib-view",
                "name",
                "query-v1-status",
                "query-v2c-status",
                "status",
                "trap-v1-status",
                "trap-v2c-status",
                "vdoms",
            ),
            lists=("events",),
            integers=(
                "query-v1-port",
                "query-v2c-port",
                "trap-v1-lport",
                "trap-v1-rport",
                "trap-v2c-lport",
                "trap-v2c-rport",
            ),
        ),
        destination=("system", "snmp_communities"),
        identity="id",
        inventory_order=190,
        handler=extract_snmp_communities,
        order=(56, 0),
    )
)

register_section(
    SectionSpec(
        path="system snmp community hosts",
        cli_overrides=field_shapes(
            scalars=(
                "ha-direct",
                "host-type",
                "interface",
                "interface-select-method",
                "ip",
                "source-ip",
            ),
        ),
        destination=("system", "snmp_communities"),
        identity="id",
        inventory_order=191,
        nested_fields=("hosts",),
        parent_fields=("id",),
        owner="system snmp community",
    )
)

register_section(
    SectionSpec(
        path="system snmp user",
        cli_overrides=field_shapes(
            scalars=(
                "auth-proto",
                "ha-direct",
                "mib-view",
                "priv-proto",
                "queries",
                "query-port",
                "security-level",
                "source-ip",
                "source-ipv6",
                "status",
                "vdoms",
            ),
            lists=(
                "events",
                "notify-hosts",
                "notify-hosts6",
            ),
            integers=("notify-port",),
        ),
        destination=("system", "snmp_users"),
        inventory_order=192,
        handler=extract_snmp_users,
        order=(57, 0),
    )
)

register_section(
    SectionSpec(
        path="system fortiguard",
        cli_fields=(
            "antispam-cache",
            "antispam-cache-ttl",
            "antispam-timeout",
            "auto-join-forticloud",
            "ddns-server-ip",
            "ddns-server-port",
            "fortiguard-anycast",
            "fortiguard-anycast-source",
            "interface",
            "interface-select-method",
            "load-balance-servers",
            "outbreak-prevention-cache",
            "port",
            "protocol",
            "sandbox-region",
            "service-account-id",
            "source-ip",
            "source-ip6",
            "update-server-location",
            "webfilter-cache",
            "webfilter-cache-ttl",
            "webfilter-sdns-server-ip",
            "webfilter-timeout",
        ),
        cli_overrides=field_shapes(
            scalars=("webfilter-sdns-Server-port",),
        ),
        destination=("system", "fortiguard"),
        identity=None,
        inventory_order=193,
        model=FGFortiGuard,
        mode="config",
        order=(58, 0),
    )
)

register_section(
    SectionSpec(
        path="system storage",
        cli_fields=(
            "device",
            "media-status",
            "order",
            "partition",
            "size",
            "status",
            "usage",
            "wanopt-mode",
        ),
        destination=("system", "system_storage_entries"),
        inventory_order=377,
        model=FGSystemStorage,
        merge_repeated=True,
        order=(123, 0),
    )
)
