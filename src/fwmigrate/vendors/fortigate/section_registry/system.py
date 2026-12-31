"""FortiGate section registry definitions (system)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, field_shapes, register_section

register_section(
    SectionSpec(
        source_path="system switch-interface",
        fields=field_shapes(
            lists=_fields("member"),
            scalars=_fields("vdom", "intra-switch-policy"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system interface secondaryip",
        fields=field_shapes(
            lists=_fields(
                "allowaccess",
            ),
            integers=_fields(
                "ha-priority",
            ),
            scalars=_fields(
                "ip",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system zone tagging",
        fields=field_shapes(
            lists=_fields(
                "tags",
            ),
            scalars=_fields(
                "category",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall addrgrp",
        fields=field_shapes(
            lists=_fields(
                "member",
                "exclude-member",
            ),
            integers=_fields(
                "color",
            ),
            scalars=_fields(
                "exclude",
                "comment",
                "type",
                "category",
                "allow-routing",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall addrgrp6",
        fields=field_shapes(
            lists=_fields(
                "member",
                "exclude-member",
            ),
            integers=_fields(
                "color",
            ),
            scalars=_fields(
                "exclude",
                "comment",
                "type",
                "category",
                "allow-routing",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall addrgrp tagging",
        fields=field_shapes(
            lists=_fields(
                "tags",
            ),
            scalars=_fields(
                "category",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system session-helper",
        fields=field_shapes(
            integers=_fields("id", "port", "protocol"),
            scalars=_fields("name"),
        ),
    )
)

register_section(SectionSpec(
    source_path="authentication scheme",
    fields=field_shapes(
            scalars=_fields("method"),
            lists=_fields("user-database"),
        ),
))

register_section(SectionSpec(
    source_path="authentication rule",
    fields=field_shapes(
            scalars=_fields("status", "active-auth-method", "sso-auth-method", "protocol"),
            lists=_fields("srcintf", "srcaddr", "dstaddr"),
        ),
))

register_section(SectionSpec(
    source_path="system session-ttl port",
    fields=field_shapes(
            integers=_fields("protocol", "start-port", "end-port", "timeout"),
        ),
))

register_section(SectionSpec(source_path="user krb-keytab", fields=field_shapes(
            lists=_fields("ldap-server"),
            scalars=_fields("pac-data", "principal"),
        )))

register_section(SectionSpec(source_path="system sdn-proxy", fields=field_shapes(
            integers=_fields("server-port"),
            scalars=_fields("server", "type", "username"),
        )))

register_section(SectionSpec(source_path="firewall on-demand-sniffer", fields=field_shapes(
            lists=_fields("ports", "protocols"),
            integers=_fields("max-packet-count"),
            scalars=_fields("advanced-filter", "hosts", "interface", "non-ip-packet"),
        )))

register_section(SectionSpec(source_path="system affinity-interrupt", fields=field_shapes(
            scalars=_fields("affinity-cpumask", "default-affinity-cpumask", "interrupt"),
        )))

register_section(SectionSpec(source_path="system serial-port"))

register_section(
    SectionSpec(
        source_path="firewall profile-protocol-options",
        fields=field_shapes(
            scalars=_fields("comment", "oversize-log", "replacemsg-group", "rpc-over-http", "switching-protocols-log"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall shaper per-ip-shaper",
        fields=field_shapes(
            integers=_fields("max-bandwidth", "max-concurrent-session", "max-concurrent-tcp-session", "max-concurrent-udp-session"),
            scalars=_fields("bandwidth-unit", "diffserv-forward", "diffserv-reverse", "diffservcode-forward", "diffservcode-rev"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall traffic-class",
        fields=field_shapes(
            scalars=_fields("class-name"),
        ),
    )
)

register_section(SectionSpec(
    source_path="system dns-database",
    fields=field_shapes(
            lists=_fields("forwarder"),
            scalars=_fields("status", "domain", "type", "view", "authoritative"),
        ),
))

register_section(SectionSpec(
    source_path="system dns-database dns-entry",
    fields=field_shapes(
            integers=_fields("ttl", "preference"),
            scalars=_fields("status", "type", "ip", "ipv6", "hostname", "canonical-name"),
        ),
))

register_section(
    SectionSpec(
        source_path="user local",
        fields=field_shapes(
            integers=_fields(
                "id",
                "auth-concurrent-value",
                "authtimeout",
            ),
            scalars=_fields(
                "auth-concurrent-override",
                "email-to",
                "fortitoken",
                "ldap-server",
                "passwd-policy",
                "passwd-time",
                "ppk-identity",
                "qkd-profile",
                "radius-server",
                "sms-custom-server",
                "sms-phone",
                "sms-server",
                "status",
                "tacacs+-server",
                "two-factor",
                "two-factor-authentication",
                "two-factor-notification",
                "type",
                "username-sensitivity",
                "workstation",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user group",
        fields=field_shapes(
            lists=_fields(
                "member",
            ),
            integers=_fields(
                "id",
                "authtimeout",
                "auth-concurrent-value",
            ),
            scalars=_fields(
                "group-type",
                "auth-concurrent-override",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user adgrp",
        fields=field_shapes(
            integers=_fields("id"),
            scalars=_fields("server-name", "connector-source"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user group match",
        fields=field_shapes(
            scalars=_fields(
                "server-name",
                "group-name",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user group guest",
        fields=field_shapes(
            scalars=_fields(
                "comment",
                "email",
                "expiration",
                "mobile-phone",
                "name",
                "sponsor",
                "user-id",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile",
        fields=field_shapes(
            integers=_fields(
                "admintimeout",
            ),
            scalars=_fields(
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
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile loggrp-permission",
        fields=field_shapes(
            scalars=_fields(
                "config",
                "data-access",
                "report-access",
                "threat-weight",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile netgrp-permission",
        fields=field_shapes(
            scalars=_fields(
                "cfg",
                "packet-capture",
                "route-cfg",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile sysgrp-permission",
        fields=field_shapes(
            scalars=_fields(
                "admin",
                "cfg",
                "mnt",
                "upd",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system external-resource",
        fields=field_shapes(
            integers=_fields(
                "refresh-rate",
            ),
            scalars=_fields(
                "resource",
                "type",
                "comments",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="system settings",
    fields=field_shapes(
            scalars=_fields(
            "default-voip-alg-mode", "sip-nat-trace", "h323-direct-model",
            "opmode", "ngfw-mode", "inspection-mode", "central-nat", "manageip", "manageip6",
            "ip", "ip6", "device", "gateway", "gateway6",
        ),
        ),
))

register_section(SectionSpec(
    source_path="system ike",
    fields=field_shapes(
            integers=_fields("dh-keypair-count", "dh-worker-count", "embryonic-limit"),
            scalars=_fields("dh-keypair-cache", "dh-keypair-throttle", "dh-mode", "dh-multiprocess"),
        ),
))

for _dh_group in range(1, 33):
    register_section(SectionSpec(
        source_path=f"system ike dh-group-{_dh_group}",
        fields=field_shapes(
            integers=_fields("keypair-count"),
            scalars=_fields("keypair-cache", "mode"),
        ),
    ))

register_section(SectionSpec(
    source_path="system physical-switch",
    fields=field_shapes(
            integers=_fields("age-val"),
            scalars=_fields("age-enable"),
        ),
))

register_section(SectionSpec(
    source_path="firewall ssh setting",
    fields=field_shapes(
            scalars=_fields(
            "caname", "host-trusted-checking", "hostkey-dsa1024", "hostkey-ecdsa256",
            "hostkey-ecdsa384", "hostkey-ecdsa521", "hostkey-ed25519", "hostkey-rsa2048",
            "untrusted-caname",
        ),
        ),
))

for _ssh_key_path in ("firewall ssh local-ca", "firewall ssh local-key"):
    register_section(SectionSpec(source_path=_ssh_key_path, fields=field_shapes(
            scalars=_fields("source"),
        )))

register_section(SectionSpec(source_path="system netflow collectors",
    fields=field_shapes(
            integers=_fields("collector-port"),
            scalars=_fields("collector-ip", "source-ip", "interface-select-method", "interface"),
        )))

register_section(
    SectionSpec(
        source_path="system ntp",
        fields=field_shapes(
            lists=_fields("interface"),
            integers=_fields("syncinterval"),
            scalars=_fields(
                "ntpsync", "type", "server-mode", "source-ip", "source-ip6", "authentication",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system ntp ntpserver",
        fields=field_shapes(
            integers=_fields("key-id"),
            scalars=_fields(
                "server", "ntpv3", "authentication", "interface", "interface-select-method",
                "ip-type",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system ha ha-mgmt-interfaces",
        fields=field_shapes(
            scalars=_fields("interface", "gateway", "gateway6", "dst"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system snmp sysinfo",
        fields=field_shapes(
            integers=_fields("trap-high-cpu-threshold", "trap-low-memory-threshold", "trap-log-full-threshold"),
            scalars=_fields("status", "description", "location", "contact-info", "engine-id"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system snmp community",
        fields=field_shapes(
            lists=_fields("events"),
            integers=_fields("query-v1-port", "query-v2c-port", "trap-v1-lport", "trap-v1-rport", "trap-v2c-lport", "trap-v2c-rport"),
            scalars=_fields(
                "name", "status", "query-v1-status", "query-v2c-status",
                "trap-v1-status", "trap-v2c-status", "mib-view", "vdoms",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system snmp community hosts",
        fields=field_shapes(
            scalars=_fields("ip", "source-ip", "ha-direct", "host-type", "interface", "interface-select-method"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system snmp user",
        fields=field_shapes(
            lists=_fields("events", "notify-hosts", "notify-hosts6"),
            integers=_fields("notify-port"),
            scalars=_fields(
                "status", "security-level", "auth-proto", "priv-proto", "queries",
                "query-port", "source-ip", "source-ipv6", "ha-direct", "mib-view", "vdoms",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall shaper traffic-shaper",
        fields=field_shapes(
            integers=_fields("guaranteed-bandwidth", "maximum-bandwidth", "overhead", "cos-marking-method"),
            scalars=_fields(
                "bandwidth-unit", "priority", "per-policy", "diffserv", "diffservcode",
                "dscp-marking-method", "exceed-bandwidth", "exceed-dscp", "maximum-dscp",
                "cos", "exceed-cos", "maximum-cos",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="system automation-trigger",
    fields=field_shapes(
            scalars=_fields("trigger-type", "event-type", "status", "logid", "ioc-level", "fabric-event-name", "severity", "field", "filter", "interface", "local-in-policy", "system-event", "tag", "threshold", "timeframe"),
        ),
))

register_section(SectionSpec(source_path="system automation-trigger fields", fields=field_shapes(
            scalars=_fields("id", "value", "required"),
        )))

register_section(SectionSpec(
    source_path="system automation-action",
    fields=field_shapes(
            integers=_fields("delay"),
            scalars=_fields("action-type", "status", "protocol", "method", "url", "script", "http-url", "http-headers", "http-body", "email-to", "email-subject", "email-body", "message", "required", "security-tag"),
        ),
))

register_section(SectionSpec(source_path="system automation-stitch", fields=field_shapes(
            scalars=_fields("status", "trigger", "description"),
        )))

register_section(SectionSpec(source_path="system automation-stitch actions", fields=field_shapes(
            integers=_fields("delay"),
            scalars=_fields("action", "required"),
        )))

register_section(SectionSpec(source_path="system automation-action http-headers", fields=field_shapes(
            scalars=_fields("key", "value"),
        )))

register_section(
    SectionSpec(
        source_path="user ldap",
        fields=field_shapes(
            integers=_fields("port", "account-key-upn-san"),
            scalars=_fields(
                "server", "secondary-server", "tertiary-server", "server-identity-check",
                "cnid", "dn", "type", "username", "group-member-check", "group-search-base",
                "group-object-filter", "group-filter", "secure", "ca-cert", "client-cert",
                "client-cert-auth", "member-attr", "account-key-processing", "account-key-filter",
                "source-ip", "source-port", "interface", "interface-select-method",
                "two-factor", "two-factor-authentication", "two-factor-notification",
                "two-factor-filter", "password-expiry-warning", "password-renewal",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user tacacs+",
        fields=field_shapes(
            integers=_fields("port"),
            scalars=_fields(
                "server", "secondary-server", "tertiary-server", "authen-type",
                "authorization", "source-ip", "interface", "interface-select-method",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user fsso",
        fields=field_shapes(
            integers=_fields("port", "port2", "port3", "port4", "port5", "group-poll-interval"),
            scalars=_fields(
                "server", "server2", "server3", "server4", "server5",
                "ldap-server", "ldap-poll", "ldap-poll-interval", "ldap-poll-filter",
                "user-info-server", "ssl", "ssl-trusted-cert", "ssl-server-host-ip-check",
                "source-ip", "source-ip6", "interface", "interface-select-method",
                "type", "logon-timeout",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user fsso-polling",
        fields=field_shapes(
            integers=_fields("poll-frequency", "port"),
            scalars=_fields(
                "status", "server", "default-domain", "user", "ldap-server",
                "logon-history", "smb-ntlmv1-auth", "smbv1",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user fortitoken",
        fields=field_shapes(
            integers=_fields("activation-expire"),
            scalars=_fields(
                "status", "comments", "license", "os-ver", "reg-id",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user setting",
        fields=field_shapes(
            integers=_fields("auth-timeout", "auth-portal-timeout", "auth-Blackout-time", "auth-blackout-time"),
            scalars=_fields(
                "auth-type", "auth-cert", "auth-ca-cert", "auth-secure-http",
                "auth-http-basic", "auth-ssl-allow-renegotiation", "auth-timeout-type",
                "auth-invalid-max", "auth-lockout-threshold", "auth-lockout-duration",
                "per-policy-disclaimer", "radius-ses-timeout-act", "auth-on-demand",
                "auth-ssl-min-proto-version", "auth-ssl-max-proto-version",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user password-policy",
        fields=field_shapes(
            integers=_fields("expire-days", "min-lower-case-letter", "min-upper-case-letter", "min-non-alphanumeric", "min-number", "minimum-length", "min-change-characters"),
            scalars=_fields("expire-status", "warn-days", "change-4-characters", "reuse-password"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system password-policy",
        fields=field_shapes(
            lists=_fields("apply-to"),
            integers=_fields("minimum-length", "min-lower-case-letter", "min-upper-case-letter", "min-non-alphanumeric", "min-number", "min-change-characters", "expire-day"),
            scalars=_fields("status", "expire-status", "reuse-password"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log memory setting",
        fields=field_shapes(
            scalars=_fields("status", "diskfull"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log setting",
        fields=field_shapes(
            lists=_fields("custom-log-fields"),
            scalars=_fields(
                "resolve-ip", "resolve-port", "log-user-in-upper", "fwpolicy-implicit-log",
                "fwpolicy6-implicit-log", "log-invalid-packet", "local-in-allow",
                "local-in-deny-unicast", "local-in-deny-broadcast", "local-out",
                "local-out-ioc-detection", "daemon-log",
                "neighbor-event", "expolicy-implicit-log", "faz-override",
                "syslog-override", "rest-api-set", "rest-api-get", "anonymization-hash",
                "brief-traffic-format", "user-anonymize",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user guest",
        fields=field_shapes(
            integers=_fields("expiration"),
            scalars=_fields("user-id", "type", "sponsor", "company", "email", "mobile-phone", "password", "comment"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log fortiguard setting",
        fields=field_shapes(
            scalars=_fields(
                "status", "upload-option", "upload-interval", "upload-day",
                "upload-time", "enc-algorithm", "interface", "interface-select-method",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system storage",
        fields=field_shapes(
            integers=_fields("order", "size"),
            scalars=_fields("status", "media-status", "partition", "device", "usage", "wanopt-mode"),
        ),
    )
)


# Email notifications and SMTP transport are separate source configuration blocks.
register_section(SectionSpec(
    source_path="alertemail setting",
    fields=field_shapes(
            scalars=_fields("username", "mailto1", "mailto2", "mailto3", "filter-mode", "severity", "IPS-logs", "firewall-authentication-failure-logs", "HA-logs", "IPsec-errors-logs", "FDS-update-logs", "PPP-errors-logs", "sslvpn-authentication-errors-logs", "antivirus-logs", "webfilter-logs", "configuration-changes-logs", "violation-traffic-logs", "admin-login-logs", "FDS-license-expiring-warning", "log-disk-usage-warning", "fortiguard-log-quota-warning", "amc-interface-bypass-mode", "FIPS-CC-errors", "FSSO-disconnect-logs", "ssh-logs"),
            integers=_fields("email-interval", "FDS-license-expiring-days", "local-disk-usage", "emergency-interval", "alert-interval", "critical-interval", "error-interval", "warning-interval", "notification-interval", "information-interval", "debug-interval"),
        ),
))
register_section(SectionSpec(
    source_path="system email-server",
    fields=field_shapes(
            scalars=_fields("type", "server", "authenticate", "username", "security", "ssl-min-proto-version", "reply-to", "source-ip", "source-ip6", "interface-select-method", "interface", "validate-server", "password"),
            integers=_fields("port"),
        ),
))
