"""FortiGate section registry definitions (vpn)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, register_section

register_section(SectionSpec(
    source_path="vpn ssl web realm",
    integer_fields=_fields("max-concurrent-user", "radius-port"),
    scalar_fields=_fields("login-page", "nas-ip", "radius-server", "url-path", "virtual-host", "virtual-host-only", "virtual-host-server-cert"),
))

register_section(SectionSpec(
    source_path="vpn ssl client",
    integer_fields=_fields("class-id", "distance", "port", "priority"),
    scalar_fields=_fields("certificate", "comment", "interface", "ipv4-subnets", "ipv6-subnets", "peer", "realm", "server", "source-ip", "status", "user"),
))

register_section(SectionSpec(source_path="vpn ssl web user-bookmark", scalar_fields=_fields("custom-lang")))

register_section(SectionSpec(source_path="vpn ssl web user-group-bookmark", scalar_fields=_fields("custom-lang")))

for _path in ("vpn ssl web user-bookmark bookmarks", "vpn ssl web user-group-bookmark bookmarks"):
    register_section(SectionSpec(
        source_path=_path,
        integer_fields=_fields("height", "port", "preconnection-id", "width"),
        scalar_fields=_fields("additional-params", "apptype", "color-depth", "description", "domain", "folder", "host", "keyboard-layout", "load-balancing-info", "logon-user", "preconnection-blob", "restricted-admin", "security", "send-preconnection-id", "sso", "sso-credential", "sso-credential-sent-once", "sso-username", "url", "vnc-keyboard-layout"),
    ))

for _path in ("vpn ssl web user-bookmark bookmarks form-data", "vpn ssl web user-group-bookmark bookmarks form-data"):
    register_section(SectionSpec(source_path=_path, scalar_fields=_fields("value")))

register_section(SectionSpec(source_path="vpn kmip-server", integer_fields=_fields("source-port"), scalar_fields=_fields("interface", "interface-select-method", "server-identity-check", "source-ip", "ssl-min-proto-version", "username")))

register_section(SectionSpec(source_path="vpn kmip-server server-list", integer_fields=_fields("port"), scalar_fields=_fields("cert", "server", "status")))

register_section(
    SectionSpec(
        source_path="vpn ipsec phase1-interface",
        list_fields=_fields(
            "proposal",
            "certificate",
        ),
        integer_fields=_fields(
            "keylife",
            "dpd-retrycount",
            "network-id",
            "distance",
            "priority",
        ),
        integer_list_fields=_fields(
            "dhgrp",
        ),
        scalar_fields=_fields(
            "type",
            "interface",
            "local-gw",
            "remote-gw",
            "remotegw-ddns",
            "ike-version",
            "authmethod",
            "authmethod-remote",
            "mode",
            "nattraversal",
            "dpd",
            "dpd-retryinterval",
            "localid",
            "localid-type",
            "peerid",
            "peertype", "net-device", "transport",
            "mode-cfg", "eap", "eap-identity", "xauthtype", "authusrgrp", "ipv4-start-ip", "ipv4-end-ip", "ipv4-split-include", "ipv4-split-exclude", "dns-mode", "npu-offload",
            "comments", "local-gw6", "remote-gw6", "passive-mode", "fragmentation",
            "auto-discovery-forwarder", "auto-discovery-sender", "auto-discovery-receiver",
            "network-overlay", "rekey", "add-route", "ppk", "auth", "ip-version",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ipsec phase1",
        list_fields=_fields("proposal", "certificate"),
        integer_fields=_fields("keylife", "distance", "priority", "client-resume-interval", "network-id"),
        integer_list_fields=_fields("dhgrp"),
        scalar_fields=_fields(
            "type", "interface", "local-gw", "remote-gw", "remotegw-ddns", "ike-version",
            "authmethod", "authmethod-remote", "mode", "nattraversal", "dpd", "dpd-retrycount",
            "dpd-retryinterval", "localid", "localid-type", "peerid", "comments", "psksecret",
            "psksecret-remote", "ppk-secret", "authpasswd", "group-authentication-secret",
            "local-gw6", "remote-gw6", "passive-mode", "fragmentation", "auto-discovery-forwarder",
            "auto-discovery-sender", "auto-discovery-receiver", "network-overlay", "rekey", "add-route", "ppk", "auth", "ip-version",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ipsec phase2-interface",
        list_fields=_fields(
            "proposal",
        ),
        integer_fields=_fields(
            "keylifeseconds",
            "keylifekbs",
            "protocol",
            "src-port",
            "dst-port",
        ),
        integer_list_fields=_fields(
            "dhgrp",
        ),
        scalar_fields=_fields(
            "phase1name",
            "pfs",
            "src-addr-type",
            "src-subnet",
            "src-start-ip",
            "src-end-ip",
            "src-name",
            "src-subnet6",
            "src-start-ip6",
            "src-end-ip6",
            "src-name6",
            "dst-addr-type",
            "dst-subnet",
            "dst-start-ip",
            "dst-end-ip",
            "dst-name",
            "dst-subnet6",
            "dst-start-ip6",
            "dst-end-ip6",
            "dst-name6",
            "replay",
            "auto-negotiate",
            "keepalive",
            "comments", "keylife-type", "encapsulation", "add-route", "route-overlap", "auth",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ipsec phase2",
        list_fields=_fields("proposal"),
        integer_fields=_fields("keylifeseconds", "keylifekbs", "protocol", "src-port", "dst-port"),
        integer_list_fields=_fields("dhgrp"),
        scalar_fields=_fields(
            "phase1name", "add-route", "auto-negotiate", "comments", "dhcp-ipsec", "diffserv",
            "diffservcode", "dst-addr-type", "dst-end-ip", "dst-end-ip6", "dst-name", "dst-name6",
            "dst-start-ip", "dst-start-ip6", "dst-subnet", "dst-subnet6", "encapsulation",
            "inbound-dscp-copy", "initiator-ts-narrow", "ipv4-df", "keepalive", "keylife-type", "l2tp",
            "pfs", "replay", "route-overlap", "auth", "src-addr-type", "src-end-ip", "src-end-ip6", "src-name",
            "src-name6", "src-start-ip", "src-start-ip6", "src-subnet", "src-subnet6",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ssl settings",
        list_fields=_fields(
            "banned-cipher",
            "source-interface",
            "source-address",
            "source-address6",
            "tunnel-ip-pools",
            "tunnel-ipv6-pools",
        ),
        integer_fields=_fields(
            "auth-timeout",
            "idle-timeout",
            "login-block-time", "login-attempt-limit", "login-timeout",
            "port",
        ),
        scalar_fields=_fields(
            "status",
            "ssl-min-proto-ver",
            "reqclientcert",
            "ssl-max-proto-ver",
            "dns-server1",
            "dns-server2",
            "servercert",
            "default-portal",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ssl web portal",
        list_fields=_fields(
            "ip-pools",
            "ipv6-pools",
            "split-tunneling-routing-address",
            "ipv6-split-tunneling-routing-address",
            "host-check-policy",
        ),
        scalar_fields=_fields(
            "tunnel-mode",
            "ipv6-tunnel-mode",
            "dns-server1", "dns-server2",
            "split-tunneling",
            "ipv6-split-tunneling",
            "limit-user-logins",
            "forticlient-download",
            "web-mode",
            "host-check",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ssl web host-check-software",
        scalar_fields=_fields(
            "guid",
            "type",
            "os-type",
            "version",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ssl web host-check-software check-item-list",
        list_fields=_fields(
            "md5s",
        ),
        scalar_fields=_fields(
            "action",
            "type",
            "target",
            "version",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="vpn ssl settings authentication-rule",
        list_fields=_fields(
            "groups",
            "users",
            "source-address",
            "source-address6",
            "source-interface",
        ),
        scalar_fields=_fields(
            "auth",
            "cipher",
            "client-cert",
            "portal",
            "realm",
            "source-address-negate",
            "source-address6-negate",
            "user-peer",
        ),
    )
)

register_section(SectionSpec(
    source_path="endpoint-control fctems",
    list_fields=_fields("capabilities"),
    integer_fields=_fields("call-timeout", "ems-id", "https-port", "out-of-sync-threshold"),
    scalar_fields=_fields(
        "dirty-reason", "fortinetone-cloud-authentication", "interface", "interface-select-method",
        "name", "pull-malware-hash", "pull-sysinfo", "pull-tags", "pull-vulnerabilities",
        "send-tags-to-all-vdoms", "serial-number", "server", "source-ip", "status", "tenant-id",
        "trust-ca-cn", "verifying-ca", "websocket-override", "certificate",
    ),
))

register_section(
    SectionSpec(
        source_path="system dns",
        list_fields=_fields("domain", "interface"),
        integer_fields=_fields("dns-cache-limit", "dns-cache-ttl", "retry", "timeout"),
        scalar_fields=_fields(
            "primary", "secondary", "protocol", "ssl-certificate", "server-hostname",
            "ip6-primary", "ip6-secondary", "source-ip", "interface-select-method",
            "dns-over-tls",
        ),
    )
)

for _syslog_path in ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting"):
    register_section(
        SectionSpec(
            source_path=_syslog_path,
            integer_fields=_fields("port", "max-log-rate"),
            scalar_fields=_fields(
                "status", "server", "mode", "facility", "source-ip", "format",
                "priority", "enc-algorithm", "ssl-min-proto-version", "certificate",
                "interface", "interface-select-method",
            ),
        )
    )

for _cert_prefix in ("vpn certificate", "certificate"):
    for _cert_store in ("local", "ca", "remote"):
        register_section(
            SectionSpec(
                source_path=f"{_cert_prefix} {_cert_store}",
                scalar_fields=_fields(
                    "certificate", "ca-identifier", "comments",
                    "source", "source-ip", "range", "scep-url",
                    "enroll-protocol", "acme-ca-url", "acme-domain", "acme-email",
                ),
            )
        )

for _faz_path in (
    "log fortianalyzer setting",
    "log fortianalyzer2 setting",
    "log fortianalyzer3 setting",
):
    register_section(
        SectionSpec(
            source_path=_faz_path,
            scalar_fields=_fields(
                "status", "server", "source-ip", "upload-option", "reliable",
                "enc-algorithm", "ssl-min-proto-version", "certificate",
                "interface", "interface-select-method",
            ),
        )
    )

register_section(
    SectionSpec(
        source_path="user saml",
        scalar_fields=_fields(
            "cert", "entity-id", "single-sign-on-url", "single-logout-url",
            "idp-entity-id", "idp-single-sign-on-url", "idp-single-logout-url",
            "idp-cert", "user-name", "group-name", "digest-method",
        ),
    )
)
