"""FortiGate section registry definitions (objects)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, register_section

register_section(
    SectionSpec(
        source_path="system interface ipv6",
        list_fields=_fields("ip6-allowaccess"),
        integer_fields=_fields("ip6-default-life"),
        scalar_fields=_fields(
            "ip6-mode",
            "ip6-address",
            "ip6-send-adv",
            "ip6-manage-flag",
            "ip6-other-flag",
            "ip6-dns-server-override",
            "dhcp6-prefix-delegation",
        ),
    )
)

ADDRESS_SCALAR_FIELDS = _fields(
    "interface", "country", "sub-type", "obj-tag", "obj-type", "tag-type",
    "type",
    "subnet",
    "start-ip",
    "end-ip",
    "fqdn",
    "wildcard",
    "wildcard-fqdn",
    "associated-interface",
    "allow-routing",
    "comment",
)

register_section(
    SectionSpec(
        source_path="firewall address",
        list_fields=_fields("macaddr"),
        integer_fields=_fields(
            "cache-ttl",
            "route-tag",
            "color",
        ),
        scalar_fields=ADDRESS_SCALAR_FIELDS,
    )
)

register_section(
    SectionSpec(
        source_path="firewall address6",
        integer_fields=_fields(
            "cache-ttl",
            "route-tag",
            "color",
        ),
        scalar_fields=_fields(
            "type",
            "ip6",
            "start-ip",
            "end-ip",
            "fqdn",
            "associated-interface",
            "allow-routing",
            "comment",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall address tagging",
        list_fields=_fields(
            "tags",
        ),
        scalar_fields=_fields(
            "category",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall wildcard-fqdn custom",
        scalar_fields=_fields(
            "wildcard-fqdn",
            "comment",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service category",
        scalar_fields=_fields(
            "comment",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service custom",
        integer_fields=_fields(
            "protocol-number",
            "icmptype",
            "icmpcode",
        ),
        scalar_fields=_fields(
            "category",
            "protocol",
            "tcp-portrange",
            "udp-portrange",
            "sctp-portrange",
            "proxy",
            "comment",
            "session-ttl",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service group",
        list_fields=_fields(
            "member",
        ),
        scalar_fields=_fields(
            "proxy",
            "comment",
        ),
    )
)

register_section(SectionSpec(
    source_path="firewall address6-template", integer_fields=_fields("subnet-segment-count"),
    scalar_fields=_fields("fabric-object", "ip6"),
))

register_section(SectionSpec(source_path="firewall address6-template subnet-segment", integer_fields=_fields("bits"), scalar_fields=_fields("exclusive", "name")))

register_section(SectionSpec(source_path="firewall address6-template subnet-segment values", scalar_fields=_fields("value")))

register_section(SectionSpec(source_path="firewall region", list_fields=_fields("city"), scalar_fields=_fields("name")))

register_section(SectionSpec(source_path="firewall vendor-mac", integer_fields=_fields("mac-number", "obsolete"), scalar_fields=_fields("name")))

register_section(
    SectionSpec(
        source_path="firewall schedule group",
        list_fields=_fields("member"),
        integer_fields=_fields("color"),
        scalar_fields=_fields("fabric-object"),
    )
)

register_section(
    SectionSpec(
        source_path="firewall schedule onetime",
        integer_fields=_fields("color", "expiration-days"),
        scalar_fields=_fields("start", "end", "start-utc", "end-utc", "fabric-object"),
    )
)

register_section(
    SectionSpec(
        source_path="firewall schedule recurring",
        list_fields=_fields("day"),
        integer_fields=_fields("color"),
        scalar_fields=_fields("start", "end", "fabric-object"),
    )
)

register_section(SectionSpec(source_path="firewall proxy-address", scalar_fields=_fields("type", "host-regex")))

register_section(SectionSpec(
    source_path="firewall internet-service-name",
    integer_fields=_fields("internet-service-id"),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom",
    integer_fields=_fields("id", "reputation"),
    scalar_fields=_fields("comment"),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom entry",
    integer_fields=_fields("protocol"),
    list_fields=_fields("dst", "dst6"),
    scalar_fields=_fields("addr-mode"),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom entry port-range",
    integer_fields=_fields("start-port", "end-port"),
))

register_section(SectionSpec(
    source_path="firewall DoS-policy",
    list_fields=_fields("interface", "srcaddr", "dstaddr", "service"),
    integer_fields=_fields("policyid"),
    scalar_fields=_fields("status"),
))

register_section(SectionSpec(
    source_path="firewall multicast-address",
    scalar_fields=_fields("start-ip", "end-ip", "visibility"),
))

register_section(SectionSpec(
    source_path="firewall multicast-address6",
    scalar_fields=_fields("ip6", "visibility"),
))

register_section(
    SectionSpec(
        source_path="system admin",
        list_fields=_fields(
            "vdom",
            "guest-usergroups",
        ),
        scalar_fields=_fields(
            "accprofile",
            "accprofile-override",
            "comments",
            "email-to",
            "fortitoken",
            "guest-auth",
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
            "password-expire",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile fwgrp-permission",
        scalar_fields=_fields(
            "address",
            "others",
            "policy",
            "schedule",
            "service",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system fortiguard",
        integer_fields=_fields("port", "webfilter-cache-ttl", "webfilter-timeout", "antispam-cache-ttl", "antispam-timeout", "auto-join-forticloud"),
        scalar_fields=_fields(
            "fortiguard-anycast", "fortiguard-anycast-source", "protocol",
            "service-account-id", "load-balance-servers", "update-server-location",
            "sandbox-region", "webfilter-sdns-server-ip", "webfilter-sdns-Server-port",
            "webfilter-cache", "antispam-cache", "outbreak-prevention-cache",
            "source-ip", "source-ip6", "interface", "interface-select-method",
            "ddns-server-ip", "ddns-server-port",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall proxy-policy",
        list_fields=_fields(
            "srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6",
            "service", "groups", "users", "poolname", "internet-service-name",
            "internet-service-group", "internet-service-custom", "access-proxy",
            "access-proxy6",
        ),
        scalar_fields=_fields(
            "uuid", "name", "proxy", "status", "action", "schedule", "logtraffic",
            "logtraffic-start", "comments", "utm-status", "profile-type",
            "profile-group", "profile-protocol-options", "av-profile", "webfilter-profile",
            "emailfilter-profile", "dlp-profile", "file-filter-profile", "ips-sensor",
            "application-list", "icap-profile", "cifs-profile", "waf-profile",
            "ssh-filter-profile", "ssl-ssh-profile", "replacemsg-override-group",
            "transparent", "webcache", "webcache-https", "http-tunnel-auth",
            "srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service",
            "disclaimer", "redirect-url", "decryption-traffic-mirror",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall auth-policy",
        list_fields=_fields("srcintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "groups", "users"),
        scalar_fields=_fields(
            "name", "status", "service", "comments", "active-auth-method",
            "sso-auth-method", "web-auth-cookie", "http-auth-type",
            "srcaddr-negate", "dstaddr-negate",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter urlfilter entries",
        scalar_fields=_fields(
            "url", "type", "action", "status", "exempt", "web-proxy-profile",
            "referrer-host", "dns-address-family", "antiphish-action",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="application list",
        list_fields=_fields("options"),
        scalar_fields=_fields(
            "comment", "other-application-action", "other-application-log",
            "unknown-application-action", "unknown-application-log",
            "enforce-default-app-port", "default-network-services",
            "deep-app-inspection", "extended-log", "replacemsg-group",
            "control-default-network-services",
        ),
    )
)

register_section(SectionSpec(
    source_path="firewall ssl-ssh-profile ssl-exempt",
    integer_fields=_fields("fortiguard-category"),
    scalar_fields=_fields("type", "address", "address6", "wildcard-fqdn", "regex", "status"),
))

register_section(
    SectionSpec(
        source_path="log disk setting",
        integer_fields=_fields("maximum-log-age", "upload-time", "full-first-warning-threshold", "full-second-warning-threshold", "full-final-warning-threshold", "max-log-file-size", "roll-day"),
        scalar_fields=_fields(
            "status", "ips-archive", "upload", "upload-destination", "upload-ip",
            "upload-user", "upload-folder", "upload-format", "upload-ssl-conn",
            "diskfull", "log-quota", "dlp-archive-quota", "report-quota",
            "roll-schedule", "roll-time", "interface", "interface-select-method",
        ),
    )
)

for _local_in_path in ("firewall local-in-policy", "firewall local-in-policy6"):
    register_section(
        SectionSpec(
            source_path=_local_in_path,
            list_fields=_fields("intf", "srcaddr", "dstaddr", "service"),
            scalar_fields=_fields(
                "uuid", "srcaddr-negate", "dstaddr-negate", "action",
                "service-negate", "schedule", "status", "comments", "virtual-patch",
            ),
        )
    )
