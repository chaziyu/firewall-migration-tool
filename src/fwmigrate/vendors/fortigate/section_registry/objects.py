"""FortiGate section registry definitions (objects)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, field_shapes, register_section

register_section(
    SectionSpec(
        source_path="system interface ipv6",
        fields=field_shapes(
            lists=_fields("ip6-allowaccess"),
            integers=_fields("ip6-default-life"),
            scalars=_fields(
                "ip6-mode",
                "ip6-address",
                "ip6-send-adv",
                "ip6-manage-flag",
                "ip6-other-flag",
                "ip6-dns-server-override",
                "dhcp6-prefix-delegation",
            ),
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
        fields=field_shapes(
            lists=_fields("macaddr"),
            integers=_fields(
                "cache-ttl",
                "route-tag",
                "color",
            ),
            scalars=ADDRESS_SCALAR_FIELDS,
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall address6",
        fields=field_shapes(
            integers=_fields(
                "cache-ttl",
                "route-tag",
                "color",
            ),
            scalars=_fields(
                "type",
                "ip6",
                "start-ip",
                "end-ip",
                "fqdn",
                "associated-interface",
                "allow-routing",
                "comment",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall address tagging",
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
        source_path="firewall wildcard-fqdn custom",
        fields=field_shapes(
            scalars=_fields(
                "wildcard-fqdn",
                "comment",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service category",
        fields=field_shapes(
            scalars=_fields(
                "comment",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service custom",
        fields=field_shapes(
            integers=_fields(
                "protocol-number",
                "icmptype",
                "icmpcode",
            ),
            scalars=_fields(
                "category",
                "protocol",
                "tcp-portrange",
                "udp-portrange",
                "sctp-portrange",
                "proxy",
                "comment",
                "session-ttl",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall service group",
        fields=field_shapes(
            lists=_fields(
                "member",
            ),
            scalars=_fields(
                "proxy",
                "comment",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="firewall address6-template", fields=field_shapes(
            integers=_fields("subnet-segment-count"),
            scalars=_fields("fabric-object", "ip6"),
        ),
))

register_section(SectionSpec(source_path="firewall address6-template subnet-segment", fields=field_shapes(
            integers=_fields("bits"),
            scalars=_fields("exclusive", "name"),
        )))

register_section(SectionSpec(source_path="firewall address6-template subnet-segment values", fields=field_shapes(
            scalars=_fields("value"),
        )))

register_section(SectionSpec(source_path="firewall region", fields=field_shapes(
            lists=_fields("city"),
            scalars=_fields("name"),
        )))

register_section(SectionSpec(source_path="firewall vendor-mac", fields=field_shapes(
            integers=_fields("mac-number", "obsolete"),
            scalars=_fields("name"),
        )))

register_section(
    SectionSpec(
        source_path="firewall schedule group",
        fields=field_shapes(
            lists=_fields("member"),
            integers=_fields("color"),
            scalars=_fields("fabric-object"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall schedule onetime",
        fields=field_shapes(
            integers=_fields("color", "expiration-days"),
            scalars=_fields("start", "end", "start-utc", "end-utc", "fabric-object"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall schedule recurring",
        fields=field_shapes(
            lists=_fields("day"),
            integers=_fields("color"),
            scalars=_fields("start", "end", "fabric-object"),
        ),
    )
)

register_section(SectionSpec(source_path="firewall proxy-address", fields=field_shapes(
            scalars=_fields("type", "host-regex"),
        )))

register_section(SectionSpec(
    source_path="firewall internet-service-name",
    fields=field_shapes(
            integers=_fields("internet-service-id"),
        ),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom",
    fields=field_shapes(
            integers=_fields("id", "reputation"),
            scalars=_fields("comment"),
        ),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom entry",
    fields=field_shapes(
            integers=_fields("protocol"),
            lists=_fields("dst", "dst6"),
            scalars=_fields("addr-mode"),
        ),
))

register_section(SectionSpec(
    source_path="firewall internet-service-custom entry port-range",
    fields=field_shapes(
            integers=_fields("start-port", "end-port"),
        ),
))

register_section(SectionSpec(
    source_path="firewall DoS-policy",
    fields=field_shapes(
            lists=_fields("interface", "srcaddr", "dstaddr", "service"),
            integers=_fields("policyid"),
            scalars=_fields("status"),
        ),
))

register_section(SectionSpec(
    source_path="firewall multicast-address",
    fields=field_shapes(
            scalars=_fields("start-ip", "end-ip", "visibility"),
        ),
))

register_section(SectionSpec(
    source_path="firewall multicast-address6",
    fields=field_shapes(
            scalars=_fields("ip6", "visibility"),
        ),
))

register_section(
    SectionSpec(
        source_path="system admin",
        fields=field_shapes(
            lists=_fields(
                "vdom",
                "guest-usergroups",
            ),
            scalars=_fields(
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
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system accprofile fwgrp-permission",
        fields=field_shapes(
            scalars=_fields(
                "address",
                "others",
                "policy",
                "schedule",
                "service",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system fortiguard",
        fields=field_shapes(
            integers=_fields("port", "webfilter-cache-ttl", "webfilter-timeout", "antispam-cache-ttl", "antispam-timeout", "auto-join-forticloud"),
            scalars=_fields(
                "fortiguard-anycast", "fortiguard-anycast-source", "protocol",
                "service-account-id", "load-balance-servers", "update-server-location",
                "sandbox-region", "webfilter-sdns-server-ip", "webfilter-sdns-Server-port",
                "webfilter-cache", "antispam-cache", "outbreak-prevention-cache",
                "source-ip", "source-ip6", "interface", "interface-select-method",
                "ddns-server-ip", "ddns-server-port",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall proxy-policy",
        fields=field_shapes(
            lists=_fields(
                "srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6",
                "service", "groups", "users", "poolname", "internet-service-name",
                "internet-service-group", "internet-service-custom", "access-proxy",
                "access-proxy6",
            ),
            scalars=_fields(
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
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall auth-policy",
        fields=field_shapes(
            lists=_fields("srcintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "groups", "users"),
            scalars=_fields(
                "name", "status", "service", "comments", "active-auth-method",
                "sso-auth-method", "web-auth-cookie", "http-auth-type",
                "srcaddr-negate", "dstaddr-negate",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter urlfilter entries",
        fields=field_shapes(
            scalars=_fields(
                "url", "type", "action", "status", "exempt", "web-proxy-profile",
                "referrer-host", "dns-address-family", "antiphish-action",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="application list",
        fields=field_shapes(
            lists=_fields("options"),
            scalars=_fields(
                "comment", "other-application-action", "other-application-log",
                "unknown-application-action", "unknown-application-log",
                "enforce-default-app-port", "default-network-services",
                "deep-app-inspection", "extended-log", "replacemsg-group",
                "control-default-network-services",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="firewall ssl-ssh-profile ssl-exempt",
    fields=field_shapes(
            integers=_fields("fortiguard-category"),
            scalars=_fields("type", "address", "address6", "wildcard-fqdn", "regex", "status"),
        ),
))

register_section(
    SectionSpec(
        source_path="log disk setting",
        fields=field_shapes(
            integers=_fields("maximum-log-age", "upload-time", "full-first-warning-threshold", "full-second-warning-threshold", "full-final-warning-threshold", "max-log-file-size", "roll-day"),
            scalars=_fields(
                "status", "ips-archive", "upload", "upload-destination", "upload-ip",
                "upload-user", "upload-folder", "upload-format", "upload-ssl-conn",
                "diskfull", "log-quota", "dlp-archive-quota", "report-quota",
                "roll-schedule", "roll-time", "interface", "interface-select-method",
            ),
        ),
    )
)

for _local_in_path in ("firewall local-in-policy", "firewall local-in-policy6"):
    register_section(
        SectionSpec(
            source_path=_local_in_path,
            fields=field_shapes(
            lists=_fields("intf", "srcaddr", "dstaddr", "service"),
            scalars=_fields(
                    "uuid", "srcaddr-negate", "dstaddr-negate", "action",
                    "service-negate", "schedule", "status", "comments", "virtual-patch",
                ),
        ),
        )
    )
