"""FortiGate section registry definitions (security)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, field_shapes, register_section

register_section(SectionSpec(
    source_path="ips settings",
    fields=field_shapes(
            integers=_fields("ips-packet-quota", "packet-log-history", "packet-log-memory", "packet-log-post-attack"),
            scalars=_fields("ha-session-pickup", "proxy-inline-ips"),
        ),
))

register_section(SectionSpec(
    source_path="firewall central-snat-map",
    fields=field_shapes(
            lists=_fields("srcintf", "dstintf", "orig-addr", "orig-addr6", "dst-addr", "dst-addr6", "nat-ippool", "nat-ippool6"),
            integers=_fields("protocol"),
            scalars=_fields("orig-port", "dst-port", "nat-port", "port-preserve", "nat", "nat46", "nat64", "status", "type", "uuid", "comments"),
        ),
))

register_section(
    SectionSpec(
        source_path="firewall policy",

        fields=field_shapes(
            lists=_fields(
                "ztna-ems-tag",
                "srcintf",
                "dstintf",
                "srcaddr",
                "dstaddr",
                "srcaddr6",
                "dstaddr6",
                "service",
                "groups",
                "users",
                "fsso-groups",
                "poolname",
                "poolname6",

                "internet-service-name",
                "internet-service-group",
                "internet-service-custom",
                "internet-service-custom-group",

                "internet-service-src-name",
                "internet-service-src-group",
                "internet-service-src-custom",
                "internet-service-src-custom-group",

                "internet-service6-name",
                "internet-service6-group",
                "internet-service6-custom",
                "internet-service6-custom-group",

                "internet-service6-src-name",
                "internet-service6-src-group",
                "internet-service6-src-custom",
                "internet-service6-src-custom-group",
            ),
            scalars=_fields(
                "name",
                "status",
                "action",
                "schedule",
                "nat",
                "nat64",
                "nat46",
                "natinbound",
                "natoutbound",
                "natip",
                "ippool",
                "fixedport",
                "port-preserve",

                "session-ttl",

                "srcaddr-negate",
                "dstaddr-negate",
                "srcaddr6-negate",
                "dstaddr6-negate",
                "service-negate",

                "internet-service",
                "internet-service-src",

                "utm-status",
                "inspection-mode",
                "profile-type",
                "profile-group",
                "profile-protocol-options",
                "per-ip-shaper",
                "dlp-profile",
                "match-vip", "match-vip-only", "traffic-shaper", "traffic-shaper-reverse", "ztna-status", "timeout-send-rst", "auto-asic-offload", "np-acceleration",

                "av-profile",
                "ips-sensor",
                "application-list",
                "webfilter-profile",
                "dnsfilter-profile",
                "ssl-ssh-profile",
                "file-filter-profile",
                "emailfilter-profile",
                "waf-profile",
                "casb-profile",
                "icap-profile",
                "virtual-patch-profile",
                "spamfilter-profile",
                "scan-botnet-connections",
                "fsso",
                "fsso-agent-for-ntlm",

                "logtraffic",
                "comments",
                "label",
                "global-label",

                "vpntunnel",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall security-policy",
        fields=field_shapes(
            integer_lists=_fields("app-category"),
            scalars=_fields("action"),
        ),
    )
)

register_section(SectionSpec(source_path="antivirus settings", fields=field_shapes(
            scalars=_fields("machine-learning-detection", "grayware"),
        )))

WAF_CHILD_PATHS = (
    "waf profile signature",
    *(f"waf profile signature main-class {number * 10_000_000}" for number in range(1, 12)),
    *(f"waf profile constraint {name}" for name in ("content-length", "header-length", "hostname", "line-length", "malformed", "max-cookie", "max-header-line", "max-range-segment", "max-url-param", "method", "param-length", "url-param-length", "version")),
)

for _waf_child_path in WAF_CHILD_PATHS:
    register_section(SectionSpec(source_path=_waf_child_path, fields=field_shapes(
            lists=_fields("disabled-signature"),
            integers=_fields("length", "max-length"),
            scalars=_fields("status", "action", "severity", "log"),
        )))

for _protocol in (
    "cifs", "dns", "ftp", "ftps", "http", "https", "imap", "imaps",
    "mapi", "nntp", "pop3", "pop3s", "smtp", "smtps", "ssh",
):
    register_section(SectionSpec(
        source_path=f"firewall profile-protocol-options {_protocol}",
        fields=field_shapes(
            integer_lists=_fields("ports"),
            lists=_fields("options"),
            integers=_fields("oversize-limit", "uncompressed-oversize-limit", "uncompressed-nest-limit"),
            scalars=_fields("status", "inspect-all", "scan-bzip2"),
        ),
    ))

register_section(
    SectionSpec(
        source_path="firewall shaping-profile",
        fields=field_shapes(
            integers=_fields("default-class-id"),
            scalars=_fields("comment", "type"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall shaping-profile shaping-entries",
        fields=field_shapes(
            integers=_fields("class-id", "guaranteed-bandwidth-percentage", "maximum-bandwidth-percentage"),
            scalars=_fields("priority"),
        ),
    )
)

register_section(SectionSpec(
    source_path="firewall DoS-policy anomaly",
    fields=field_shapes(
            integers=_fields("threshold"),
            scalars=_fields("status", "action", "log", "log-packet"),
        ),
))

register_section(SectionSpec(
    source_path="ips DoS",
    fields=field_shapes(
            scalars=_fields("comments"),
        ),
))

register_section(SectionSpec(
    source_path="ips DoS anomaly",
    fields=field_shapes(
            integers=_fields("threshold"),
            scalars=_fields("status", "action", "log", "log-packet"),
        ),
))

register_section(SectionSpec(
    source_path="firewall shaping-policy",
    fields=field_shapes(
            lists=_fields("srcintf", "dstintf", "srcaddr", "dstaddr", "service"),
            integers=_fields("id"),
            scalars=_fields(
            "status", "schedule", "traffic-shaper", "traffic-shaper-reverse", "per-ip-shaper"
        ),
        ),
))

register_section(SectionSpec(
    source_path="firewall multicast-policy",
    fields=field_shapes(
            lists=_fields("srcintf", "dstintf", "srcaddr", "dstaddr"),
            scalars=_fields("uuid", "action"),
        ),
))

register_section(
    SectionSpec(
        source_path="system accprofile utmgrp-permission",
        fields=field_shapes(
            scalars=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="ips sensor",
        fields=field_shapes(
            scalars=_fields(
                "comment",
                "block-malicious-url",
                "scan-botnet-connections",
                "extended-log",
                "replacemsg-group",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="ips sensor entries",
        fields=field_shapes(
            lists=_fields(
                "cve",
            ),
            integers=_fields(
                "rate-count",
                "rate-duration",
            ),
            integer_lists=_fields(
                "rule",
                "vuln-type",
            ),
            scalars=_fields(
                "application",
                "os",
                "protocol",
                "severity",
                "location",
                "action",
                "default-action",
                "default-status",
                "status",
                "log",
                "log-packet",
                "log-attack-context",
                "quarantine",
                "quarantine-expiry",
                "quarantine-log",
                "rate-mode",
                "rate-track",
                "last-modified",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="ips sensor entries exempt-ip",
        fields=field_shapes(
            scalars=_fields(
                "src-ip",
                "dst-ip",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall profile-group",
        fields=field_shapes(
            scalars=_fields(
                "application-list",
                "av-profile",
                "casb-profile",
                "cifs-profile",
                "diameter-filter-profile",
                "dlp-profile",
                "dlp-sensor",
                "dnsfilter-profile",
                "emailfilter-profile",
                "file-filter-profile",
                "icap-profile",
                "spamfilter-profile",
                "ips-sensor",
                "ips-voip-filter",
                "profile-protocol-options",
                "sctp-filter-profile",
                "ssh-filter-profile",
                "ssl-ssh-profile",
                "videofilter-profile",
                "virtual-patch-profile",
                "voip-profile",
                "waf-profile",
                "webfilter-profile",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="icap profile",
    fields=field_shapes(
            lists=_fields("file-transfer", "methods"),
            integers=_fields("timeout", "preview-data-length"),
            scalars=_fields(
            "204-response", "204-size-limit", "chunk-encap", "comment", "extension-feature",
            "file-transfer-failure", "file-transfer-path", "file-transfer-server", "icap-block-log",
            "ocr-only", "preview", "replacemsg-group", "request", "request-failure",
            "request-path", "request-server", "respmod-default-action", "response",
            "response-failure", "response-path", "response-req-hdr", "response-server",
            "scan-progress-interval", "streaming-content-bypass",
        ),
        ),
))

register_section(SectionSpec(
    source_path="icap profile icap-headers",
    fields=field_shapes(
            scalars=_fields("base64-encoding", "content", "name"),
        ),
))

register_section(SectionSpec(
    source_path="virtual-patch profile",
    fields=field_shapes(
            lists=_fields("severity"),
            scalars=_fields("comment", "action", "log"),
        ),
))

register_section(
    SectionSpec(
        source_path="antivirus profile",
        fields=field_shapes(
            scalars=_fields(
                "comment", "feature-set", "inspection-mode", "ftgd-analytics",
                "analytics-db", "mobile-malware-db", "av-virus-log", "av-block-log",
                "extended-log", "scan-mode", "replacemsg-group", "ems-threat-feed",
                "external-blocklist-enable-all",
                "outbreak-prevention", "outbreak-prevention-archive-scan",
                "scan-botnet-connections",
            ),
        ),
    )
)

for _av_proto in ("http", "ftp", "imap", "pop3", "smtp", "mapi", "nntp", "cifs", "ssh"):
    register_section(
        SectionSpec(
            source_path=f"antivirus profile {_av_proto}",
            fields=field_shapes(
            lists=_fields("archive-block", "archive-log"),
            scalars=_fields(
                    "av-scan", "options", "outbreak-prevention", "quarantine",
                    "emulator", "executables", "external-blocklist", "content-disarm",
                ),
        ),
        )
    )

register_section(
    SectionSpec(
        source_path="webfilter profile",
        fields=field_shapes(
            lists=_fields("options"),
            scalars=_fields(
                "comment", "feature-set", "inspection-mode", "replacemsg-group",
                "ovrd-perm", "post-action", "log-all-url", "web-content-log",
                "web-filter-activex-log", "web-filter-command-block-log",
                "web-filter-cookie-log", "web-filter-applet-log", "web-filter-jscript-log",
                "web-filter-js-log", "web-filter-vbs-log", "web-filter-unknown-log",
                "web-filter-referer-log", "web-filter-script-log", "web-url-log",
                "web-invalid-domain-log", "web-ftgd-err-log", "web-ftgd-quota-usage",
                "extended-log", "wisp", "wisp-algorithm", "https-replacemsg",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter profile web",
        fields=field_shapes(
            lists=_fields("safe-search"),
            integers=_fields("urlfilter-table", "bword-table", "bword-threshold", "content-header-list"),
            scalars=_fields(
                "block-invalid-url", "blacklist", "whitelist", "allowlist",
                "youtube-restrict", "vimeo-restrict", "log-search", "keyword-match",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="webfilter search-engine",
    fields=field_shapes(
            scalars=_fields("hostname", "query", "safesearch", "safesearch-str", "url", "charset"),
        ),
))

register_section(
    SectionSpec(
        source_path="webfilter profile ftgd-wf",
        fields=field_shapes(
            lists=_fields("options", "ovrd"),
            integers=_fields("max-quota-timeout", "rate-crl-urls", "rate-css-urls", "rate-image-urls", "rate-javascript-urls"),
            scalars=_fields("exempt-quota"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter profile ftgd-wf filters",
        fields=field_shapes(
            lists=_fields("auth-usr-grp"),
            integers=_fields("category"),
            scalars=_fields("action", "log", "warning-prompt", "warn-duration", "override-replacemsg"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter urlfilter",
        fields=field_shapes(
            scalars=_fields("name", "comment", "one-arm-ips-urlfilter", "ip-addr-block", "ip4-mapped-ip6"),
        ),
    )
)

register_section(SectionSpec(source_path="dnsfilter domain-filter", fields=field_shapes(
            scalars=_fields("name", "comment"),
        )))

register_section(SectionSpec(
    source_path="dnsfilter domain-filter entries",
    fields=field_shapes(
            scalars=_fields("domain", "type", "action", "status"),
        ),
))

register_section(
    SectionSpec(
        source_path="webfilter ftgd-local-cat",
        fields=field_shapes(
            integers=_fields("id"),
            scalars=_fields("status", "desc"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter ftgd-local-rating",
        fields=field_shapes(
            integer_lists=_fields("rating"),
            scalars=_fields("status", "comment"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="webfilter override",
        fields=field_shapes(
            integers=_fields("id"),
            scalars=_fields(
                "status", "user", "user-group", "ip", "ip6", "new-profile",
                "old-profile", "scope", "expires", "initiator",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="dnsfilter profile",
        fields=field_shapes(
            lists=_fields("external-ip-blocklist", "transparent-dns-database"),
            scalars=_fields(
                "comment", "block-action", "redirect-portal", "redirect-portal6",
                "block-botnet", "safe-search", "youtube-restrict", "log-all-domain",
                "sdns-ftgd-err-log", "sdns-domain-log", "strip-ech",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="webfilter profile override",
    fields=field_shapes(
            scalars=_fields("ovrd-scope"),
        ),
))

register_section(
    SectionSpec(
        source_path="dnsfilter profile ftgd-dns",
        fields=field_shapes(
            lists=_fields("options"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="dnsfilter profile ftgd-dns filters",
        fields=field_shapes(
            integers=_fields("category"),
            scalars=_fields("action", "log"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="dnsfilter profile domain-filter",
        fields=field_shapes(
            integers=_fields("domain-filter-table"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="application list entries",
        fields=field_shapes(
            integer_lists=_fields("category", "application", "risk", "popularity"),
            lists=_fields("protocols", "vendor", "technology", "behavior", "quarantine-ita"),
            scalars=_fields(
                "action", "log", "log-packet", "per-ip-shaper", "session-ttl",
                "shaper", "shaper-reverse", "quarantine", "quarantine-expiry",
                "quarantine-log", "sub-category",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="file-filter profile",
        fields=field_shapes(
            scalars=_fields(
                "comment", "feature-set", "replacemsg-group", "log",
                "extended-log", "scan-archive-contents",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="file-filter profile rules",
        fields=field_shapes(
            lists=_fields("protocol", "file-type"),
            scalars=_fields("name", "comment", "action", "direction", "password-protected"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="emailfilter profile",
        fields=field_shapes(
            lists=_fields("options"),
            integers=_fields("spam-bword-table", "spam-bword-threshold", "spam-bwl-table", "spam-mheader-table", "spam-ipbwl-table", "spam-iptrust-table"),
            scalars=_fields(
                "comment", "feature-set", "replacemsg-group", "spam-filtering",
                "spam-log", "spam-log-fortiguard-response", "external",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="voip profile",
        fields=field_shapes(
            scalars=_fields("comment", "feature-set"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="voip profile sip",
        fields=field_shapes(
            integers=_fields("invite-rate", "register-rate", "max-dialogs", "max-idle-dialogs"),
            scalars=_fields(
                "status", "rtp", "open-register-pinhole", "open-contact-pinhole",
                "open-via-pinhole", "open-record-route-pinhole", "strict-register",
                "block-unk", "block-long-lines", "log-violations", "log-call-summary",
                "nat-trace", "ips-rtp",
                "malformed-request-line", *[f"malformed-header-{name}" for name in (
                    "via", "from", "to", "call-id", "cseq", "rack", "rseq", "contact", "record-route", "route",
                    "expires", "content-type", "content-length", "max-forwards", "allow", "p-asserted-identity",
                    "sdp-v", "sdp-o", "sdp-s", "sdp-i", "sdp-c", "sdp-b", "sdp-z", "sdp-k", "sdp-a", "sdp-t", "sdp-r", "sdp-m")],
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="waf profile",
        fields=field_shapes(
            scalars=_fields("comment", "extended-log", "external", "replacemsg-group"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall ssl-ssh-profile",
        fields=field_shapes(
            lists=_fields("untrusted-caname"),
            scalars=_fields(
                "comment", "caname", "server-cert-mode", "server-cert",
                "use-ssl-server", "ssl-exemption-ip-rating", "ssl-exemption-log",
                "ssl-anomaly-log", "ssl-negotiation-log", "ssl-server-cert-log",
                "ssl-handshake-log", "rpc-over-http", "mapi-over-https",
                "supported-alpn", "ech-outer-sni",
            ),
        ),
    )
)

for _dlp_path in ("dlp profile", "dlp sensor", "dlp dictionary", "dlp data-type", "dlp filepattern", "dlp sensitivity"):
    register_section(SectionSpec(
        source_path=_dlp_path,
        fields=field_shapes(
            lists=_fields("proto", "sensor", "summary-proto"),
            integers=_fields("look-back"),
            scalars=_fields("comment", "status", "action", "feature-set", "match-type", "severity", "dictionary", "data-type", "filepattern", "file-pattern", "protocol", "direction", "replacemsg-group", "pattern", "verify", "transform", "eval"),
        ),
    ))

for _dlp_child_path in ("dlp profile rule", "dlp sensor entries", "dlp sensor filter", "dlp dictionary entries", "dlp filepattern entries"):
    register_section(SectionSpec(
        source_path=_dlp_child_path,
        fields=field_shapes(
            lists=_fields("proto", "sensor", *(["file-type"] if _dlp_child_path == "dlp filepattern entries" else [])),
            integer_lists=_fields(*([] if _dlp_child_path == "dlp filepattern entries" else ["file-type"])),
            integers=_fields("count", "look-back", "file-size"),
            scalars=_fields("filter-by", "name", "status", "action", "severity", "match-type", "dictionary", "data-type", "filepattern", "file-pattern", "protocol", "direction", "pattern", "comment", "type", "repeat", "filter-type"),
        ),
    ))

for _ssl_proto in ("https", "ftps", "imaps", "pop3s", "smtps", "ssl", "dot"):
    register_section(
        SectionSpec(
            source_path=f"firewall ssl-ssh-profile {_ssl_proto}",
            fields=field_shapes(
            integer_lists=_fields("ports"),
            scalars=_fields(
                    "status", "client-certificate", "unsupported-ssl-cipher",
                    "unsupported-ssl-negotiation", "unsupported-ssl-version",
                    "expired-server-cert", "revoked-server-cert", "untrusted-server-cert",
                    "cert-validation-timeout", "cert-validation-failure",
                    "sni-server-cert-check", "min-allowed-ssl-version",
                    "quic", "proxy-after-tcp-handshake",
                ),
        ),
        )
    )

register_section(
    SectionSpec(
        source_path="firewall ssl-ssh-profile ssh",
        fields=field_shapes(
            integer_lists=_fields("ports"),
            lists=_fields("inspect-all", "block", "log"),
            scalars=_fields(
                "status", "unsupported-version", "ssh-tun-policy-check",
                "ssh-policy-check", "proxy-after-tcp-handshake",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log threat-weight",
        fields=field_shapes(
            scalars=_fields(
                "status", "blocked-connection", "failed-connection",
                "url-block-detected", "url-block-detect", "botnet-connection-detected",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log threat-weight level",
        fields=field_shapes(
            integers=_fields("low", "medium", "high", "critical"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log threat-weight ips",
        fields=field_shapes(
            scalars=_fields(
                "info-severity", "low-severity", "medium-severity",
                "high-severity", "critical-severity",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="log threat-weight malware",
        fields=field_shapes(
            scalars=_fields(
                "virus-infected", "virus-file-type-executable", "virus-outbreak-prevention",
                "virus-scan-error", "botnet-connection", "command-blocked",
                "file-blocked", "oversize", "switch-proto", "mimefragmented",
                "content-disarm", "fortisandbox", "fortindr", "malware-list",
                "ems-threat-feed", "fsa-malicious", "fsa-high-risk", "fsa-medium-risk",
                "inline-block",
            ),
        ),
    )
)

for _tw_cat_path in ("log threat-weight web", "log threat-weight application"):
    register_section(
        SectionSpec(
            source_path=_tw_cat_path,
            fields=field_shapes(
            integers=_fields("category"),
            scalars=_fields("level"),
        ),
        )
    )
