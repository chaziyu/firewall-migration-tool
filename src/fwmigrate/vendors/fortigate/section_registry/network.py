"""FortiGate section registry definitions (network)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, field_shapes, register_section

register_section(
    SectionSpec(
        source_path="system interface",
        fields=field_shapes(
            lists=_fields(
                "allowaccess",
                "member",
                "fail-alert-interfaces",
                "fail-detect-option",
                "dns-server-protocol",
                "security-groups",
            ),
            integers=_fields(
                "vlanid",
                "vrf",
                "mtu",
                "tcp-mss",
                "distance",
                "priority",
                "ha-priority",
                "min-links",
                "fortilink-backup-link",
                "weight",
                "snmp-index",
                "link-up-delay",
                "link-down-delay",
                "dhcp-renew-time",
                "estimated-upstream-bandwidth", "estimated-downstream-bandwidth",
            ),
            scalars=_fields(
                "vdom",
                "type",
                "mode",
                "ip",
                "interface",
                "alias",
                "description",
                "status",
                "role",
                "dedicated-to",
                "mtu-override",
                "dhcp-relay-service",
                "defaultgw",
                "lacp-mode",
                "lacp-speed",
                "aggregate-type",
                "fortilink",
                "fortilink-split-interface",
                "fortilink-neighbor-detect",
                "auto-auth-extension-device",
                "management-ip",
                "dhcp-relay-ip",
                "netflow-sampler", "speed", "src-check", "secondary-IP", "ip-managed-by-fortiipam",
                "remote-ip", "ike-saml-server",
                "device-identification", "vlanforward", "monitor-bandwidth",
                "lldp-transmission", "lldp-reception",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system zone",
        fields=field_shapes(
            lists=_fields(
                "interface",
            ),
            scalars=_fields(
                "description",
                "intrazone",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="user nac-policy", fields=field_shapes(
            lists=_fields("severity", "switch-group"),
            integers=_fields("match-period", "matched-devices"),
            scalars=_fields("assign-vlan", "category", "description", "ems-tag", "family", "firewall-address", "fortivoice-tag", "host", "hw-vendor", "hw-version", "mac", "match-type", "os", "src", "ssid-policy", "status", "sw-version", "switch-fortilink", "switch-mac-policy", "type", "user", "user-group"),
        ),
))

register_section(SectionSpec(
    source_path="switch-controller nac-settings",
    fields=field_shapes(
            integers=_fields("inactive-timer", "matched-devices"),
            scalars=_fields("name", "mode", "onboarding-vlan", "auto-auth", "bounce-nac-port", "link-down-flush", "hw-vendor", "assign-vlan", "description", "status"),
        ),
))

register_section(SectionSpec(source_path="router setting", fields=field_shapes(
            scalars=_fields("hostname", "show-filter"),
        )))

register_section(
    SectionSpec(
        source_path="firewall ippool",
        fields=field_shapes(
            lists=_fields(
                "exclude-ip",
            ),
            integers=_fields(
                "startport",
                "endport",
                "block-size",
                "port-per-user",
            ),
            scalars=_fields(
                "type",
                "startip",
                "endip",
                "source-startip",
                "source-endip",
                "associated-interface",
                "arp-reply",
                "arp-intf",
                "permit-any-host",
                "nat64",
                "add-nat64-route",
                "comments",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vip",
        fields=field_shapes(
            lists=_fields(
                "extaddr",
                "mappedip",
                "monitor",
                "service",
            ),
            scalars=_fields(
                "uuid",
                "status",
                "type",
                "extip",
                "extintf",
                "mapped-addr",
                "portforward",
                "portmapping-type",
                "protocol",
                "extport",
                "mappedport",
                "arp-reply",
                "nat-source-vip",
                "ldb-method",
                "server-type",
                "comment",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vip realservers",
        fields=field_shapes(
            lists=_fields(
                "monitor",
            ),
            integers=_fields(
                "port",
                "weight",
            ),
            scalars=_fields(
                "ip",
                "address",
                "status",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vipgrp",
        fields=field_shapes(
            lists=_fields(
                "member",
            ),
            scalars=_fields(
                "uuid",
                "interface",
                "comments",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router static",
        fields=field_shapes(
            lists=_fields(
                "sdwan-zone",
            ),
            integers=_fields(
                "distance",
                "priority",
                "vrf",
                "tag",
            ),
            scalars=_fields(
                "dst",
                "dstaddr",
                "device",
                "gateway",
                "dynamic-gateway",
                "src",
                "preferred-source",
                "status",
                "blackhole",
                "comment",
            ),
        ),
    )
)

register_section(SectionSpec(source_path="switch-controller security-policy 802-1X",
    fields=field_shapes(
            lists=_fields("user-group"),
            scalars=_fields("mac-auth-bypass", "open-auth", "eap-passthru", "guest-vlan", "auth-fail-vlan", "authserver-timeout-vlan"),
        )))

register_section(SectionSpec(source_path="switch-controller security-policy local-access",
    fields=field_shapes(
            lists=_fields("mgmt-allowaccess", "internal-allowaccess"),
        )))

register_section(
    SectionSpec(
        source_path="firewall vip6",
        fields=field_shapes(
            lists=_fields("monitor"),
            integers=_fields("color", "http-cookie-age", "http-cookie-generation", "id", "max-embryonic-connections"),
            scalars=_fields(
                "add-nat64-route", "comment", "embedded-ipv4-address", "extip", "extport",
                "http-cookie-domain", "http-cookie-domain-from-host", "http-cookie-path", "http-cookie-share",
                "http-ip-header", "http-ip-header-name", "http-multiplex", "http-redirect", "https-cookie-secure",
                "ipv4-mappedip", "ipv4-mappedport", "ldb-method", "mappedip", "mappedport",
                "nat-source-vip", "nat64", "nat66", "ndp-reply", "outlook-web-access", "persistence",
                "portforward", "protocol",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vipgrp6",
        fields=field_shapes(
            lists=_fields("member"),
            integers=_fields("color"),
            scalars=_fields("comments", "uuid"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall ippool6",
        fields=field_shapes(
            scalars=_fields("add-nat46-route", "comments", "endip", "nat46", "startip"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router static6",
        fields=field_shapes(
            lists=_fields("sdwan-zone"),
            integers=_fields("devindex", "distance", "priority", "vrf", "weight"),
            scalars=_fields(
                "bfd", "blackhole", "comment", "device", "dst", "dstaddr",
                "dynamic-gateway", "gateway", "link-monitor-exempt", "status",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server",
        fields=field_shapes(
            lists=_fields("vci-string"),
            integers=_fields(
                "lease-time",
            ),
            scalars=_fields(
                "status",
                "interface",
                "server-type",
                "ip-mode",
                "default-gateway",
                "netmask",
                "dns-service",
                "ntp-service", "ntp-server1", "ntp-server2", "ntp-server3", "vci-match",
                "dns-server1",
                "dns-server2",
                "dns-server3",
                "dns-server4",
                "timezone-option",
                "timezone",
                "relay-agent",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server ip-range",
        fields=field_shapes(
            integers=_fields(
                "lease-time",
            ),
            scalars=_fields(
                "start-ip",
                "end-ip",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server exclude-range",
        fields=field_shapes(
            integers=_fields(
                "lease-time",
            ),
            scalars=_fields(
                "start-ip",
                "end-ip",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server reserved-address",
        fields=field_shapes(
            scalars=_fields(
                "ip",
                "mac",
                "description",
                "action",
                "type",
            ),
        ),
    )
)

for _sdwan_root in ("system sdwan", "system virtual-wan-link"):
    register_section(
        SectionSpec(
            source_path=_sdwan_root,
            fields=field_shapes(
            scalars=_fields(
                    "status",
                    "load-balance-mode",
                ),
        ),
        )
    )

register_section(
    SectionSpec(
        source_path="system sdwan zone",
        fields=field_shapes(
            integers=_fields(
                "minimum-sla-meet-members",
            ),
            scalars=_fields(
                "advpn-health-check",
                "advpn-select",
                "service-sla-tie-break",
            ),
        ),
    )
)

for _sdwan_root in ("system sdwan", "system virtual-wan-link"):
    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} members",
            fields=field_shapes(
            integers=_fields(
                    "priority",
                    "cost",
                    "weight", "volume-ratio", "spillover-threshold", "ingress-spillover-threshold",
                    "transport-group", "priority6",
                ),
            scalars=_fields(
                    "interface",
                    "zone",
                    "gateway", "gateway6",
                    "source", "source6", "preferred-source",
                    "status",
                ),
        ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} health-check",
            fields=field_shapes(
            integer_lists=_fields(
                    "members",
                ),
            integers=_fields(
                    "interval",
                    "probe-timeout",
                    "failtime",
                    "recoverytime",
                    "latency-threshold",
                    "jitter-threshold",
                    "packetloss-threshold",
                ),
            scalars=_fields(
                    "protocol",
                    "server",
                    "system-dns",
                    "update-static-route", "probe-packets", "detect-mode", "source",
                ),
        ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} health-check sla",
            fields=field_shapes(
            integers=_fields(
                    "latency-threshold",
                    "jitter-threshold",
                    "packetloss-threshold",
                ),
        ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} service",
            fields=field_shapes(
            lists=_fields(
                    "src",
                    "dst",
                    "priority-zone",
                    "internet-service-name",
                    "health-check", "src6", "dst6",
                ),
            integer_lists=_fields(
                    "priority-members",
                    "internet-service-app-ctrl",
                ),
            integers=_fields(
                    "protocol",
                    "start-port",
                    "end-port", "link-cost-threshold", "hold-down-time",
                    "start-src-port", "end-src-port",
                ),
            scalars=_fields(
                    "name",
                    "mode",
                    "link-cost-factor",
                    "internet-service", "load-balance", "use-shortcut-sla", "hash-mode", "sla-compare-method",
                    "addr-mode", "src-negate", "dst-negate", "tie-break", "sla-stickiness",
                    "status",
                ),
        ),
        )
    )

    register_section(SectionSpec(
        source_path=f"{_sdwan_root} service sla",
        fields=field_shapes(
            integers=_fields("id"),
        ),
    ))

register_section(SectionSpec(
    source_path="router access-list",
    fields=field_shapes(
            scalars=_fields("comments"),
        ),
))

register_section(SectionSpec(
    source_path="router access-list rule",
    fields=field_shapes(
            scalars=_fields("action", "prefix", "wildcard", "exact-match"),
        ),
))

register_section(
    SectionSpec(
        source_path="system global",
        fields=field_shapes(
            integers=_fields(
                "admin-port", "admin-sport", "admin-ssh-port", "admin-telnet-port",
                "auth-ike-saml-port",
                "admintimeout", "admin-lockout-threshold", "admin-lockout-duration",
                "dh-params", "ldapconntimeout", "remoteauthtimeout",
            ),
            scalars=_fields(
                "hostname", "alias", "timezone", "gui-theme", "admin-https-redirect",
                "snat-route-change", "sslvpn-web-mode", "ip-src-port-range", "management-port-use-admin-sport",
                "admin-ssh-v1", "admin-scp", "admin-server-cert", "admin-login-max",
                "forticloud-account-enforcement", "admin-password-policy",
                "password-policy-scope", "management-mode", "switch-controller",
                "wireless-mode", "vdom-mode", "vdom-Admin", "internal-switch-mode",
                "cfg-save", " revision-backup-on-logout", "revision-backup-on-logout",
                "pre-login-banner", "post-login-banner", "language",
            ),
        ),
    )
)

register_section(SectionSpec(
    source_path="system dhcp6 server",
    fields=field_shapes(
            integers=_fields("lease-time"),
            scalars=_fields(
            "interface", "status", "subnet", "ip-mode", "prefix-mode", "rapid-commit",
            "dns-service", "dns-search-list", "dns-server1", "dns-server2", "dns-server3",
            "dns-server4", "domain",
        ),
        ),
))

register_section(SectionSpec(
    source_path="system dhcp6 server ip-range",
    fields=field_shapes(
            scalars=_fields("start-ip", "end-ip"),
        ),
))

register_section(SectionSpec(
    source_path="system dhcp6 server prefix-range",
    fields=field_shapes(
            integers=_fields("prefix-length"),
            scalars=_fields("start-prefix", "end-prefix"),
        ),
))

register_section(SectionSpec(
    source_path="system dhcp6 server options",
    fields=field_shapes(
            integers=_fields("code"),
            scalars=_fields("type", "ip6", "value"),
        ),
))

register_section(SectionSpec(
    source_path="system virtual-switch",
    fields=field_shapes(
            integers=_fields("vlan"),
            scalars=_fields("physical-switch", "span", "span-dest-port", "span-direction", "span-source-port"),
        ),
))

register_section(SectionSpec(source_path="system virtual-switch port", fields=field_shapes(
            scalars=_fields("alias"),
        )))

register_section(SectionSpec(source_path="system ipam pools", fields=field_shapes(
            scalars=_fields("subnet", "description"),
        )))

register_section(SectionSpec(source_path="system ipam pools exclude", fields=field_shapes(
            scalars=_fields("exclude-subnet"),
        )))

register_section(SectionSpec(source_path="system ipam rules", fields=field_shapes(
            lists=_fields("device", "interface"),
            scalars=_fields("role", "dhcp", "pool", "description"),
        )))

register_section(SectionSpec(source_path="system netflow",
    fields=field_shapes(
            integers=_fields("active-flow-timeout", "inactive-flow-timeout", "template-tx-timeout", "template-tx-counter"),
        )))

register_section(
    SectionSpec(
        source_path="system ha",
        fields=field_shapes(
            lists=_fields("monitor", "pingserver-monitor-interface", "secondary-vcluster"),
            integers=_fields(
                "group-id", "priority", "hb-interval", "hb-lost-threshold",
                "hello-holddown", "arps", "arps-interval", "sync-packet-balance",
                "weight", "cpu-threshold", "memory-threshold",
            ),
            scalars=_fields(
                "mode", "group-name", "hbdev", "session-pickup", "session-pickup-connectionless",
                "session-pickup-expectation", "session-pickup-nat", "session-pickup-delay",
                "override", "override-wait-time", "schedule", "load-balance-all",
                "ha-mgmt-status", "ha-direct", "unicast-hb", "unicast-hb-peerip",
                "unicast-hb-netmask", "encryption", "authentication", "route-ttl",
                "route-wait", "route-hold", "multicast-ttl", "link-failed-signal",
                "standalone-mgmt-vdom", " standalone-config-sync", "standalone-config-sync",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router bgp",
        fields=field_shapes(
            integers=_fields(
                "as", "keepalive-timer", "holdtime-timer", "distance-external",
                "distance-internal", "distance-local", "graceful-restart-time",
                "graceful-stalepath-time", "graceful-update-delay", "scan-time",
            ),
            scalars=_fields(
                "router-id", "ebgp-multipath", "ibgp-multipath", "additional-path",
                "additional-path6", "graceful-restart", "always-compare-med",
                "deterministic-med", "bestpath-as-path-ignore", "bestpath-cmp-routerid",
                "bestpath-med-confed", "bestpath-med-missing-as-worst",
                "client-to-client-reflection", "ederation-identifier", "confederation-identifier",
                "enforce-first-as", "fast-external-failover", "log-neighbour-changes",
                "network-import-check", "Synchronization", "synchronization", "tag-resolve-mode",
            ),
        ),
    )
)

for _bgp_nb_path in ("router bgp neighbor", "router bgp neighbor-group"):
    register_section(
        SectionSpec(
            source_path=_bgp_nb_path,
            fields=field_shapes(
            integers=_fields(
                    "remote-as", "local-as", "keep-alive-timer", "holdtime-timer",
                    "connect-timer", "weight", "ebgp-multihop-ttl", "advertisement-interval",
                    "allowas-in", "allowas-in6", "maximum-prefix", "maximum-prefix6",
                    "default-originate-routemap",
                ),
            scalars=_fields(
                    "ip", "interface", "update-source", "description", "shutdown",
                    "bfd", "ebgp-enforce-multihop", "next-hop-self", "next-hop-self6",
                    "route-reflector-client", "route-reflector-client6", "soft-reconfiguration",
                    "soft-reconfiguration6", "capability-default-originate",
                    "capability-default-originate6", "capability-graceful-restart",
                    "capability-graceful-restart6", "route-map-in", "route-map-out",
                    "route-map-in6", "route-map-out6", "prefix-list-in", "prefix-list-out",
                    "prefix-list-in6", "prefix-list-out6", "filter-list-in", "filter-list-out",
                    "distribute-list-in", "distribute-list-out", "neighbor-group",
                    "passive", "remove-private-as", "remove-private-as6", "as-override",
                    "attribute-unchanged", "activate", "activate6", "additional-path",
                    "additional-path6",
                ),
        ),
        )
    )

for _bgp_net_path in ("router bgp network", "router bgp network6"):
    register_section(
        SectionSpec(
            source_path=_bgp_net_path,
            fields=field_shapes(
            scalars=_fields("prefix", "prefix6", "route-map", "backdoor", "network-import-check"),
        ),
        )
    )

for _bgp_redist_path in ("router bgp redistribute", "router bgp redistribute6"):
    register_section(
        SectionSpec(
            source_path=_bgp_redist_path,
            fields=field_shapes(
            scalars=_fields("status", "route-map"),
        ),
        )
    )

register_section(
    SectionSpec(
        source_path="router ospf",
        fields=field_shapes(
            integers=_fields("distance", "distance-external", "distance-inter-area", "distance-intra-area", "default-information-metric", "auto-cost-ref-bandwidth"),
            scalars=_fields(
                "router-id", "default-information-originate", "default-information-metric-type",
                "default-information-route-map", "abr-type", "rfc1583-compatible",
                "log-neighbour-changes", "bfd", "restart-mode",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf area",
        fields=field_shapes(
            integers=_fields("default-cost"),
            scalars=_fields("type", "authentication", "shortcut", "nssa-translator-role", "nssa-default-information-originate"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf ospf-interface",
        fields=field_shapes(
            integers=_fields("cost", "priority", "hello-interval", "dead-interval", "retransmit-interval", "transmit-delay", "mtu"),
            scalars=_fields("interface", "ip", "authentication", "network-type", "bfd", "status", "mtu-ignore"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf network",
        fields=field_shapes(
            scalars=_fields("prefix", "area", "comments"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf redistribute",
        fields=field_shapes(
            integers=_fields("metric", "tag"),
            scalars=_fields("status", "metric-type", "routemap"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf6",
        fields=field_shapes(
            integers=_fields("default-information-metric", "auto-cost-ref-bandwidth"),
            scalars=_fields("router-id", "default-information-originate", "default-information-metric-type", "default-information-route-map", "abr-type", "log-neighbour-changes", "bfd"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router rip",
        fields=field_shapes(
            integers=_fields("default-metric", "update-timer", "timeout-timer", "garbage-timer", "max-out-metric"),
            scalars=_fields("version", "default-information-originate", "recv-buffer-size"),
        ),
    )
)

for _pbr_path in ("router policy", "router policy6"):
    register_section(
        SectionSpec(
            source_path=_pbr_path,
            fields=field_shapes(
            lists=_fields("input-device", "src", "srcaddr", "dst", "dstaddr", "internet-service-id", "internet-service-custom"),
            integers=_fields("protocol", "start-port", "end-port", "start-source-port", "end-source-port", "tos", "tos-mask"),
            scalars=_fields(
                    "input-device-negate", "src-negate", "dst-negate", "action",
                    "gateway", "output-device", "status", "comments",
                ),
        ),
        )
    )

for _pfx_path in ("router prefix-list", "router prefix-list6"):
    register_section(
        SectionSpec(
            source_path=_pfx_path,
            fields=field_shapes(
            scalars=_fields("comments"),
        ),
        )
    )
    register_section(
        SectionSpec(
            source_path=f"{_pfx_path} rule",
            fields=field_shapes(
            integers=_fields("ge", "le", "flags"),
            scalars=_fields("action", "prefix", "prefix6"),
        ),
        )
    )

register_section(
    SectionSpec(
        source_path="router route-map",
        fields=field_shapes(
            scalars=_fields("comments"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router route-map rule",
        fields=field_shapes(
            integers=_fields("match-metric", "match-tag", "match-vrf", "set-local-preference", "set-metric", "set-origin-as", "set-tag", "set-weight"),
            scalars=_fields(
                "action", "match-as-path", "match-community", "match-community-exact",
                "match-interface", "match-ip-address", "match-ip-nexthop",
                "match-ip6-address", "match-ip6-nexthop", "match-origin", "match-route-type",
                "set-aggregator-as", "set-aggregator-ip", "set-aspath", "set-aspath-action",
                "set-atomic-aggregate", "set-community", "set-community-additive",
                "set-community-delete", "set-dampening-max-suppress", "set-extcommunity-rt",
                "set-extcommunity-soo", "set-ip-nexthop", "set-ip6-nexthop",
                "set-ip6-nexthop-local", "set-metric-type", "set-origin",
                "set-Originator-id", "set-originator-id", "set-route-tag",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router aspath-list",
        fields=field_shapes(
            scalars=_fields("name"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router aspath-list rule",
        fields=field_shapes(
            scalars=_fields("action", "regexp"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router community-list",
        fields=field_shapes(
            scalars=_fields("type", "name"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router community-list rule",
        fields=field_shapes(
            scalars=_fields("action", "match", "regexp"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router multicast",
        fields=field_shapes(
            integers=_fields("route-limit", "route-threshold"),
            scalars=_fields("multicast-routing"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router multicast interface",
        fields=field_shapes(
            integers=_fields("dr-priority", "hello-interval", "hello-holdtime", "igmp-version", "ttl-threshold"),
            scalars=_fields("pim-mode", "passive", "multicast-flow", "static-group", "rpf-nbr-fail-back"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system ipam",
        fields=field_shapes(
            scalars=_fields("status", "server-type", "pool-subnet", "manage-lan-addresses", "manage-lan-extension-addresses", "manage-ssid-addresses"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="extender-controller extender",
        fields=field_shapes(
            integers=_fields("id", "quota-limit", "billing-start-day"),
            scalars=_fields(
                "name", "sn", "authorized", "admin", "ext-name", "description",
                "role", "mode", "wan-extension", "lan-extension", "device-id",
                "extension-type", "profile", "override-allowaccess", "login-password-change",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall ldb-monitor",
        fields=field_shapes(
            integers=_fields("interval", "timeout", "retry", "port", "http-max-redirects"),
            scalars=_fields(
                "type", "src-ip", "http-get", "http-match", "dns-protocol",
                "dns-request-domain", "dns-match-ip",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user radius",
        fields=field_shapes(
            lists=_fields("class"),
            integers=_fields("timeout", "radius-port", "acct-interim-interval"),
            scalars=_fields(
                "server", "secondary-server", "tertiary-server", "auth-type",
                "nas-ip", "nas-ip6", "nas-id", "nas-id-type", "all-usergroup",
                "use-management-vdom", "sso-attribute", "sso-attribute-key",
                "rsso", "rsso-radius-server-port", "rsso-radius-response",
                "rsso-validate-request-secret", "source-ip", "source-ip6",
                "interface", "interface-select-method", "h3c-compatibility",
                "password-renewal", "password-encoding", "acct-all-servers",
                "switch-controller-acct-fast-framedip-detect", "transport-protocol",
                "ca-cert", "client-cert", "tls-min-proto-version", "server-identity-check",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller vap",
        fields=field_shapes(
            lists=_fields("usergroup", "security-exempt-list", "address-group", "selected-usergroups"),
            integers=_fields("vlanid", "max-clients", "max-clients-ap", "keyindex", "dtim", "rts-threshold", "frag-threshold", "pmf-assoc-come-back-timeout", "pmf-sa-query-retry-timeout"),
            scalars=_fields(
                "ssid", "vdom", "status", "broadcast-ssid", "security", "encrypt",
                "auth", "radius-server", "radius-mac-auth", "radius-mac-auth-server",
                "local-standalone", "local-standalone-nat", "local-bridging",
                "local-authentication", "intra-vap-privacy", "schedule", "portal-type",
                "portal-message-override-group", "external-web", "external-logout",
                "captive-portal-ac-name", "pmf", "okc", "voice-enterprise",
                "fast-bss-transition", "eapol-key-retries", "tkip-counter-measure",
                "rates-11a", "rates-11bg", "rates-11n-ss12", "rates-11ac-ss12",
                "Dynamic-vlan", "dynamic-vlan", "vlan-pooling", "multicast-enhance",
                "igmp-snooping", "dhcp-address-enforcement", "mpsk", "mpsk-profile",
                "quarantine", "radio-sensitivity",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp",
        fields=field_shapes(
            integers=_fields("index"),
            scalars=_fields(
                "name", "wtp-id", "admin", "wtp-profile", "wtp-mode", "location",
                "comment", "login-passwd-change", "override-ip-fragment-preventing",
                "override-wan-port-mode", "wan-port-mode", "override-lan",
                "override-led-state", "led-state", "override-allowaccess",
                "allowaccess", "image-download", "mesh-bridge-enable",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp-profile",
        fields=field_shapes(
            lists=_fields("allowaccess"),
            scalars=_fields(
                "comment", "login-passwd-change", "dtls-policy", "max-clients",
                "handoff-rssi", "handoff-sta-thresh", "handoff-roaming", "ap-country",
                "ip-fragment-preventing", "tun-mtu-uplink", "tun-mtu-downlink",
                "split-tunneling-acl-path", "split-tunneling-acl-local-ap-subnet",
                "energy-efficient-ethernet", "led-state", "poe-mode", "wan-port-mode",
                "lldp", "platform",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp-profile platform",
        fields=field_shapes(
            scalars=_fields("type", "ddscan", "mode"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wids-profile",
        fields=field_shapes(
            scalars=_fields(
                "comment", "sensor-mode", "ap-scan", "ap-scan-passive",
                "wireless-bridge", "deauth-broadcast", "null-ssid-probe-resp",
                "long-duration-attack", "invalid-mac-oui", "weak-wep-iv",
                "auth-frame-flood", "assoc-frame-flood", "reassoc-flood",
                "probe-flood", "disassoc-flood", "deauth-flood", "eapol-start-flood",
                "eapol-logoff-flood", "eapol-succ-flood", "eapol-fail-flood",
                "eapol-pre-succ-flood", "eapol-pre-fail-flood", "asleap-attack",
                "airjack", "fata-jack", "omerta", "wellenreiter", "netstumbler",
                "rogue-scan",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller managed-switch",
        fields=field_shapes(
            integers=_fields("max-allowed-trunk-members", "dynamic-capability"),
            scalars=_fields(
                "name", "sn", "fsw-wan1-peer", "fsw-wan1-admin", "fsw-wan2-peer",
                "fsw-wan2-admin", "version", "poe-pre-standard-detection",
                "poe-detection-type", "directly-connected", "switch-profile",
                "switch-group", "status", "platform", "firmware-provision-version",
                "override-snmp-sysinfo", "override-snmp-community", "override-snmp-user",
                "description", "type", "owner-vdom", "mclag-igmp-snooping-aware",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller managed-switch ports",
        fields=field_shapes(
            lists=_fields("members", "allowed-vlans", "untagged-vlans", "export-tags"),
            integers=_fields("poe-max-power", "flap-duration", "flap-rate", "flap-timeout", "port-number", "port-prefix-type", "fortilink-port", "mclag-icl-port", "p2p-port", "stacking-port", "poe-capable", "fiber-port", "min-bundle", "max-bundle"),
            scalars=_fields(
                "switch-id", "port-owner", "speed", "status", "poe-status", "poe-pre-standard-detection",
                "vlan", "allowed-vlans-all", "stp-state", "stp-root-guard", "stp-bpdu-guard",
                "edge-port", "loop-guard", "dhcp-snooping", "dhcp-snoop-learning-limit-check",
                "igmp-snooping", "igmp-fast-leave", "qos-policy", "port-security-policy",
                "mac-addr", "lldp-profile", "lldp-status", "type", "trunk", "description",
                "access-mode", "media-type", "aggregator-mode", "mclag",
                "isl-local-trunk-name", "isl-peer-device-name", "isl-peer-device-sn",
                "isl-peer-port-name", "fgt-peer-device-name", "fgt-peer-port-name",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller fortilink-settings",
        fields=field_shapes(
            integers=_fields("inactive-timer"),
            scalars=_fields("fortilink", "link-down-flush"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller fortilink-settings nac-ports",
        fields=field_shapes(
            lists=_fields("nac-segment-vlans"),
            integers=_fields("member-change"),
            scalars=_fields("onboarding-vlan", "lan-segment", "nac-lan-interface", "parent-key"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller port-policy",
        fields=field_shapes(
            lists=_fields("user-group"),
            integers=_fields("guest-auth-delay"),
            scalars=_fields(
                "description", "fortilink", "qos-policy", "vlan-policy", "bounce-port-link",
                "guest-vlan", "mac-auth-bypass", "eap-passthru", "radius-timeout-overwrite",
            ),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller lldp-profile",
        fields=field_shapes(
            lists=_fields("med-tlvs"),
            integers=_fields("auto-isl-hello-timer", "auto-isl-receive-timeout", "auto-isl-port-group"),
            scalars=_fields("auto-isl"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller qos qos-policy",
        fields=field_shapes(
            integers=_fields("default-cos"),
            scalars=_fields("queue-policy"),
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller vlan-policy",
        fields=field_shapes(
            lists=_fields("allowed-vlans", "untagged-vlans"),
            scalars=_fields("description", "fortilink", "vlan", "allowed-vlans-all", "discard-mode"),
        ),
    )
)
