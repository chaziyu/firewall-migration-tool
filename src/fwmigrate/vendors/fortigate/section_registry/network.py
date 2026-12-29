"""FortiGate section registry definitions (network)."""

from __future__ import annotations

from .shared import SectionSpec, _fields, register_section

register_section(
    SectionSpec(
        source_path="system interface",
        list_fields=_fields(
            "allowaccess",
            "member",
            "fail-alert-interfaces",
            "fail-detect-option",
            "dns-server-protocol",
            "security-groups",
        ),
        integer_fields=_fields(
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
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="system zone",
        list_fields=_fields(
            "interface",
        ),
        scalar_fields=_fields(
            "description",
            "intrazone",
        ),
    )
)

register_section(SectionSpec(
    source_path="user nac-policy", list_fields=_fields("severity", "switch-group"),
    integer_fields=_fields("match-period", "matched-devices"),
    scalar_fields=_fields("assign-vlan", "category", "description", "ems-tag", "family", "firewall-address", "fortivoice-tag", "host", "hw-vendor", "hw-version", "mac", "match-type", "os", "src", "ssid-policy", "status", "sw-version", "switch-fortilink", "switch-mac-policy", "type", "user", "user-group"),
))

register_section(SectionSpec(
    source_path="switch-controller nac-settings",
    integer_fields=_fields("inactive-timer", "matched-devices"),
    scalar_fields=_fields("name", "mode", "onboarding-vlan", "auto-auth", "bounce-nac-port", "link-down-flush", "hw-vendor", "assign-vlan", "description", "status"),
))

register_section(SectionSpec(source_path="router setting", scalar_fields=_fields("hostname", "show-filter")))

register_section(
    SectionSpec(
        source_path="firewall ippool",
        list_fields=_fields(
            "exclude-ip",
        ),
        integer_fields=_fields(
            "startport",
            "endport",
            "block-size",
            "port-per-user",
        ),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="firewall vip",
        list_fields=_fields(
            "extaddr",
            "mappedip",
            "monitor",
            "service",
        ),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="firewall vip realservers",
        list_fields=_fields(
            "monitor",
        ),
        integer_fields=_fields(
            "port",
            "weight",
        ),
        scalar_fields=_fields(
            "ip",
            "address",
            "status",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vipgrp",
        list_fields=_fields(
            "member",
        ),
        scalar_fields=_fields(
            "uuid",
            "interface",
            "comments",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router static",
        list_fields=_fields(
            "sdwan-zone",
        ),
        integer_fields=_fields(
            "distance",
            "priority",
            "vrf",
            "tag",
        ),
        scalar_fields=_fields(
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
    )
)

register_section(SectionSpec(source_path="switch-controller security-policy 802-1X",
    list_fields=_fields("user-group"), scalar_fields=_fields("mac-auth-bypass", "open-auth", "eap-passthru", "guest-vlan", "auth-fail-vlan", "authserver-timeout-vlan")))

register_section(SectionSpec(source_path="switch-controller security-policy local-access",
    list_fields=_fields("mgmt-allowaccess", "internal-allowaccess")))

register_section(
    SectionSpec(
        source_path="firewall vip6",
        list_fields=_fields("monitor"),
        integer_fields=_fields("color", "http-cookie-age", "http-cookie-generation", "id", "max-embryonic-connections"),
        scalar_fields=_fields(
            "add-nat64-route", "comment", "embedded-ipv4-address", "extip", "extport",
            "http-cookie-domain", "http-cookie-domain-from-host", "http-cookie-path", "http-cookie-share",
            "http-ip-header", "http-ip-header-name", "http-multiplex", "http-redirect", "https-cookie-secure",
            "ipv4-mappedip", "ipv4-mappedport", "ldb-method", "mappedip", "mappedport",
            "nat-source-vip", "nat64", "nat66", "ndp-reply", "outlook-web-access", "persistence",
            "portforward", "protocol",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall vipgrp6",
        list_fields=_fields("member"),
        integer_fields=_fields("color"),
        scalar_fields=_fields("comments", "uuid"),
    )
)

register_section(
    SectionSpec(
        source_path="firewall ippool6",
        scalar_fields=_fields("add-nat46-route", "comments", "endip", "nat46", "startip"),
    )
)

register_section(
    SectionSpec(
        source_path="router static6",
        list_fields=_fields("sdwan-zone"),
        integer_fields=_fields("devindex", "distance", "priority", "vrf", "weight"),
        scalar_fields=_fields(
            "bfd", "blackhole", "comment", "device", "dst", "dstaddr",
            "dynamic-gateway", "gateway", "link-monitor-exempt", "status",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server",
        list_fields=_fields("vci-string"),
        integer_fields=_fields(
            "lease-time",
        ),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server ip-range",
        integer_fields=_fields(
            "lease-time",
        ),
        scalar_fields=_fields(
            "start-ip",
            "end-ip",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server exclude-range",
        integer_fields=_fields(
            "lease-time",
        ),
        scalar_fields=_fields(
            "start-ip",
            "end-ip",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="system dhcp server reserved-address",
        scalar_fields=_fields(
            "ip",
            "mac",
            "description",
            "action",
            "type",
        ),
    )
)

for _sdwan_root in ("system sdwan", "system virtual-wan-link"):
    register_section(
        SectionSpec(
            source_path=_sdwan_root,
            scalar_fields=_fields(
                "status",
                "load-balance-mode",
            ),
        )
    )

register_section(
    SectionSpec(
        source_path="system sdwan zone",
        integer_fields=_fields(
            "minimum-sla-meet-members",
        ),
        scalar_fields=_fields(
            "advpn-health-check",
            "advpn-select",
            "service-sla-tie-break",
        ),
    )
)

for _sdwan_root in ("system sdwan", "system virtual-wan-link"):
    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} members",
            integer_fields=_fields(
                "priority",
                "cost",
                "weight", "volume-ratio", "spillover-threshold", "ingress-spillover-threshold",
                "transport-group", "priority6",
            ),
            scalar_fields=_fields(
                "interface",
                "zone",
                "gateway", "gateway6",
                "source", "source6", "preferred-source",
                "status",
            ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} health-check",
            integer_list_fields=_fields(
                "members",
            ),
            integer_fields=_fields(
                "interval",
                "probe-timeout",
                "failtime",
                "recoverytime",
                "latency-threshold",
                "jitter-threshold",
                "packetloss-threshold",
            ),
            scalar_fields=_fields(
                "protocol",
                "server",
                "system-dns",
                "update-static-route", "probe-packets", "detect-mode", "source",
            ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} health-check sla",
            integer_fields=_fields(
                "latency-threshold",
                "jitter-threshold",
                "packetloss-threshold",
            ),
        )
    )

    register_section(
        SectionSpec(
            source_path=f"{_sdwan_root} service",
            list_fields=_fields(
                "src",
                "dst",
                "priority-zone",
                "internet-service-name",
                "health-check", "src6", "dst6",
            ),
            integer_list_fields=_fields(
                "priority-members",
                "internet-service-app-ctrl",
            ),
            integer_fields=_fields(
                "protocol",
                "start-port",
                "end-port", "link-cost-threshold", "hold-down-time",
                "start-src-port", "end-src-port",
            ),
            scalar_fields=_fields(
                "name",
                "mode",
                "link-cost-factor",
                "internet-service", "load-balance", "use-shortcut-sla", "hash-mode", "sla-compare-method",
                "addr-mode", "src-negate", "dst-negate", "tie-break", "sla-stickiness",
                "status",
            ),
        )
    )

    register_section(SectionSpec(
        source_path=f"{_sdwan_root} service sla",
        integer_fields=_fields("id"),
    ))

register_section(SectionSpec(
    source_path="router access-list",
    scalar_fields=_fields("comments"),
))

register_section(SectionSpec(
    source_path="router access-list rule",
    scalar_fields=_fields("action", "prefix", "wildcard", "exact-match"),
))

register_section(
    SectionSpec(
        source_path="system global",
        integer_fields=_fields(
            "admin-port", "admin-sport", "admin-ssh-port", "admin-telnet-port",
            "auth-ike-saml-port",
            "admintimeout", "admin-lockout-threshold", "admin-lockout-duration",
            "dh-params", "ldapconntimeout", "remoteauthtimeout",
        ),
        scalar_fields=_fields(
            "hostname", "alias", "timezone", "gui-theme", "admin-https-redirect",
            "snat-route-change", "sslvpn-web-mode", "ip-src-port-range", "management-port-use-admin-sport",
            "admin-ssh-v1", "admin-scp", "admin-server-cert", "admin-login-max",
            "forticloud-account-enforcement", "admin-password-policy",
            "password-policy-scope", "management-mode", "switch-controller",
            "wireless-mode", "vdom-mode", "vdom-Admin", "internal-switch-mode",
            "cfg-save", " revision-backup-on-logout", "revision-backup-on-logout",
            "pre-login-banner", "post-login-banner", "language",
        ),
    )
)

register_section(SectionSpec(
    source_path="system dhcp6 server",
    integer_fields=_fields("lease-time"),
    scalar_fields=_fields(
        "interface", "status", "subnet", "ip-mode", "prefix-mode", "rapid-commit",
        "dns-service", "dns-search-list", "dns-server1", "dns-server2", "dns-server3",
        "dns-server4", "domain",
    ),
))

register_section(SectionSpec(
    source_path="system dhcp6 server ip-range",
    scalar_fields=_fields("start-ip", "end-ip"),
))

register_section(SectionSpec(
    source_path="system dhcp6 server prefix-range",
    integer_fields=_fields("prefix-length"),
    scalar_fields=_fields("start-prefix", "end-prefix"),
))

register_section(SectionSpec(
    source_path="system dhcp6 server options",
    integer_fields=_fields("code"),
    scalar_fields=_fields("type", "ip6", "value"),
))

register_section(SectionSpec(
    source_path="system virtual-switch",
    integer_fields=_fields("vlan"),
    scalar_fields=_fields("physical-switch", "span", "span-dest-port", "span-direction", "span-source-port"),
))

register_section(SectionSpec(source_path="system virtual-switch port", scalar_fields=_fields("alias")))

register_section(SectionSpec(source_path="system ipam pools", scalar_fields=_fields("subnet", "description")))

register_section(SectionSpec(source_path="system ipam pools exclude", scalar_fields=_fields("exclude-subnet")))

register_section(SectionSpec(source_path="system ipam rules", list_fields=_fields("device", "interface"), scalar_fields=_fields("role", "dhcp", "pool", "description")))

register_section(SectionSpec(source_path="system netflow",
    integer_fields=_fields("active-flow-timeout", "inactive-flow-timeout", "template-tx-timeout", "template-tx-counter")))

register_section(
    SectionSpec(
        source_path="system ha",
        list_fields=_fields("monitor", "pingserver-monitor-interface", "secondary-vcluster"),
        integer_fields=_fields(
            "group-id", "priority", "hb-interval", "hb-lost-threshold",
            "hello-holddown", "arps", "arps-interval", "sync-packet-balance",
            "weight", "cpu-threshold", "memory-threshold",
        ),
        scalar_fields=_fields(
            "mode", "group-name", "hbdev", "session-pickup", "session-pickup-connectionless",
            "session-pickup-expectation", "session-pickup-nat", "session-pickup-delay",
            "override", "override-wait-time", "schedule", "load-balance-all",
            "ha-mgmt-status", "ha-direct", "unicast-hb", "unicast-hb-peerip",
            "unicast-hb-netmask", "encryption", "authentication", "route-ttl",
            "route-wait", "route-hold", "multicast-ttl", "link-failed-signal",
            "standalone-mgmt-vdom", " standalone-config-sync", "standalone-config-sync",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router bgp",
        integer_fields=_fields(
            "as", "keepalive-timer", "holdtime-timer", "distance-external",
            "distance-internal", "distance-local", "graceful-restart-time",
            "graceful-stalepath-time", "graceful-update-delay", "scan-time",
        ),
        scalar_fields=_fields(
            "router-id", "ebgp-multipath", "ibgp-multipath", "additional-path",
            "additional-path6", "graceful-restart", "always-compare-med",
            "deterministic-med", "bestpath-as-path-ignore", "bestpath-cmp-routerid",
            "bestpath-med-confed", "bestpath-med-missing-as-worst",
            "client-to-client-reflection", "ederation-identifier", "confederation-identifier",
            "enforce-first-as", "fast-external-failover", "log-neighbour-changes",
            "network-import-check", "Synchronization", "synchronization", "tag-resolve-mode",
        ),
    )
)

for _bgp_nb_path in ("router bgp neighbor", "router bgp neighbor-group"):
    register_section(
        SectionSpec(
            source_path=_bgp_nb_path,
            integer_fields=_fields(
                "remote-as", "local-as", "keep-alive-timer", "holdtime-timer",
                "connect-timer", "weight", "ebgp-multihop-ttl", "advertisement-interval",
                "allowas-in", "allowas-in6", "maximum-prefix", "maximum-prefix6",
                "default-originate-routemap",
            ),
            scalar_fields=_fields(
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
        )
    )

for _bgp_net_path in ("router bgp network", "router bgp network6"):
    register_section(
        SectionSpec(
            source_path=_bgp_net_path,
            scalar_fields=_fields("prefix", "prefix6", "route-map", "backdoor", "network-import-check"),
        )
    )

for _bgp_redist_path in ("router bgp redistribute", "router bgp redistribute6"):
    register_section(
        SectionSpec(
            source_path=_bgp_redist_path,
            scalar_fields=_fields("status", "route-map"),
        )
    )

register_section(
    SectionSpec(
        source_path="router ospf",
        integer_fields=_fields("distance", "distance-external", "distance-inter-area", "distance-intra-area", "default-information-metric", "auto-cost-ref-bandwidth"),
        scalar_fields=_fields(
            "router-id", "default-information-originate", "default-information-metric-type",
            "default-information-route-map", "abr-type", "rfc1583-compatible",
            "log-neighbour-changes", "bfd", "restart-mode",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf area",
        integer_fields=_fields("default-cost"),
        scalar_fields=_fields("type", "authentication", "shortcut", "nssa-translator-role", "nssa-default-information-originate"),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf ospf-interface",
        integer_fields=_fields("cost", "priority", "hello-interval", "dead-interval", "retransmit-interval", "transmit-delay", "mtu"),
        scalar_fields=_fields("interface", "ip", "authentication", "network-type", "bfd", "status", "mtu-ignore"),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf network",
        scalar_fields=_fields("prefix", "area", "comments"),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf redistribute",
        integer_fields=_fields("metric", "tag"),
        scalar_fields=_fields("status", "metric-type", "routemap"),
    )
)

register_section(
    SectionSpec(
        source_path="router ospf6",
        integer_fields=_fields("default-information-metric", "auto-cost-ref-bandwidth"),
        scalar_fields=_fields("router-id", "default-information-originate", "default-information-metric-type", "default-information-route-map", "abr-type", "log-neighbour-changes", "bfd"),
    )
)

register_section(
    SectionSpec(
        source_path="router rip",
        integer_fields=_fields("default-metric", "update-timer", "timeout-timer", "garbage-timer", "max-out-metric"),
        scalar_fields=_fields("version", "default-information-originate", "recv-buffer-size"),
    )
)

for _pbr_path in ("router policy", "router policy6"):
    register_section(
        SectionSpec(
            source_path=_pbr_path,
            list_fields=_fields("input-device", "src", "srcaddr", "dst", "dstaddr", "internet-service-id", "internet-service-custom"),
            integer_fields=_fields("protocol", "start-port", "end-port", "start-source-port", "end-source-port", "tos", "tos-mask"),
            scalar_fields=_fields(
                "input-device-negate", "src-negate", "dst-negate", "action",
                "gateway", "output-device", "status", "comments",
            ),
        )
    )

for _pfx_path in ("router prefix-list", "router prefix-list6"):
    register_section(
        SectionSpec(
            source_path=_pfx_path,
            scalar_fields=_fields("comments"),
        )
    )
    register_section(
        SectionSpec(
            source_path=f"{_pfx_path} rule",
            integer_fields=_fields("ge", "le", "flags"),
            scalar_fields=_fields("action", "prefix", "prefix6"),
        )
    )

register_section(
    SectionSpec(
        source_path="router route-map",
        scalar_fields=_fields("comments"),
    )
)

register_section(
    SectionSpec(
        source_path="router route-map rule",
        integer_fields=_fields("match-metric", "match-tag", "match-vrf", "set-local-preference", "set-metric", "set-origin-as", "set-tag", "set-weight"),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="router aspath-list",
        scalar_fields=_fields("name"),
    )
)

register_section(
    SectionSpec(
        source_path="router aspath-list rule",
        scalar_fields=_fields("action", "regexp"),
    )
)

register_section(
    SectionSpec(
        source_path="router community-list",
        scalar_fields=_fields("type", "name"),
    )
)

register_section(
    SectionSpec(
        source_path="router community-list rule",
        scalar_fields=_fields("action", "match", "regexp"),
    )
)

register_section(
    SectionSpec(
        source_path="router multicast",
        integer_fields=_fields("route-limit", "route-threshold"),
        scalar_fields=_fields("multicast-routing"),
    )
)

register_section(
    SectionSpec(
        source_path="router multicast interface",
        integer_fields=_fields("dr-priority", "hello-interval", "hello-holdtime", "igmp-version", "ttl-threshold"),
        scalar_fields=_fields("pim-mode", "passive", "multicast-flow", "static-group", "rpf-nbr-fail-back"),
    )
)

register_section(
    SectionSpec(
        source_path="system ipam",
        scalar_fields=_fields("status", "server-type", "pool-subnet", "manage-lan-addresses", "manage-lan-extension-addresses", "manage-ssid-addresses"),
    )
)

register_section(
    SectionSpec(
        source_path="extender-controller extender",
        integer_fields=_fields("id", "quota-limit", "billing-start-day"),
        scalar_fields=_fields(
            "name", "sn", "authorized", "admin", "ext-name", "description",
            "role", "mode", "wan-extension", "lan-extension", "device-id",
            "extension-type", "profile", "override-allowaccess", "login-password-change",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="firewall ldb-monitor",
        integer_fields=_fields("interval", "timeout", "retry", "port", "http-max-redirects"),
        scalar_fields=_fields(
            "type", "src-ip", "http-get", "http-match", "dns-protocol",
            "dns-request-domain", "dns-match-ip",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="user radius",
        list_fields=_fields("class"),
        integer_fields=_fields("timeout", "radius-port", "acct-interim-interval"),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller vap",
        list_fields=_fields("usergroup", "security-exempt-list", "address-group", "selected-usergroups"),
        integer_fields=_fields("vlanid", "max-clients", "max-clients-ap", "keyindex", "dtim", "rts-threshold", "frag-threshold", "pmf-assoc-come-back-timeout", "pmf-sa-query-retry-timeout"),
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp",
        integer_fields=_fields("index"),
        scalar_fields=_fields(
            "name", "wtp-id", "admin", "wtp-profile", "wtp-mode", "location",
            "comment", "login-passwd-change", "override-ip-fragment-preventing",
            "override-wan-port-mode", "wan-port-mode", "override-lan",
            "override-led-state", "led-state", "override-allowaccess",
            "allowaccess", "image-download", "mesh-bridge-enable",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp-profile",
        list_fields=_fields("allowaccess"),
        scalar_fields=_fields(
            "comment", "login-passwd-change", "dtls-policy", "max-clients",
            "handoff-rssi", "handoff-sta-thresh", "handoff-roaming", "ap-country",
            "ip-fragment-preventing", "tun-mtu-uplink", "tun-mtu-downlink",
            "split-tunneling-acl-path", "split-tunneling-acl-local-ap-subnet",
            "energy-efficient-ethernet", "led-state", "poe-mode", "wan-port-mode",
            "lldp", "platform",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wtp-profile platform",
        scalar_fields=_fields("type", "ddscan", "mode"),
    )
)

register_section(
    SectionSpec(
        source_path="wireless-controller wids-profile",
        scalar_fields=_fields(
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
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller managed-switch",
        integer_fields=_fields("max-allowed-trunk-members", "dynamic-capability"),
        scalar_fields=_fields(
            "name", "sn", "fsw-wan1-peer", "fsw-wan1-admin", "fsw-wan2-peer",
            "fsw-wan2-admin", "version", "poe-pre-standard-detection",
            "poe-detection-type", "directly-connected", "switch-profile",
            "switch-group", "status", "platform", "firmware-provision-version",
            "override-snmp-sysinfo", "override-snmp-community", "override-snmp-user",
            "description", "type", "owner-vdom", "mclag-igmp-snooping-aware",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller managed-switch ports",
        list_fields=_fields("members", "allowed-vlans", "untagged-vlans", "export-tags"),
        integer_fields=_fields("poe-max-power", "flap-duration", "flap-rate", "flap-timeout", "port-number", "port-prefix-type", "fortilink-port", "mclag-icl-port", "p2p-port", "stacking-port", "poe-capable", "fiber-port", "min-bundle", "max-bundle"),
        scalar_fields=_fields(
            "switch-id", "port-owner", "speed", "status", "poe-status", "poe-pre-standard-detection",
            "vlan", "allowed-vlans-all", "stp-state", "stp-root-guard", "stp-bpdu-guard",
            "edge-port", "loop-guard", "dhcp-snooping", "dhcp-snoop-learning-limit-check",
            "igmp-snooping", "igmp-fast-leave", "qos-policy", "port-security-policy",
            "mac-addr", "lldp-profile", "lldp-status", "type", "trunk", "description",
            "access-mode", "media-type", "aggregator-mode", "mclag",
            "isl-local-trunk-name", "isl-peer-device-name", "isl-peer-device-sn",
            "isl-peer-port-name", "fgt-peer-device-name", "fgt-peer-port-name",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller fortilink-settings",
        integer_fields=_fields("inactive-timer"),
        scalar_fields=_fields("fortilink", "link-down-flush"),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller fortilink-settings nac-ports",
        list_fields=_fields("nac-segment-vlans"),
        integer_fields=_fields("member-change"),
        scalar_fields=_fields("onboarding-vlan", "lan-segment", "nac-lan-interface", "parent-key"),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller port-policy",
        list_fields=_fields("user-group"),
        integer_fields=_fields("guest-auth-delay"),
        scalar_fields=_fields(
            "description", "fortilink", "qos-policy", "vlan-policy", "bounce-port-link",
            "guest-vlan", "mac-auth-bypass", "eap-passthru", "radius-timeout-overwrite",
        ),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller lldp-profile",
        list_fields=_fields("med-tlvs"),
        integer_fields=_fields("auto-isl-hello-timer", "auto-isl-receive-timeout", "auto-isl-port-group"),
        scalar_fields=_fields("auto-isl"),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller qos qos-policy",
        integer_fields=_fields("default-cos"),
        scalar_fields=_fields("queue-policy"),
    )
)

register_section(
    SectionSpec(
        source_path="switch-controller vlan-policy",
        list_fields=_fields("allowed-vlans", "untagged-vlans"),
        scalar_fields=_fields("description", "fortilink", "vlan", "allowed-vlans-all", "discard-mode"),
    )
)
