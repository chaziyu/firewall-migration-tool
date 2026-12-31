"""FortiGate vpn section declarations."""

from fwmigrate.vendors.fortigate.extraction.vpn.ike import extract_ike_settings
from fwmigrate.vendors.fortigate.extraction.vpn.ipsec import extract_ipsec
from fwmigrate.vendors.fortigate.extraction.vpn.ssl_vpn import (
    extract_ssl_vpn_configuration,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system ike",
        cli_overrides=field_shapes(
            scalars=(
                "dh-keypair-cache",
                "dh-keypair-throttle",
                "dh-mode",
                "dh-multiprocess",
            ),
            integers=(
                "dh-keypair-count",
                "dh-worker-count",
                "embryonic-limit",
            ),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=10,
        handler=extract_ike_settings,
        order=(46, 0),
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-1",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=11,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-2",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=12,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-3",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=13,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-4",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=14,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-5",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=15,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-6",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=16,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-7",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=17,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-8",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=18,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-9",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=19,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-10",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=20,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-11",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=21,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-12",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=22,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-13",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=23,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-14",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=24,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-15",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=25,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-16",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=26,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-17",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=27,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-18",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=28,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-19",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=29,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-20",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=30,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-21",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=31,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-22",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=32,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-23",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=33,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-24",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=34,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-25",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=35,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-26",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=36,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-27",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=37,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-28",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=38,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-29",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=39,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-30",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=40,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-31",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=41,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="system ike dh-group-32",
        cli_overrides=field_shapes(
            scalars=(
                "keypair-cache",
                "mode",
            ),
            integers=("keypair-count",),
        ),
        destination=("vpn", "ike_settings"),
        identity=None,
        inventory_order=42,
        nested_fields=("dh_groups",),
        owner="system ike",
    )
)

register_section(
    SectionSpec(
        path="vpn ipsec phase1-interface",
        cli_overrides=field_shapes(
            scalars=(
                "add-route",
                "auth",
                "authmethod",
                "authmethod-remote",
                "authusrgrp",
                "auto-discovery-forwarder",
                "auto-discovery-receiver",
                "auto-discovery-sender",
                "comments",
                "dns-mode",
                "dpd",
                "dpd-retryinterval",
                "eap",
                "eap-identity",
                "fragmentation",
                "ike-version",
                "interface",
                "ip-version",
                "ipv4-end-ip",
                "ipv4-split-exclude",
                "ipv4-split-include",
                "ipv4-start-ip",
                "local-gw",
                "local-gw6",
                "localid",
                "localid-type",
                "mode",
                "mode-cfg",
                "nattraversal",
                "net-device",
                "network-overlay",
                "npu-offload",
                "passive-mode",
                "peerid",
                "peertype",
                "ppk",
                "rekey",
                "remote-gw",
                "remote-gw6",
                "remotegw-ddns",
                "transport",
                "type",
                "xauthtype",
            ),
            lists=(
                "certificate",
                "proposal",
            ),
            integers=(
                "distance",
                "dpd-retrycount",
                "keylife",
                "network-id",
                "priority",
            ),
            integer_lists=("dhgrp",),
        ),
        destination=("vpn", "ipsec_phase1"),
        inventory_order=128,
        handler=extract_ipsec,
        order=(129, 0),
    )
)

register_section(
    SectionSpec(
        path="vpn ipsec phase1",
        cli_overrides=field_shapes(
            scalars=(
                "add-route",
                "auth",
                "authmethod",
                "authmethod-remote",
                "authpasswd",
                "auto-discovery-forwarder",
                "auto-discovery-receiver",
                "auto-discovery-sender",
                "comments",
                "dpd",
                "dpd-retrycount",
                "dpd-retryinterval",
                "fragmentation",
                "group-authentication-secret",
                "ike-version",
                "interface",
                "ip-version",
                "local-gw",
                "local-gw6",
                "localid",
                "localid-type",
                "mode",
                "nattraversal",
                "network-overlay",
                "passive-mode",
                "peerid",
                "ppk",
                "ppk-secret",
                "psksecret",
                "psksecret-remote",
                "rekey",
                "remote-gw",
                "remote-gw6",
                "remotegw-ddns",
                "type",
            ),
            lists=(
                "certificate",
                "proposal",
            ),
            integers=(
                "client-resume-interval",
                "distance",
                "keylife",
                "network-id",
                "priority",
            ),
            integer_lists=("dhgrp",),
        ),
        destination=("vpn", "ipsec_policy_phase1"),
        inventory_order=129,
        owner="vpn ipsec phase1-interface",
    )
)

register_section(
    SectionSpec(
        path="vpn ipsec phase2-interface",
        cli_overrides=field_shapes(
            scalars=(
                "add-route",
                "auth",
                "auto-negotiate",
                "comments",
                "dst-addr-type",
                "dst-end-ip",
                "dst-end-ip6",
                "dst-name",
                "dst-name6",
                "dst-start-ip",
                "dst-start-ip6",
                "dst-subnet",
                "dst-subnet6",
                "encapsulation",
                "keepalive",
                "keylife-type",
                "pfs",
                "phase1name",
                "replay",
                "route-overlap",
                "src-addr-type",
                "src-end-ip",
                "src-end-ip6",
                "src-name",
                "src-name6",
                "src-start-ip",
                "src-start-ip6",
                "src-subnet",
                "src-subnet6",
            ),
            lists=("proposal",),
            integers=(
                "dst-port",
                "keylifekbs",
                "keylifeseconds",
                "protocol",
                "src-port",
            ),
            integer_lists=("dhgrp",),
        ),
        destination=("vpn", "ipsec_phase2"),
        inventory_order=130,
        owner="vpn ipsec phase1-interface",
    )
)

register_section(
    SectionSpec(
        path="vpn ipsec phase2",
        cli_overrides=field_shapes(
            scalars=(
                "add-route",
                "auth",
                "auto-negotiate",
                "comments",
                "dhcp-ipsec",
                "diffserv",
                "diffservcode",
                "dst-addr-type",
                "dst-end-ip",
                "dst-end-ip6",
                "dst-name",
                "dst-name6",
                "dst-start-ip",
                "dst-start-ip6",
                "dst-subnet",
                "dst-subnet6",
                "encapsulation",
                "inbound-dscp-copy",
                "initiator-ts-narrow",
                "ipv4-df",
                "keepalive",
                "keylife-type",
                "l2tp",
                "pfs",
                "phase1name",
                "replay",
                "route-overlap",
                "src-addr-type",
                "src-end-ip",
                "src-end-ip6",
                "src-name",
                "src-name6",
                "src-start-ip",
                "src-start-ip6",
                "src-subnet",
                "src-subnet6",
            ),
            lists=("proposal",),
            integers=(
                "dst-port",
                "keylifekbs",
                "keylifeseconds",
                "protocol",
                "src-port",
            ),
            integer_lists=("dhgrp",),
        ),
        destination=("vpn", "ipsec_policy_phase2"),
        inventory_order=131,
        owner="vpn ipsec phase1-interface",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl settings",
        cli_overrides=field_shapes(
            scalars=(
                "default-portal",
                "dns-server1",
                "dns-server2",
                "reqclientcert",
                "servercert",
                "ssl-max-proto-ver",
                "ssl-min-proto-ver",
                "status",
            ),
            lists=(
                "banned-cipher",
                "source-address",
                "source-address6",
                "source-interface",
                "tunnel-ip-pools",
                "tunnel-ipv6-pools",
            ),
            integers=(
                "auth-timeout",
                "idle-timeout",
                "login-attempt-limit",
                "login-block-time",
                "login-timeout",
                "port",
            ),
        ),
        destination=("vpn", "ssl_vpn_settings"),
        identity=None,
        inventory_order=149,
        handler=extract_ssl_vpn_configuration,
        order=(131, 0),
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web realm",
        cli_overrides=field_shapes(
            scalars=(
                "login-page",
                "nas-ip",
                "radius-server",
                "url-path",
                "virtual-host",
                "virtual-host-only",
                "virtual-host-server-cert",
            ),
            integers=(
                "max-concurrent-user",
                "radius-port",
            ),
        ),
        destination=("vpn", "ssl_vpn_realms"),
        identity="url_path",
        inventory_order=150,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl client",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "comment",
                "interface",
                "ipv4-subnets",
                "ipv6-subnets",
                "peer",
                "realm",
                "server",
                "source-ip",
                "status",
                "user",
            ),
            integers=(
                "class-id",
                "distance",
                "port",
                "priority",
            ),
        ),
        destination=("vpn", "ssl_vpn_clients"),
        inventory_order=151,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-bookmark",
        cli_overrides=field_shapes(
            scalars=("custom-lang",),
        ),
        destination=("vpn", "ssl_vpn_user_bookmarks"),
        identity="owner_name",
        inventory_order=152,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-bookmark bookmarks",
        cli_overrides=field_shapes(
            scalars=(
                "additional-params",
                "apptype",
                "color-depth",
                "description",
                "domain",
                "folder",
                "host",
                "keyboard-layout",
                "load-balancing-info",
                "logon-user",
                "preconnection-blob",
                "restricted-admin",
                "security",
                "send-preconnection-id",
                "sso",
                "sso-credential",
                "sso-credential-sent-once",
                "sso-username",
                "url",
                "vnc-keyboard-layout",
            ),
            integers=(
                "height",
                "port",
                "preconnection-id",
                "width",
            ),
        ),
        destination=("vpn", "ssl_vpn_user_bookmarks"),
        inventory_order=153,
        nested_fields=("bookmarks",),
        parent_fields=("owner_name",),
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-bookmark bookmarks form-data",
        cli_overrides=field_shapes(
            scalars=("value",),
        ),
        destination=("vpn", "ssl_vpn_user_bookmarks"),
        inventory_order=154,
        nested_fields=("bookmarks", "form_data"),
        parent_fields=("owner_name", "name"),
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-group-bookmark",
        cli_overrides=field_shapes(
            scalars=("custom-lang",),
        ),
        destination=("vpn", "ssl_vpn_user_group_bookmarks"),
        identity="owner_name",
        inventory_order=155,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-group-bookmark bookmarks",
        cli_overrides=field_shapes(
            scalars=(
                "additional-params",
                "apptype",
                "color-depth",
                "description",
                "domain",
                "folder",
                "host",
                "keyboard-layout",
                "load-balancing-info",
                "logon-user",
                "preconnection-blob",
                "restricted-admin",
                "security",
                "send-preconnection-id",
                "sso",
                "sso-credential",
                "sso-credential-sent-once",
                "sso-username",
                "url",
                "vnc-keyboard-layout",
            ),
            integers=(
                "height",
                "port",
                "preconnection-id",
                "width",
            ),
        ),
        destination=("vpn", "ssl_vpn_user_group_bookmarks"),
        inventory_order=156,
        nested_fields=("bookmarks",),
        parent_fields=("owner_name",),
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web user-group-bookmark bookmarks form-data",
        cli_overrides=field_shapes(
            scalars=("value",),
        ),
        destination=("vpn", "ssl_vpn_user_group_bookmarks"),
        inventory_order=157,
        nested_fields=("bookmarks", "form_data"),
        parent_fields=("owner_name", "name"),
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl settings authentication-rule",
        cli_overrides=field_shapes(
            scalars=(
                "auth",
                "cipher",
                "client-cert",
                "portal",
                "realm",
                "source-address-negate",
                "source-address6-negate",
                "user-peer",
            ),
            lists=(
                "groups",
                "source-address",
                "source-address6",
                "source-interface",
                "users",
            ),
        ),
        destination=("vpn", "ssl_vpn_settings"),
        identity="id",
        inventory_order=158,
        nested_fields=("authentication_rules",),
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web portal",
        cli_overrides=field_shapes(
            scalars=(
                "dns-server1",
                "dns-server2",
                "forticlient-download",
                "host-check",
                "ipv6-split-tunneling",
                "ipv6-tunnel-mode",
                "limit-user-logins",
                "split-tunneling",
                "tunnel-mode",
                "web-mode",
            ),
            lists=(
                "host-check-policy",
                "ip-pools",
                "ipv6-pools",
                "ipv6-split-tunneling-routing-address",
                "split-tunneling-routing-address",
            ),
        ),
        destination=("vpn", "ssl_vpn_portals"),
        inventory_order=159,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web host-check-software",
        cli_overrides=field_shapes(
            scalars=(
                "guid",
                "os-type",
                "type",
                "version",
            ),
        ),
        destination=("vpn", "ssl_vpn_host_check_software"),
        inventory_order=160,
        owner="vpn ssl settings",
    )
)

register_section(
    SectionSpec(
        path="vpn ssl web host-check-software check-item-list",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "target",
                "type",
                "version",
            ),
            lists=("md5s",),
        ),
        destination=("vpn", "ssl_vpn_host_check_software"),
        identity="id",
        inventory_order=161,
        nested_fields=("check_items",),
        parent_fields=("name",),
        owner="vpn ssl settings",
    )
)
