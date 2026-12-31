"""FortiGate firewall section declarations."""

from fwmigrate.vendors.fortigate.extraction.firewall.dos_policy import (
    extract_dos_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.local_in import (
    extract_local_in_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.proxy import extract_proxy_policies
from fwmigrate.vendors.fortigate.model.firewall.multicast import FGMulticastPolicy
from fwmigrate.vendors.fortigate.model.firewall.policy import (
    FGFirewallPolicy,
    FGSecurityPolicy,
)
from fwmigrate.vendors.fortigate.model.firewall.session_helper import FGSessionHelper

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system session-helper",
        cli_fields=("port", "protocol", "name"),
        cli_overrides=field_shapes(integers=("id",)),
        destination=("firewall", "session_helpers"),
        identity="id",
        inventory_order=50,
        model=FGSessionHelper,
        order=(21, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall policy",
        cli_fields=(
            "action",
            "application-list",
            "auto-asic-offload",
            "av-profile",
            "casb-profile",
            "comments",
            "dlp-profile",
            "dnsfilter-profile",
            "dstaddr",
            "dstaddr-negate",
            "dstaddr6",
            "dstaddr6-negate",
            "dstintf",
            "emailfilter-profile",
            "file-filter-profile",
            "fixedport",
            "fsso",
            "fsso-agent-for-ntlm",
            "fsso-groups",
            "global-label",
            "groups",
            "icap-profile",
            "inspection-mode",
            "internet-service",
            "internet-service-custom",
            "internet-service-group",
            "internet-service-name",
            "internet-service-src",
            "internet-service-src-custom",
            "internet-service-src-group",
            "internet-service-src-name",
            "ippool",
            "ips-sensor",
            "label",
            "logtraffic",
            "match-vip",
            "match-vip-only",
            "name",
            "nat",
            "nat46",
            "nat64",
            "natinbound",
            "natip",
            "natoutbound",
            "np-acceleration",
            "per-ip-shaper",
            "poolname",
            "poolname6",
            "port-preserve",
            "profile-group",
            "profile-protocol-options",
            "profile-type",
            "scan-botnet-connections",
            "schedule",
            "service",
            "service-negate",
            "session-ttl",
            "spamfilter-profile",
            "srcaddr",
            "srcaddr-negate",
            "srcaddr6",
            "srcaddr6-negate",
            "srcintf",
            "ssl-ssh-profile",
            "status",
            "timeout-send-rst",
            "traffic-shaper",
            "traffic-shaper-reverse",
            "users",
            "utm-status",
            "virtual-patch-profile",
            "vpntunnel",
            "waf-profile",
            "webfilter-profile",
            "ztna-ems-tag",
            "ztna-status",
        ),
        cli_overrides=field_shapes(
            lists=(
                "internet-service-custom-group",
                "internet-service-src-custom-group",
                "internet-service6-custom",
                "internet-service6-custom-group",
                "internet-service6-group",
                "internet-service6-name",
                "internet-service6-src-custom",
                "internet-service6-src-custom-group",
                "internet-service6-src-group",
                "internet-service6-src-name",
            ),
        ),
        destination=("firewall", "firewall_policies"),
        identity="policy_id",
        inventory_order=91,
        model=FGFirewallPolicy,
        merge_repeated=True,
        review_keys=(
            "dlp-profile",
            "match-vip",
            "match-vip-only",
            "traffic-shaper",
            "traffic-shaper-reverse",
            "ztna-status",
            "timeout-send-rst",
            "auto-asic-offload",
            "np-acceleration",
            "session-ttl",
            "ztna-ems-tag",
        ),
        order=(9, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall DoS-policy",
        cli_overrides=field_shapes(
            scalars=("status",),
            lists=(
                "dstaddr",
                "interface",
                "service",
                "srcaddr",
            ),
            integers=("policyid",),
        ),
        destination=("firewall", "dos_policies"),
        identity="policy_id",
        inventory_order=96,
        handler=extract_dos_policies,
        order=(11, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall DoS-policy anomaly",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "log-packet",
                "status",
            ),
            integers=("threshold",),
        ),
        destination=("firewall", "dos_policies"),
        inventory_order=97,
        nested_fields=("anomalies",),
        parent_fields=("policy_id",),
        owner="firewall DoS-policy",
    )
)

register_section(
    SectionSpec(
        path="firewall security-policy",
        cli_fields=("app-category", "action"),
        destination=("firewall", "security_policies"),
        identity="policy_id",
        inventory_order=105,
        model=FGSecurityPolicy,
        order=(13, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall multicast-policy",
        cli_fields=("dstaddr", "dstintf", "srcaddr", "srcintf", "action", "uuid"),
        destination=("firewall", "multicast_policies"),
        identity="policy_id",
        inventory_order=223,
        model=FGMulticastPolicy,
        merge_repeated=True,
        order=(15, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall proxy-policy",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "application-list",
                "av-profile",
                "cifs-profile",
                "comments",
                "decryption-traffic-mirror",
                "disclaimer",
                "dlp-profile",
                "dstaddr-negate",
                "emailfilter-profile",
                "file-filter-profile",
                "http-tunnel-auth",
                "icap-profile",
                "internet-service",
                "ips-sensor",
                "logtraffic",
                "logtraffic-start",
                "name",
                "profile-group",
                "profile-protocol-options",
                "profile-type",
                "proxy",
                "redirect-url",
                "replacemsg-override-group",
                "schedule",
                "service-negate",
                "srcaddr-negate",
                "ssh-filter-profile",
                "ssl-ssh-profile",
                "status",
                "transparent",
                "utm-status",
                "uuid",
                "waf-profile",
                "webcache",
                "webcache-https",
                "webfilter-profile",
            ),
            lists=(
                "access-proxy",
                "access-proxy6",
                "dstaddr",
                "dstaddr6",
                "dstintf",
                "groups",
                "internet-service-custom",
                "internet-service-group",
                "internet-service-name",
                "poolname",
                "service",
                "srcaddr",
                "srcaddr6",
                "srcintf",
                "users",
            ),
        ),
        destination=("firewall", "proxy_policies"),
        identity="policy_id",
        inventory_order=230,
        handler=extract_proxy_policies,
        order=(71, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall local-in-policy",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comments",
                "dstaddr-negate",
                "schedule",
                "service-negate",
                "srcaddr-negate",
                "status",
                "uuid",
                "virtual-patch",
            ),
            lists=(
                "dstaddr",
                "intf",
                "service",
                "srcaddr",
            ),
        ),
        destination=("firewall", "local_in_policies"),
        identity="policy_id",
        inventory_order=371,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_local_in_policies,
        order=(120, 0),
        invocations=(
            ("firewall local-in-policy", "ipv4"),
            ("firewall local-in-policy6", "ipv6"),
        ),
    )
)

register_section(
    SectionSpec(
        path="firewall local-in-policy6",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comments",
                "dstaddr-negate",
                "schedule",
                "service-negate",
                "srcaddr-negate",
                "status",
                "uuid",
                "virtual-patch",
            ),
            lists=(
                "dstaddr",
                "intf",
                "service",
                "srcaddr",
            ),
        ),
        destination=("firewall", "local_in_policies"),
        identity="policy_id",
        inventory_order=372,
        filter_field="address_family",
        filter_value="ipv6",
        owner="firewall local-in-policy",
    )
)
