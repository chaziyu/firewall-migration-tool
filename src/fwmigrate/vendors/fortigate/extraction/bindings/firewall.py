"""Explicit extraction ownership for the firewall domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.firewall.dos_policy import (
    extract_dos_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.local_in import (
    extract_local_in_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.multicast import (
    extract_multicast_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.policy import (
    extract_firewall_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.proxy import extract_proxy_policies
from fwmigrate.vendors.fortigate.extraction.firewall.security_policy import (
    extract_security_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.session_helper import (
    extract_session_helpers,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="firewall.firewall_policies",
        order=9,
        domain="firewall",
        handler=extract_firewall_policies,
        projections=(
            TypedSourceSpec(
                "firewall policy", ("firewall", "firewall_policies"), object_field="policy_id", inventory_order=91
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="firewall.dos_policies",
        order=11,
        domain="firewall",
        handler=extract_dos_policies,
        projections=(
            TypedSourceSpec(
                "firewall DoS-policy", ("firewall", "dos_policies"), object_field="policy_id", inventory_order=96
            ),
            TypedSourceSpec(
                "firewall DoS-policy anomaly",
                ("firewall", "dos_policies"),
                nested_fields=("anomalies",),
                parent_fields=("policy_id",),
                inventory_order=97,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="firewall.security_policies",
        order=13,
        domain="firewall",
        handler=extract_security_policies,
        projections=(
            TypedSourceSpec(
                "firewall security-policy",
                ("firewall", "security_policies"),
                object_field="policy_id",
                inventory_order=105,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="firewall.multicast_policies",
        order=15,
        domain="firewall",
        handler=extract_multicast_policies,
        projections=(
            TypedSourceSpec(
                "firewall multicast-policy",
                ("firewall", "multicast_policies"),
                object_field="policy_id",
                inventory_order=223,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="firewall.session_helpers",
        order=21,
        domain="firewall",
        handler=extract_session_helpers,
        projections=(
            TypedSourceSpec(
                "system session-helper", ("firewall", "session_helpers"), object_field="id", inventory_order=50
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="firewall.proxy_policies",
        order=71,
        domain="firewall",
        handler=extract_proxy_policies,
        projections=(
            TypedSourceSpec(
                "firewall proxy-policy", ("firewall", "proxy_policies"), object_field="policy_id", inventory_order=230
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="firewall.local_in_policies",
        order=120,
        domain="firewall",
        handler=extract_local_in_policies,
        projections=(
            TypedSourceSpec(
                "firewall local-in-policy",
                ("firewall", "local_in_policies"),
                object_field="policy_id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=371,
            ),
            TypedSourceSpec(
                "firewall local-in-policy6",
                ("firewall", "local_in_policies"),
                object_field="policy_id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=372,
            ),
        ),
        invocations=(("firewall local-in-policy", "ipv4"), ("firewall local-in-policy6", "ipv6")),
        extended=True,
    ),
)
