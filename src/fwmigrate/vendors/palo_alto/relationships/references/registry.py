"""Declarative registry of PAN-OS domain reference collectors."""

from __future__ import annotations

from collections.abc import Callable

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .domains import (
    firewall,
    identity,
    nat,
    network,
    objects,
    routing,
    security,
    vpn,
)
from .index import ReferenceIndex, build_reference_index
from .models import PANReferenceFieldSpec, PANReferenceResolution, PANShadowedObject
from .resolver import detect_shadowing

DomainCollector = Callable[[PANOSConfig, ReferenceIndex, list[PANReferenceResolution]], None]

DOMAIN_COLLECTORS: tuple[tuple[str, DomainCollector], ...] = (
    ("objects", objects.collect_object_references),
    ("firewall", firewall.collect_firewall_references),
    ("nat", nat.collect_nat_references),
    ("network", network.collect_network_references),
    ("security", security.collect_security_references),
    ("identity", identity.collect_identity_references),
    ("vpn", vpn.collect_vpn_references),
    ("routing", routing.collect_routing_references),
)

REFERENCE_FIELD_SPECS: tuple[PANReferenceFieldSpec, ...] = (
    PANReferenceFieldSpec("address-group", "static_members", ("address", "address-group")),
    PANReferenceFieldSpec("address-group", "tags", ("tag",)),
    PANReferenceFieldSpec("address", "tags", ("tag",)),
    PANReferenceFieldSpec("service", "tags", ("tag",)),
    PANReferenceFieldSpec("service-group", "members", ("service", "service-group")),
    PANReferenceFieldSpec("service-group", "tags", ("tag",)),
    PANReferenceFieldSpec("application-group", "members", ("application-group", "application")),
    PANReferenceFieldSpec("policy", "from_zones", ("zone",)),
    PANReferenceFieldSpec("policy", "to_zones", ("zone",)),
    PANReferenceFieldSpec("policy", "source", ("address", "address-group", "region", "external-list")),
    PANReferenceFieldSpec("policy", "destination", ("address", "address-group", "region", "external-list")),
    PANReferenceFieldSpec("policy", "service", ("service", "service-group")),
    PANReferenceFieldSpec("policy", "schedule", ("schedule",), many=False),
    PANReferenceFieldSpec("policy", "tags", ("tag",)),
    PANReferenceFieldSpec("policy", "log_setting", ("log-setting",), many=False, source_only_if_absent=True),
    PANReferenceFieldSpec("nat", "from_zones", ("zone",)),
    PANReferenceFieldSpec("nat", "to_zones", ("zone",)),
    PANReferenceFieldSpec("nat", "source", ("address", "address-group")),
    PANReferenceFieldSpec("nat", "destination", ("address", "address-group")),
    PANReferenceFieldSpec("nat", "service", ("service", "service-group"), many=False),
    PANReferenceFieldSpec("nat", "tags", ("tag",)),
    PANReferenceFieldSpec("nat", "to_interface", ("interface",), many=False),
    PANReferenceFieldSpec("zone", "members", ("interface",)),
    PANReferenceFieldSpec("zone", "zone_protection_profile", ("zone-protection-profile",), many=False),
    PANReferenceFieldSpec("zone", "log_setting", ("log-setting",), many=False, source_only_if_absent=True),
    PANReferenceFieldSpec("ipsec-tunnel", "tunnel_interface", ("interface",), many=False),
    PANReferenceFieldSpec("ipsec-tunnel", "ike_gateways", ("ike-gateway",)),
    PANReferenceFieldSpec("ipsec-tunnel", "ipsec_crypto_profile", ("ipsec-crypto-profile",), many=False),
    PANReferenceFieldSpec("ike-gateway", "local_interface", ("interface",), many=False),
    PANReferenceFieldSpec("virtual-router", "interfaces", ("interface",)),
    PANReferenceFieldSpec("static-route", "interface", ("interface",), many=False),
    PANReferenceFieldSpec("static-route", "bfd_profile", ("bfd-profile",), many=False, source_only_if_absent=True),
    PANReferenceFieldSpec("local-user-group", "members", ("local-user",)),
    PANReferenceFieldSpec("administrator", "custom_admin_role", ("admin-role",), many=False),
    PANReferenceFieldSpec("administrator", "authentication_profile", ("authentication-profile",), many=False, source_only_if_absent=True),
)


def resolve_references(
    config: PANOSConfig,
    index: ReferenceIndex | None = None,
) -> tuple[tuple[PANReferenceResolution, ...], tuple[PANShadowedObject, ...]]:
    """Resolve all declared domain references once using the unified resolver."""
    resolved_index = index if index is not None else build_reference_index(config)
    result: list[PANReferenceResolution] = []
    for _domain, collector in DOMAIN_COLLECTORS:
        collector(config, resolved_index, result)
    return tuple(result), detect_shadowing(resolved_index)


__all__ = ["DOMAIN_COLLECTORS", "REFERENCE_FIELD_SPECS", "DomainCollector", "resolve_references"]
