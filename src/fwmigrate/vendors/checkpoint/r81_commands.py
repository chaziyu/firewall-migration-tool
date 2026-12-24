"""Authoritative Check Point R81 Management API collection command registry.

Live collection must use only command names listed here. Historical/synthetic
aliases are parser compatibility only and must never be emitted by the live
collector.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple


@dataclass(frozen=True)
class R81CommandSpec:
    command: str
    expected_response_shape: str = "objects"
    scope_type: str = "DOMAIN"
    pagination_required: bool = True
    required: bool = False
    details_level_full: bool = False
    page_limit: int = 500
    max_page_limit: int = 500
    use_object_dictionary: bool = False
    minimum_api_version: str | None = None
    maximum_api_version: str | None = None
    object_dictionary_min_api_version: str | None = None
    supported_selectors: Tuple[str, ...] = ()


R81_COMMAND_REGISTRY: Dict[str, R81CommandSpec] = {
    # Management/domain and gateway inventory.
    "show-domains": R81CommandSpec("show-domains", scope_type="GLOBAL", required=False),
    "show-gateways-and-servers": R81CommandSpec("show-gateways-and-servers", required=True, details_level_full=True),
    "show-simple-gateways": R81CommandSpec("show-simple-gateways", details_level_full=True),
    "show-simple-clusters": R81CommandSpec("show-simple-clusters", details_level_full=True),
    "show-global-properties": R81CommandSpec("show-global-properties", scope_type="GLOBAL"),
    # Network/address objects.
    "show-hosts": R81CommandSpec("show-hosts", details_level_full=True),
    "show-networks": R81CommandSpec("show-networks", details_level_full=True),
    "show-address-ranges": R81CommandSpec("show-address-ranges", details_level_full=True),
    "show-wildcards": R81CommandSpec("show-wildcards", details_level_full=True),
    "show-multicast-address-ranges": R81CommandSpec("show-multicast-address-ranges", details_level_full=True),
    "show-users": R81CommandSpec("show-users", details_level_full=True),
    "show-user-groups": R81CommandSpec("show-user-groups", details_level_full=True),
    "show-permission-profiles": R81CommandSpec("show-permission-profiles", details_level_full=True),
    "show-administrators": R81CommandSpec("show-administrators", details_level_full=True),
    "show-dynamic-objects": R81CommandSpec("show-dynamic-objects", details_level_full=True),
    "show-dns-domains": R81CommandSpec("show-dns-domains", details_level_full=True),
    "show-network-feeds": R81CommandSpec("show-network-feeds"),
    "show-checkpoint-hosts": R81CommandSpec("show-checkpoint-hosts"),
    "show-interoperable-devices": R81CommandSpec("show-interoperable-devices", details_level_full=True),
    "show-updatable-objects": R81CommandSpec("show-updatable-objects", details_level_full=True),
    "show-data-center-objects": R81CommandSpec("show-data-center-objects"),
    "show-groups": R81CommandSpec("show-groups", details_level_full=True),
    "show-groups-with-exclusion": R81CommandSpec("show-groups-with-exclusion", details_level_full=True),
    "show-security-zones": R81CommandSpec("show-security-zones", details_level_full=True),
    # Services.
    "show-services-tcp": R81CommandSpec("show-services-tcp", details_level_full=True),
    "show-services-udp": R81CommandSpec("show-services-udp", details_level_full=True),
    "show-services-sctp": R81CommandSpec("show-services-sctp", details_level_full=True),
    "show-services-icmp": R81CommandSpec("show-services-icmp", details_level_full=True),
    "show-services-icmp6": R81CommandSpec("show-services-icmp6", details_level_full=True),
    "show-services-other": R81CommandSpec("show-services-other", details_level_full=True),
    "show-service-groups": R81CommandSpec("show-service-groups", details_level_full=True),
    "show-services-citrix-tcp": R81CommandSpec("show-services-citrix-tcp", details_level_full=True),
    "show-services-dce-rpc": R81CommandSpec("show-services-dce-rpc", details_level_full=True),
    "show-services-rpc": R81CommandSpec("show-services-rpc", details_level_full=True),
    "show-services-gtp": R81CommandSpec("show-services-gtp", details_level_full=True),
    "show-services-compound-tcp": R81CommandSpec("show-services-compound-tcp", details_level_full=True),
    # Time and policy metadata.
    "show-times": R81CommandSpec("show-times", details_level_full=True),
    "show-time-groups": R81CommandSpec("show-time-groups", details_level_full=True),
    "show-packages": R81CommandSpec("show-packages", required=True, details_level_full=True),
    "show-access-layers": R81CommandSpec("show-access-layers", details_level_full=True),
    "show-global-assignments": R81CommandSpec("show-global-assignments", scope_type="GLOBAL"),
    # Application/identity inventory currently collected by the R81 path.
    "show-access-roles": R81CommandSpec("show-access-roles", details_level_full=True),
    "show-application-sites": R81CommandSpec("show-application-sites", details_level_full=True),
    "show-application-site-groups": R81CommandSpec("show-application-site-groups", details_level_full=True),
    "show-application-site-categories": R81CommandSpec("show-application-site-categories", details_level_full=True),
    "show-identity-sources": R81CommandSpec("show-identity-sources"),
    # VPN / AAA / certificates.
    "show-vpn-communities-meshed": R81CommandSpec("show-vpn-communities-meshed", details_level_full=True),
    "show-vpn-communities-star": R81CommandSpec("show-vpn-communities-star", details_level_full=True),
    "show-vpn-communities-remote-access": R81CommandSpec("show-vpn-communities-remote-access", details_level_full=True),
    "show-ldap-accounts": R81CommandSpec("show-ldap-accounts"),
    "show-radius-servers": R81CommandSpec("show-radius-servers"),
    "show-tacacs-servers": R81CommandSpec("show-tacacs-servers"),
    "show-saml-identity-providers": R81CommandSpec("show-saml-identity-providers"),
    "show-authentication-methods": R81CommandSpec("show-authentication-methods"),
    "show-server-certificates": R81CommandSpec("show-server-certificates"),
    # Threat Prevention / rulebases.
    "show-threat-profiles": R81CommandSpec("show-threat-profiles", details_level_full=True),
    "show-access-rulebase": R81CommandSpec(
        "show-access-rulebase", expected_response_shape="rulebase", scope_type="ACCESS_LAYER", required=True,
        details_level_full=True, use_object_dictionary=True, object_dictionary_min_api_version="1.8"
    ),
    "show-nat-rulebase": R81CommandSpec(
        "show-nat-rulebase", expected_response_shape="rulebase", scope_type="PACKAGE", required=True,
        details_level_full=True, use_object_dictionary=True, object_dictionary_min_api_version="1.8"
    ),
    "show-threat-layers": R81CommandSpec("show-threat-layers", expected_response_shape="threat-layers", details_level_full=True),
    "show-threat-rulebase": R81CommandSpec(
        "show-threat-rulebase", expected_response_shape="rulebase", scope_type="THREAT_LAYER", details_level_full=True,
        use_object_dictionary=True, object_dictionary_min_api_version="1.8"
    ),
    "show-threat-rule-exception-rulebase": R81CommandSpec(
        "show-threat-rule-exception-rulebase", expected_response_shape="rulebase", scope_type="THREAT_EXCEPTION", details_level_full=True,
    ),
    # Official R81 HTTPS Inspection rulebase command.
    "show-https-rulebase": R81CommandSpec(
        "show-https-rulebase", expected_response_shape="rulebase", scope_type="DOMAIN", details_level_full=True,
        use_object_dictionary=True, object_dictionary_min_api_version="1.8"
    ),
}


# Compatibility aliases accepted only while reading old bundles/fixtures.
# They are intentionally absent from R81_COMMAND_REGISTRY.
LEGACY_COMMAND_ALIASES: Mapping[str, str] = {
    "show-https-inspection-rulebase": "show-https-rulebase",
    "show-https-inspection-policy": "show-https-rulebase",
    "show-threat-prevention-profiles": "show-threat-profiles",
    "show-wildcard-objects": "show-wildcards",
}


def canonical_r81_command(command: str) -> str:
    """Return the canonical live R81 command for a normalized command name."""
    return LEGACY_COMMAND_ALIASES.get(command, command)


def parse_api_version(version: Optional[str]) -> Tuple[int, ...]:
    """Parse a Check Point Management API version string (e.g. '1.9.1') into an integer tuple."""
    if not version:
        return ()
    match = re.search(r"\d+(?:\.\d+)*", str(version))
    if not match:
        return ()
    return tuple(int(piece) for piece in match.group(0).split("."))


def compare_api_versions(left: Optional[str], right: Optional[str]) -> int:
    """Compare two API version strings. Returns -1, 0, or 1."""
    a, b = parse_api_version(left), parse_api_version(right)
    if not a and not b:
        return 0
    width = max(len(a), len(b))
    pa = a + (0,) * (width - len(a))
    pb = b + (0,) * (width - len(b))
    return -1 if pa < pb else (1 if pa > pb else 0)


_API_VERSION_TO_RELEASE: Tuple[Tuple[str, str], ...] = (
    ("2.0", "R82"),
    ("1.9", "R81.20"),
    ("1.8.1", "R81.10"),
    ("1.8", "R81"),
    ("1.7", "R80.40"),
    ("1.6", "R80.30"),
    ("1.5", "R80.20"),
    ("1.1", "R80.10"),
)


def infer_release_from_api_version(api_version: Optional[str]) -> Optional[str]:
    """Map a negotiated Check Point Management API version to its release family."""
    parsed = parse_api_version(api_version)
    if not parsed:
        return None
    for min_ver, release in _API_VERSION_TO_RELEASE:
        if compare_api_versions(api_version, min_ver) >= 0:
            return release
    return None


def is_command_supported_for_version(spec: R81CommandSpec, api_version: Optional[str]) -> bool:
    """Return whether a command spec is supported for the negotiated API version."""
    if not api_version:
        return True
    if spec.minimum_api_version and compare_api_versions(api_version, spec.minimum_api_version) < 0:
        return False
    if spec.maximum_api_version and compare_api_versions(api_version, spec.maximum_api_version) > 0:
        return False
    return True


def validate_command_spec(spec: R81CommandSpec) -> List[str]:
    """Validate a command spec against documented Check Point Management API constraints."""
    issues: List[str] = []
    if not spec.command.startswith("show-"):
        issues.append(f"{spec.command}: live collection command must be read-only (show-*)")
    if spec.page_limit < 1 or spec.page_limit > spec.max_page_limit:
        issues.append(f"{spec.command}: page_limit {spec.page_limit} outside 1..{spec.max_page_limit}")
    if spec.scope_type not in {"GLOBAL", "DOMAIN", "PACKAGE", "ACCESS_LAYER", "THREAT_LAYER", "THREAT_EXCEPTION"}:
        issues.append(f"{spec.command}: unknown scope_type {spec.scope_type}")
    return issues
