"""PAN-OS 11.1 explicit Target Capability Registry (standalone VSYS)."""

from __future__ import annotations

from dataclasses import dataclass
import re

UNVERIFIED_CAPABILITY = "UNVERIFIED_CAPABILITY"


@dataclass(frozen=True, slots=True)
class PANObjectCapability:
    object_type: str
    section: str
    namespace: str
    max_name_length: int
    allowed_pattern: str
    reserved_names: frozenset[str]
    built_in_names: frozenset[str]
    verification_status: str = "VERIFIED_11_1"
    notes: str = ""


_BASE_RESERVED = frozenset({"any", "none", "all", "application-default"})

PANOS_11_1_CAPABILITIES: dict[str, PANObjectCapability] = {
    "address": PANObjectCapability(
        object_type="address",
        section="address",
        namespace="address",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="PAN-OS 11.1 address object max 63 chars; supports ip-netmask, ip-range, fqdn.",
    ),
    "address_group": PANObjectCapability(
        object_type="address_group",
        section="address-group",
        namespace="address",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "service": PANObjectCapability(
        object_type="service",
        section="service",
        namespace="service",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED | frozenset({"service-http", "service-https"}),
        built_in_names=frozenset({"service-http", "service-https", "application-default", "any"}),
        notes="PAN-OS 11.1 service object holds single protocol (tcp or udp) with port/source-port.",
    ),
    "service_group": PANObjectCapability(
        object_type="service_group",
        section="service-group",
        namespace="service",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "schedule": PANObjectCapability(
        object_type="schedule",
        section="schedule",
        namespace="schedule",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="PAN-OS 11.1 schedule name max 31 chars.",
    ),
    "zone": PANObjectCapability(
        object_type="zone",
        section="zone",
        namespace="zone",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="PAN-OS 11.1 zone name max 31 chars.",
    ),
    "interface": PANObjectCapability(
        object_type="interface",
        section="interface",
        namespace="interface",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_./-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "virtual_router": PANObjectCapability(
        object_type="virtual_router",
        section="virtual-router",
        namespace="virtual_router",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset({"default"}),
    ),
    "static_route": PANObjectCapability(
        object_type="static_route",
        section="static-route",
        namespace="static_route",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "security_rule": PANObjectCapability(
        object_type="security_rule",
        section="security-rule",
        namespace="security_rule",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="PAN-OS 11.1 security rule name max 63 chars.",
    ),
    "nat_rule": PANObjectCapability(
        object_type="nat_rule",
        section="nat-rule",
        namespace="nat_rule",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.:/@ -]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="PAN-OS 11.1 NAT rule name max 63 chars.",
    ),
    "ike_crypto": PANObjectCapability(
        object_type="ike_crypto",
        section="ike-crypto-profile",
        namespace="ike_crypto",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "ipsec_crypto": PANObjectCapability(
        object_type="ipsec_crypto",
        section="ipsec-crypto-profile",
        namespace="ipsec_crypto",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "ike_gateway": PANObjectCapability(
        object_type="ike_gateway",
        section="ike-gateway",
        namespace="ike_gateway",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "ipsec_tunnel": PANObjectCapability(
        object_type="ipsec_tunnel",
        section="ipsec-tunnel",
        namespace="ipsec_tunnel",
        max_name_length=63,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
}

# Verified PAN-OS 11.1 application mappings for non-TCP/UDP ASA protocols (no guessing!)
PANOS_VERIFIED_PROTOCOL_APPLICATIONS: dict[int, str] = {
    1: "icmp",
    47: "gre",
    50: "ipsec-esp",
    51: "ipsec-ah",
    58: "ipv6-icmp",
    89: "ospf",
}

PANOS_IKE_ENCRYPTION = {
    "des": "des",
    "3des": "3des",
    "aes": "aes-128-cbc",
    "aes-128": "aes-128-cbc",
    "aes128": "aes-128-cbc",
    "aes-192": "aes-192-cbc",
    "aes192": "aes-192-cbc",
    "aes-256": "aes-256-cbc",
    "aes256": "aes-256-cbc",
}

PANOS_IKE_HASH = {
    "md5": "md5",
    "sha": "sha1",
    "sha-1": "sha1",
    "sha1": "sha1",
    "sha-256": "sha256",
    "sha256": "sha256",
    "sha-384": "sha384",
    "sha384": "sha384",
    "sha-512": "sha512",
    "sha512": "sha512",
}

PANOS_DH_GROUPS = {
    "1": "group1",
    "2": "group2",
    "5": "group5",
    "14": "group14",
    "19": "group19",
    "20": "group20",
    "group1": "group1",
    "group2": "group2",
    "group5": "group5",
    "group14": "group14",
    "group19": "group19",
    "group20": "group20",
}

PANOS_IPSEC_ENCRYPTION = {
    "esp-des": "des",
    "esp-3des": "3des",
    "esp-aes": "aes-128-cbc",
    "esp-aes-128": "aes-128-cbc",
    "esp-aes-192": "aes-192-cbc",
    "esp-aes-256": "aes-256-cbc",
    "esp-aes-gcm": "aes-128-gcm",
    "esp-aes-gcm-256": "aes-256-gcm",
    "esp-null": "null",
}

PANOS_IPSEC_AUTH = {
    "esp-md5-hmac": "md5",
    "esp-sha-hmac": "sha1",
    "esp-sha256-hmac": "sha256",
    "esp-sha384-hmac": "sha384",
    "esp-sha512-hmac": "sha512",
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha384": "sha384",
    "sha-384": "sha384",
    "sha512": "sha512",
    "sha-512": "sha512",
    "null": "null",
}

UNVERIFIED_PANOS_CAPABILITIES = {
    "sctp_service_object_set_syntax": UNVERIFIED_CAPABILITY,
}


def get_capability(object_type: str) -> PANObjectCapability:
    if object_type not in PANOS_11_1_CAPABILITIES:
        raise KeyError(f"Unsupported PAN-OS 11.1 capability: {object_type}")
    return PANOS_11_1_CAPABILITIES[object_type]


def validate_name_against_capability(object_type: str, name: str) -> tuple[bool, str | None]:
    cap = get_capability(object_type)
    if not name:
        return False, "Name cannot be empty"
    if len(name) > cap.max_name_length:
        return False, f"Name exceeds PAN-OS 11.1 max length {cap.max_name_length} for {object_type}"
    if name in cap.reserved_names:
        return False, f"Name '{name}' is reserved in PAN-OS 11.1 {object_type}"
    if not re.fullmatch(cap.allowed_pattern, name):
        return False, f"Name '{name}' contains unsupported characters for PAN-OS 11.1 {object_type}"
    return True, None
