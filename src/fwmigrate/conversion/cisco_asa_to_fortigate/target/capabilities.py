"""FortiOS 7.4.6 explicit Target Capability Registry (no implicit guessing)."""

from __future__ import annotations

from dataclasses import dataclass
import re

UNVERIFIED_CAPABILITY = "UNVERIFIED_CAPABILITY"


@dataclass(frozen=True, slots=True)
class ObjectCapability:
    object_type: str
    section: str
    namespace: str
    max_name_length: int
    allowed_pattern: str
    reserved_names: frozenset[str]
    built_in_names: frozenset[str]
    verification_status: str = "VERIFIED_7_4_6"
    notes: str = ""


_BASE_RESERVED = frozenset({"none", "any", "all", "ALL", "auto", "default"})

FORTIOS_7_4_6_CAPABILITIES: dict[str, ObjectCapability] = {
    "address": ObjectCapability(
        object_type="address",
        section="firewall address",
        namespace="firewall_address",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"all", "none"}),
        built_in_names=frozenset({"all", "none"}),
        notes="FortiOS 7.4.6 firewall.address name max 79 chars; supports ipmask, iprange, fqdn.",
    ),
    "address6": ObjectCapability(
        object_type="address6",
        section="firewall address6",
        namespace="firewall_address6",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"all", "none"}),
        built_in_names=frozenset({"all", "none"}),
        notes="FortiOS 7.4.6 firewall.address6 name max 79 chars; supports ipprefix, iprange, fqdn.",
    ),
    "addrgrp": ObjectCapability(
        object_type="addrgrp",
        section="firewall addrgrp",
        namespace="firewall_address",  # shares firewall address namespace in policies
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"all", "none"}),
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 firewall.addrgrp name max 79 chars; shares policy address namespace.",
    ),
    "addrgrp6": ObjectCapability(
        object_type="addrgrp6",
        section="firewall addrgrp6",
        namespace="firewall_address6",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"all", "none"}),
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 firewall.addrgrp6 name max 79 chars.",
    ),
    "service": ObjectCapability(
        object_type="service",
        section="firewall service custom",
        namespace="firewall_service",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP", "ALL_ICMP6", "PING"}),
        built_in_names=frozenset({"ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP", "ALL_ICMP6", "PING", "HTTP", "HTTPS", "SSH", "DNS", "SMTP", "FTP", "NTP", "SYSLOG", "SNMP", "LDAP", "LDAPS", "RDP"}),
        notes="FortiOS 7.4.6 firewall.service.custom name max 79 chars; tcp-portrange / udp-portrange supports dst:src.",
    ),
    "service_group": ObjectCapability(
        object_type="service_group",
        section="firewall service group",
        namespace="firewall_service",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"ALL"}),
        built_in_names=frozenset(),
    ),
    "schedule_onetime": ObjectCapability(
        object_type="schedule_onetime",
        section="firewall schedule onetime",
        namespace="firewall_schedule",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"always"}),
        built_in_names=frozenset({"always"}),
        notes="FortiOS 7.4.6 schedule name max 31 chars.",
    ),
    "schedule_recurring": ObjectCapability(
        object_type="schedule_recurring",
        section="firewall schedule recurring",
        namespace="firewall_schedule",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"always"}),
        built_in_names=frozenset({"always"}),
    ),
    "schedule_group": ObjectCapability(
        object_type="schedule_group",
        section="firewall schedule group",
        namespace="firewall_schedule",
        max_name_length=31,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"always"}),
        built_in_names=frozenset(),
    ),
    "interface": ObjectCapability(
        object_type="interface",
        section="system interface",
        namespace="system_interface",
        max_name_length=15,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"any", "mgmt", "ha", "ssl.root"}),
        built_in_names=frozenset({"any"}),
        notes="FortiOS 7.4.6 interface name max 15 chars.",
    ),
    "zone": ObjectCapability(
        object_type="zone",
        section="system zone",
        namespace="system_interface",
        max_name_length=35,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"any"}),
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 system.zone name max 35 chars; shares policy interface namespace.",
    ),
    "static_route": ObjectCapability(
        object_type="static_route",
        section="router static",
        namespace="router_static",
        max_name_length=15,
        allowed_pattern=r"^[0-9]+$",
        reserved_names=frozenset(),
        built_in_names=frozenset(),
    ),
    "policy": ObjectCapability(
        object_type="policy",
        section="firewall policy",
        namespace="firewall_policy",
        max_name_length=35,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=frozenset(),
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 firewall.policy name field max 35 chars; edit ID is integer.",
    ),
    "vip": ObjectCapability(
        object_type="vip",
        section="firewall vip",
        namespace="firewall_address",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "ippool": ObjectCapability(
        object_type="ippool",
        section="firewall ippool",
        namespace="firewall_ippool",
        max_name_length=79,
        allowed_pattern=r"^[A-Za-z0-9_.:/@+-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
    ),
    "central_snat": ObjectCapability(
        object_type="central_snat",
        section="firewall central-snat-map",
        namespace="firewall_central_snat",
        max_name_length=15,
        allowed_pattern=r"^[0-9]+$",
        reserved_names=frozenset(),
        built_in_names=frozenset(),
    ),
    "phase1_interface": ObjectCapability(
        object_type="phase1_interface",
        section="vpn ipsec phase1-interface",
        namespace="system_interface",
        max_name_length=15,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED | frozenset({"any"}),
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 vpn.ipsec.phase1-interface creates a virtual interface; max 15 chars.",
    ),
    "phase2_interface": ObjectCapability(
        object_type="phase2_interface",
        section="vpn ipsec phase2-interface",
        namespace="vpn_phase2",
        max_name_length=35,
        allowed_pattern=r"^[A-Za-z0-9_.-]+$",
        reserved_names=_BASE_RESERVED,
        built_in_names=frozenset(),
        notes="FortiOS 7.4.6 vpn.ipsec.phase2-interface name max 35 chars.",
    ),
}

SUPPORTED_ADDRESS_TYPES = frozenset({"ipmask", "iprange", "fqdn"})
SUPPORTED_SERVICE_PROTOCOLS = frozenset({"TCP/UDP/SCTP", "ICMP", "ICMP6", "IP"})
SUPPORTED_IPPOOL_TYPES = frozenset({"overload", "one-to-one"})
SUPPORTED_VIP_TYPES = frozenset({"static-nat"})
SUPPORTED_IKE_VERSIONS = frozenset({"1", "2"})
SUPPORTED_IKE_ENCRYPTION = {
    "des": "des",
    "3des": "3des",
    "aes": "aes128",
    "aes-128": "aes128",
    "aes128": "aes128",
    "aes-192": "aes192",
    "aes192": "aes192",
    "aes-256": "aes256",
    "aes256": "aes256",
    "aes-gcm": "aes128gcm",
    "aes-gcm-128": "aes128gcm",
    "aes-gcm-256": "aes256gcm",
}
SUPPORTED_IKE_INTEGRITY = {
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
SUPPORTED_DH_GROUPS = {
    "1": "1",
    "2": "2",
    "5": "5",
    "14": "14",
    "15": "15",
    "16": "16",
    "17": "17",
    "18": "18",
    "19": "19",
    "20": "20",
    "21": "21",
    "group1": "1",
    "group2": "2",
    "group5": "5",
    "group14": "14",
    "group15": "15",
    "group16": "16",
    "group17": "17",
    "group18": "18",
    "group19": "19",
    "group20": "20",
    "group21": "21",
}
SUPPORTED_IPSEC_ENCRYPTION = {
    "esp-des": "des",
    "esp-3des": "3des",
    "esp-aes": "aes128",
    "esp-aes-128": "aes128",
    "esp-aes-192": "aes192",
    "esp-aes-256": "aes256",
    "esp-aes-gcm": "aes128gcm",
    "esp-aes-gcm-256": "aes256gcm",
    "esp-null": "null",
}
SUPPORTED_IPSEC_INTEGRITY = {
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

UNVERIFIED_FORTIOS_CAPABILITIES = {
    "ikev2_separate_prf": UNVERIFIED_CAPABILITY,
    "central_snat_sctp_port_range": UNVERIFIED_CAPABILITY,
}


def get_capability(object_type: str) -> ObjectCapability:
    if object_type not in FORTIOS_7_4_6_CAPABILITIES:
        raise KeyError(f"Unsupported FortiOS 7.4.6 object capability: {object_type}")
    return FORTIOS_7_4_6_CAPABILITIES[object_type]


def validate_name_against_capability(object_type: str, name: str) -> tuple[bool, str | None]:
    cap = get_capability(object_type)
    if not name:
        return False, "Name cannot be empty"
    if len(name) > cap.max_name_length:
        return False, f"Name exceeds FortiOS 7.4.6 max length {cap.max_name_length} for {object_type}"
    if name in cap.reserved_names:
        return False, f"Name '{name}' is reserved in FortiOS 7.4.6 {object_type}"
    if not re.fullmatch(cap.allowed_pattern, name):
        return False, f"Name '{name}' contains unsupported characters for FortiOS 7.4.6 {object_type}"
    return True, None
