"""Reference resolution contracts, predefined PAN-OS tokens, and literal classifiers."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network

from ..models import (
    PANIndexedObject,
    PANReferenceResolution,
    PANShadowedObject,
    ReferenceClassification,
    ResolutionStatus,
)

PREDEFINED_SERVICES = frozenset({"service-http", "service-https"})
PREDEFINED_PROFILES = frozenset(
    {"default", "strict", "best-practice", "basic-file-blocking", "Alert-Only", "Block-All"}
)
PREDEFINED_IP_EDLS = frozenset(
    {"panw-highrisk-ip-list", "panw-known-ip-list", "panw-bulletproof-ip-list", "panw-torexit-ip-list"}
)
PREDEFINED_REGIONS = frozenset(
    """
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO
JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS
MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU
RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA
UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split()
)
SPECIAL_VALUES = frozenset({"any", "application-default"})

SOURCE_FAMILY_ALIASES: dict[str, str] = {
    "profile-group": "security-profile-group",
    "vulnerability": "vulnerability-profile",
    "ike-crypto-profiles": "ike-crypto-profile",
    "ipsec-crypto-profiles": "ipsec-crypto-profile",
}

PROFILE_FAMILIES: dict[str, tuple[str, bool]] = {
    "virus": ("antivirus-profile", True),
    "spyware": ("anti-spyware-profile", True),
    "vulnerability": ("vulnerability-profile", False),
    "url-filtering": ("url-filtering-profile", True),
    "file-blocking": ("file-blocking-profile", True),
    "wildfire-analysis": ("wildfire-analysis-profile", True),
    "data-filtering": ("data-filtering-profile", True),
    "gtp": ("gtp-profile", True),
    "sctp": ("sctp-profile", True),
    "ai-security": ("ai-security-profile", True),
}


def is_address_literal(name: str) -> bool:
    """Return True if the token is a valid IPv4/IPv6 address, CIDR, or IP range literal."""
    try:
        if "-" in name:
            start, end = name.split("-", 1)
            first, last = ip_address(start), ip_address(end)
            return first.version == last.version and first <= last
        ip_network(name, strict=False)
        return True
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class PANReferenceFieldSpec:
    """Declarative metadata for a reference-bearing field on a PAN-OS object."""

    owner_family: str
    field: str
    target_families: tuple[str, ...]
    many: bool = True
    source_only_if_absent: bool = False


__all__ = [
    "PANIndexedObject",
    "PANReferenceFieldSpec",
    "PANReferenceResolution",
    "PANShadowedObject",
    "PREDEFINED_IP_EDLS",
    "PREDEFINED_PROFILES",
    "PREDEFINED_REGIONS",
    "PREDEFINED_SERVICES",
    "PROFILE_FAMILIES",
    "SOURCE_FAMILY_ALIASES",
    "SPECIAL_VALUES",
    "ReferenceClassification",
    "ResolutionStatus",
    "is_address_literal",
]
