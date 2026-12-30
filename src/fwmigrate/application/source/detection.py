"""Pure vendor auto-detection helpers for uploaded configuration samples."""

from __future__ import annotations

import os
import re

from fwmigrate.application.errors import ValidationError

_FORTIGATE_HEADER_MARKERS = (
    "#config-version=",
    "config system global",
    "config system interface",
    "config system vdom",
    "config vdom",
    "config firewall ",
    "config router ",
)

_JUNIPER_DISPLAY_SET_RE = re.compile(
    r"^set[ \t]+(?:"
    r"system[ \t]+(?:host-name|root-authentication|login|services|name-server|ntp|syslog)"
    r"|security[ \t]+(?:zones|policies|nat|address-book|ike|ipsec|screen|flow|utm|idp|alg)"
    r"|interfaces[ \t]+(?:ge-|xe-|reth|st0|lo0|irb|vlan|ae|fxp)"
    r"|routing-options[ \t]+"
    r"|routing-instances[ \t]+"
    r"|applications[ \t]+"
    r"|chassis[ \t]+"
    r"|groups[ \t]+"
    r"|version[ \t]+"
    r")\b",
    re.IGNORECASE | re.MULTILINE,
)

_JUNIPER_HIERARCHICAL_VERSION_RE = re.compile(
    r"^[ \t]*version[ \t]+\d+\.\d+\S*[ \t]*;",
    re.IGNORECASE | re.MULTILINE,
)

_JUNIPER_HIERARCHICAL_STANZA_RE = re.compile(
    r"^[ \t]*(?:system|security|interfaces|chassis|routing-options|routing-instances"
    r"|applications|policy-options|firewall|protocols|groups)[ \t]*\{",
    re.IGNORECASE | re.MULTILINE,
)

_CISCO_ASA_MARKER_RE = re.compile(
    r"^(?:"
    r"ASA[ \t]+Version[ \t]+\d+"
    r"|object[ \t]+(?:network|service)[ \t]+\S+"
    r"|object-group[ \t]+(?:network|service|protocol|icmp-type)[ \t]+\S+"
    r"|access-list[ \t]+\S+[ \t]+(?:extended|standard|remark)\b"
    r"|access-group[ \t]+\S+[ \t]+(?:in|out)[ \t]+interface\b"
    r"|[ \t]*nameif[ \t]+\S+"
    r"|[ \t]*security-level[ \t]+\d+"
    r"|nat[ \t]+\([^)]+,[^)]+\)[ \t]+"
    r"|tunnel-group[ \t]+\S+[ \t]+(?:type|general-attributes|ipsec-attributes)\b"
    r"|group-policy[ \t]+\S+[ \t]+(?:internal|attributes)\b"
    r"|same-security-traffic[ \t]+permit\b"
    r"|failover[ \t]+lan[ \t]+unit\b"
    r")",
    re.IGNORECASE | re.MULTILINE,
)

AUTO_DETECT_ERROR_MSG = (
    "Could not auto-detect firewall vendor. Upload a FortiGate (.conf/.cfg/.txt), "
    "Palo Alto PAN-OS (.xml), Check Point (initial/.json/.txt/.cfg), "
    "Cisco ASA (.cfg/.txt/.conf), or Juniper SRX (.set/.txt/.conf) configuration."
)


class VendorAutoDetectError(ValidationError):
    """Safe, user-facing vendor auto-detection error."""


def _detect_json_vendor(sample: str) -> str | None:
    if '"format"' in sample and "fwmigrate-collection-snapshot-v1" in sample:
        for vendor_id in ("cisco_ftd", "checkpoint", "cisco_asa", "fortigate", "palo_alto", "juniper_srx"):
            if f'"{vendor_id}"' in sample:
                return vendor_id
    if "cisco-fmc-rest-export-v1" in sample or (
        ('"fmc-rest-api"' in sample or '"cisco-fmc-rest-api"' in sample)
        and any(key in sample for key in ('"access_policies"', '"nat_policies"', '"objects"', '"devices"'))
    ):
        return "cisco_ftd"
    if "checkpoint-export-v1" in sample or '"responses"' in sample:
        return "checkpoint"
    return None


def _looks_like_juniper_srx(sample: str) -> bool:
    normalized = sample.replace("\r\n", "\n")
    if _JUNIPER_DISPLAY_SET_RE.search(normalized):
        return True
    if _JUNIPER_HIERARCHICAL_VERSION_RE.search(normalized):
        return True
    return (
        "{" in normalized
        and (";" in normalized or "}" in normalized)
        and bool(_JUNIPER_HIERARCHICAL_STANZA_RE.search(normalized))
    )


def _looks_like_cisco_asa(sample: str) -> bool:
    normalized = sample.replace("\r\n", "\n")
    return bool(_CISCO_ASA_MARKER_RE.search(normalized))


def detect_source_vendor(sample: str, filename: str | None = None) -> str:
    """Resolve vendor from uploaded content sample and filename."""
    basename = os.path.basename((filename or "").strip()).lower()
    if basename.endswith(".xml"):
        return "palo_alto"
    if basename.endswith(".set"):
        return "juniper_srx"
    stripped_json = sample.lstrip("\ufeff \t\r\n")
    if basename.endswith(".json") or stripped_json.startswith("{"):
        json_vendor = _detect_json_vendor(sample)
        if json_vendor is not None:
            return json_vendor
        if basename.endswith(".json"):
            raise VendorAutoDetectError(AUTO_DETECT_ERROR_MSG)
    if basename.endswith((".conf", ".cfg", ".txt")) or "." not in basename or basename.startswith("initial"):
        from fwmigrate.vendors.checkpoint.gaia import is_gaia_confd_initial

        if is_gaia_confd_initial(sample):
            return "checkpoint"
        stripped = sample.lstrip().lower()
        if stripped.startswith("<?xml") or "<config" in stripped[:512]:
            return "palo_alto"
        if any(marker in stripped for marker in _FORTIGATE_HEADER_MARKERS):
            return "fortigate"
        if _looks_like_juniper_srx(sample):
            return "juniper_srx"
        if _looks_like_cisco_asa(sample):
            return "cisco_asa"
        if any(marker in stripped for marker in ("set interface ", "set static-route ", "add rba ")):
            return "checkpoint"
        if basename.endswith((".conf", ".cfg", ".txt")):
            return "fortigate"
    raise VendorAutoDetectError(AUTO_DETECT_ERROR_MSG)


__all__ = [
    "AUTO_DETECT_ERROR_MSG",
    "VendorAutoDetectError",
    "detect_source_vendor",
]
