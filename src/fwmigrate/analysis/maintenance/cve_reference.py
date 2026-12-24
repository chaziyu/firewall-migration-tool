"""Public CVE Monitor dataset validation, vendor mapping and normalization.

Strictly handles public reference advisory data retrieved from
https://security-cve-api.23120943.workers.dev/. Never inspects customer
configurations, firmware applicability, or security audit findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
import re
from typing import Any
from urllib.parse import urlparse

CVE_MONITOR_BASE_URL = "https://security-cve-monitor.23120943.workers.dev"
CVE_API_BASE_URL = "https://security-cve-api.23120943.workers.dev"
CVE_MONITOR_MANIFEST_URL = f"{CVE_API_BASE_URL}/manifest.json"
EXPECTED_MANIFEST_SCHEMA_VERSION = 1
EXPECTED_INDEX_SCHEMA_VERSION = 2
MAX_MANIFEST_BYTES = 64 * 1024
MAX_INDEX_BYTES = 5 * 1024 * 1024

_RELEASE_ID_RE = re.compile(r"^[a-f0-9]{64}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True, slots=True)
class VendorCveMapping:
    """Mapping from Firewall Migration Tool vendor ID to CVE Monitor vendor ID."""

    vendor_id: str
    vendor_label: str
    monitor_vendor_id: str
    preferred_product: str


VENDOR_CVE_MAPPINGS: dict[str, VendorCveMapping] = {
    "fortigate": VendorCveMapping(
        vendor_id="fortigate",
        vendor_label="Fortinet",
        monitor_vendor_id="fortinet",
        preferred_product="FortiOS",
    ),
    "palo_alto": VendorCveMapping(
        vendor_id="palo_alto",
        vendor_label="Palo Alto Networks",
        monitor_vendor_id="palo-alto",
        preferred_product="PAN-OS",
    ),
    "juniper_srx": VendorCveMapping(
        vendor_id="juniper_srx",
        vendor_label="Juniper Networks",
        monitor_vendor_id="juniper",
        preferred_product="Junos OS",
    ),
    "checkpoint": VendorCveMapping(
        vendor_id="checkpoint",
        vendor_label="Check Point",
        monitor_vendor_id="checkpoint",
        preferred_product="Check Point",
    ),
    "cisco_asa": VendorCveMapping(
        vendor_id="cisco_asa",
        vendor_label="Cisco",
        monitor_vendor_id="cisco",
        preferred_product="ASA",
    ),
    "cisco_ftd": VendorCveMapping(
        vendor_id="cisco_ftd",
        vendor_label="Cisco",
        monitor_vendor_id="cisco",
        preferred_product="FTD",
    ),
}


def build_release_index_url(release: str) -> str:
    """Return the immutable CVE API URL for a validated release ID."""
    if not _RELEASE_ID_RE.fullmatch(release):
        raise ValueError("Invalid CVE Monitor release identifier.")
    return f"{CVE_API_BASE_URL}/releases/{release}/index.json"


def build_cve_org_url(cve_id: str) -> str:
    """Return the official CVE.org record URL for a validated CVE identifier."""
    if not _CVE_ID_RE.fullmatch(cve_id):
        raise ValueError("Invalid CVE identifier.")
    return f"https://www.cve.org/CVERecord?id={cve_id}"


def is_safe_https_url(value: object) -> bool:
    """Accept only absolute https URLs with a non-empty hostname."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or len(text) > 2048:
        return False
    try:
        parsed = urlparse(text)
    except ValueError:
        return False
    return parsed.scheme == "https" and bool(parsed.netloc)


def _clean_text(value: object, *, limit: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text[:limit] if len(text) > limit else text


def _clean_iso_timestamp(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:64] if text else None


def _clean_cvss(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    score = float(value)
    if not isfinite(score) or score < 0.0 or score > 10.0:
        return None
    return round(score, 1)


def _validated_references(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    refs: list[str] = []
    for item in value:
        candidate = item.get("url") if isinstance(item, dict) else item
        if is_safe_https_url(candidate):
            refs.append(str(candidate).strip())
        if len(refs) >= 10:
            break
    return refs


def validate_manifest(payload: object) -> dict[str, Any]:
    """Validate a published CVE Monitor manifest payload."""
    if not isinstance(payload, dict):
        raise ValueError("CVE Monitor manifest must be a JSON object.")
    schema_version = payload.get("schemaVersion")
    if schema_version != EXPECTED_MANIFEST_SCHEMA_VERSION:
        raise ValueError(f"Unsupported CVE Monitor manifest schemaVersion: {schema_version!r}.")
    release = payload.get("release")
    if not isinstance(release, str) or not _RELEASE_ID_RE.fullmatch(release):
        raise ValueError("CVE Monitor manifest is missing a valid release identifier.")
    index_bytes = payload.get("indexBytes")
    if index_bytes is not None:
        if isinstance(index_bytes, bool) or not isinstance(index_bytes, int) or index_bytes <= 0:
            raise ValueError("CVE Monitor manifest indexBytes must be a positive integer.")
        if index_bytes > MAX_INDEX_BYTES:
            raise ValueError("CVE Monitor index exceeds maximum allowed response size.")
    cve_count = payload.get("cveCount")
    if cve_count is not None and (isinstance(cve_count, bool) or not isinstance(cve_count, int) or cve_count < 0):
        raise ValueError("CVE Monitor manifest cveCount must be a non-negative integer.")
    return {
        "schemaVersion": schema_version,
        "release": release,
        "generatedAt": _clean_iso_timestamp(payload.get("generatedAt")),
        "indexBytes": index_bytes,
        "cveCount": cve_count,
    }


def _normalize_record(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    cve_id = raw.get("id")
    if not isinstance(cve_id, str) or not _CVE_ID_RE.fullmatch(cve_id):
        return None
    vendor_id = _clean_text(raw.get("vendorId"), limit=64)
    if not vendor_id:
        return None
    listing = raw.get("listing") if isinstance(raw.get("listing"), dict) else {}
    product = listing.get("product") if isinstance(listing.get("product"), dict) else {}
    change = raw.get("change") if isinstance(raw.get("change"), dict) else {}
    references = _validated_references(raw.get("references"))
    advisory_url = references[0] if references else build_cve_org_url(cve_id)
    published = _clean_iso_timestamp(raw.get("published"))
    cve_published = _clean_iso_timestamp(raw.get("cvePublished"))
    modified = _clean_iso_timestamp(raw.get("modified"))
    activity_at = _clean_iso_timestamp(change.get("at"))
    product_label = _clean_text(product.get("label"), limit=300)
    if not product_label and isinstance(raw.get("products"), list):
        names = [_clean_text(item, limit=80) for item in raw["products"] if isinstance(item, str) and item.strip()]
        product_label = ", ".join(names[:6])
    return {
        "id": cve_id,
        "vendorId": vendor_id,
        "title": _clean_text(raw.get("title"), limit=300) or cve_id,
        "cvss": _clean_cvss(raw.get("cvss")),
        "cvssVersion": _clean_text(raw.get("cvssVersion"), limit=16) or None,
        "kev": bool(raw.get("kev")),
        "published": published,
        "cvePublished": cve_published,
        "modified": modified,
        "activityAt": activity_at,
        "productLabel": product_label,
        "advisory": _clean_text(listing.get("advisory"), limit=120) or None,
        "source": _clean_text(listing.get("source"), limit=120) or None,
        "impactLabel": _clean_text(listing.get("impactLabel"), limit=64) or None,
        "advisoryUrl": advisory_url,
        "references": references,
    }


def validate_and_normalize_index(payload: object, expected_release: str) -> dict[str, Any]:
    """Validate an immutable release index and return normalized public records."""
    if not isinstance(payload, dict):
        raise ValueError("CVE Monitor index must be a JSON object.")
    schema_version = payload.get("schemaVersion")
    if schema_version != EXPECTED_INDEX_SCHEMA_VERSION:
        raise ValueError(f"Unsupported CVE Monitor index schemaVersion: {schema_version!r}.")
    release = payload.get("release")
    if not isinstance(release, str) or release != expected_release:
        raise ValueError("CVE Monitor index release does not match manifest release.")
    raw_records = payload.get("records")
    if not isinstance(raw_records, list):
        raise ValueError("CVE Monitor index records must be a list.")
    records: list[dict[str, Any]] = []
    for raw in raw_records:
        normalized = _normalize_record(raw)
        if normalized is not None:
            records.append(normalized)
    if raw_records and not records:
        raise ValueError("CVE Monitor index contained no valid CVE records.")
    records.sort(key=cve_sort_key)
    return {
        "schemaVersion": schema_version,
        "release": release,
        "generatedAt": _clean_iso_timestamp(payload.get("generatedAt")),
        "coverageStart": _clean_iso_timestamp(payload.get("coverageStart")),
        "records": records,
    }


def cve_sort_key(record: dict[str, Any]) -> tuple[Any, ...]:
    """Default CVE ordering matching CVE Monitor:
    1. Meaningful CVE activity date or publication date, newest first.
    2. CVSS score, highest first (unknown scores last).
    3. CVE ID ascending as stable tie-breaker.
    """
    date_text = record.get("activityAt") or record.get("cvePublished") or record.get("published") or ""
    date_day = date_text[:10] if isinstance(date_text, str) else ""
    date_ord = -int(date_day.replace("-", "")) if len(date_day) == 10 and date_day.replace("-", "").isdigit() else 0
    cvss = record.get("cvss")
    has_cvss = 0 if isinstance(cvss, (int, float)) else 1
    cvss_key = -float(cvss) if has_cvss == 0 else 0.0
    return (date_ord, has_cvss, cvss_key, str(record.get("id") or ""))


__all__ = [
    "CVE_API_BASE_URL",
    "CVE_MONITOR_BASE_URL",
    "CVE_MONITOR_MANIFEST_URL",
    "EXPECTED_INDEX_SCHEMA_VERSION",
    "EXPECTED_MANIFEST_SCHEMA_VERSION",
    "MAX_INDEX_BYTES",
    "MAX_MANIFEST_BYTES",
    "VENDOR_CVE_MAPPINGS",
    "VendorCveMapping",
    "build_cve_org_url",
    "build_release_index_url",
    "cve_sort_key",
    "is_safe_https_url",
    "validate_and_normalize_index",
    "validate_manifest",
]
