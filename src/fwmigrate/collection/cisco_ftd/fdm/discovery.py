"""API version and device capability discovery for Cisco FDM."""

import re

from ...contracts import CollectionError
from .transport import request_fdm


def _version_sort_key(version_str):
    match = re.fullmatch(r"v(\d+)", str(version_str).strip().lower())
    return (1, int(match.group(1))) if match else (0, 0)


def discover_api_versions(session, base, request_fn=request_fdm):
    """Retrieve supported FDM REST API versions and pick the highest verified version."""
    response = request_fn(session, base, "GET", f"{base}/api/fdm/api/versions")
    data = response.json()
    if not isinstance(data, dict):
        raise CollectionError("FDM API versions response was malformed.")
    raw_versions = data.get("supportedVersions") or data.get("versions") or data.get("items") or []
    versions = [str(v).strip() for v in raw_versions if isinstance(v, str) and re.fullmatch(r"v\d+", v.strip())]
    if not versions:
        raise CollectionError("FDM did not report any supported REST API versions.")
    versions.sort(key=_version_sort_key)
    return versions, versions[-1]


def discover_system_info(session, base, api_version, request_fn=request_fdm):
    """Retrieve FDM operational system info (software version, model, HA status)."""
    response = request_fn(
        session, base, "GET", f"{base}/api/fdm/{api_version}/operational/systeminfo/default"
    )
    data = response.json()
    if not isinstance(data, dict):
        return {}
    return {
        "software_version": data.get("softwareVersion") or data.get("version"),
        "hardware_model": data.get("hardwareModel") or data.get("platformModel") or data.get("model"),
        "hostname": data.get("hostname"),
        "serial_number": data.get("serialNumber"),
        "ha_status": data.get("haStatus") or data.get("highAvailability"),
    }


def discover_fdm(session, base, request_fn=request_fdm):
    """Discover FDM API version, software version, hardware model, and HA state."""
    supported_versions, selected_version = discover_api_versions(session, base, request_fn=request_fn)
    system_info = discover_system_info(session, base, selected_version, request_fn=request_fn)
    return {
        "management_mode": "fdm",
        "supported_versions": supported_versions,
        "api_version": selected_version,
        **system_info,
    }
