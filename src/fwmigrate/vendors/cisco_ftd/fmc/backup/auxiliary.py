"""Allowlisted raw_data metadata, kept separate from deployed configuration."""
from ipaddress import ip_address
import math

from .metadata import canonical_uuid, safe_backup_description

_TEXT = ("model", "model_id", "model_number", "model_type", "name", "os", "osversion",
         "sw_version", "sw_build", "snort_version", "vdb_version", "compliance_mode",
         "health_policy_rev", "sensor_policy_rev", "system_policy_rev", "rna_policy_rev",
         "last_mod", "serial_number", "rna_sw_version")
_UUIDS = ("uid", "sensor_hardware_uuid", "domain_uuid", "dc_uuid", "dc_uuid_sec",
          "health_policy_uuid", "sensor_policy_uuid", "system_policy_uuid", "rna_policy_uuid", "policy_uid")
_NUMBERS = ("ProhibitPacketData", "active", "appVersion", "available_memory", "total_memory",
            "deployment_time", "policy_applied_time", "id", "inlinetype", "maint_mode",
            "navlVersion", "policy_id", "remote_datastore", "series_number", "ssl_mode",
            "time_of_last_ping", "type")


def device_info_values(data):
    if not isinstance(data, dict):
        return {}
    result = {}
    for key in _TEXT:
        value = data.get(key)
        if isinstance(value, str) and len(value) <= 128 and safe_backup_description(value):
            result[key] = value
    for key in _UUIDS:
        if uid := canonical_uuid(data.get(key)):
            result[key] = uid
    for key in _NUMBERS:
        value = data.get(key)
        if type(value) is int and -(2**63) <= value < 2**63:
            result[key] = value
    for key in ("ip", "ip6", "ip_default"):
        value = data.get(key)
        if isinstance(value, str):
            try:
                result[key] = str(ip_address(value))
            except ValueError:
                pass
    value = data.get("ping_delta")
    if type(value) is float and math.isfinite(value):
        result["ping_delta"] = value
    return result
