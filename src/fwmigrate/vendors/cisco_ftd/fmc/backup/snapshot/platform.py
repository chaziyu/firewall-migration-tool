"""Allowlisted platform settings from the archived VMS plane."""
from collections import Counter
from ipaddress import ip_address
import json
import re

from ....model import CiscoFTDNativeResource

_FIELDS = {
    "DNS": {
        "FTDDnsDiagnosticInterface": "bool", "FTDDnsDomainLookupInterface": "interfaces",
        "FTDEnableDnsNameResolution": "bool", "MultiDNSServerGroupsTable": "table",
    },
    "Time synchronization": {"NGFWTimeSynchMode": "bool", "NGFWTimeSynchNTPServers": "ip_list"},
    "Logging": {
        "PixLoggingSetupEnableLogging": "bool", "PixLoggingSetupEnableStandby": "bool",
        "PixLoggingSetupEnableTimestamp": "bool", "PixLoggingSetupEnableTimestampRfc5424": "bool",
        "PixLoggingSetupFacility": "number", "PixLoggingFiltersTable": "table",
        "PixSyslogSetupMessageTable": "table", "PixSyslogSvrLoggingQSize": "number",
    },
    "SNMP": {"PixSnmpManagementStationTable": "table"},
    "High availability": {
        "PixFailoverEnable": "bool", "PixFailoverPixEnableLan": "bool",
        "PixFailoverStateEnableHttpRep": "bool", "PixFailoverHoldTime": "number",
        "PixFailoverInterfaceHoldtime": "number", "PixFailoverInterfaceTime": "number",
        "PixFailoverTimeout": "number", "PixFailoverIntfMonitorTable": "table",
        "PixFailoverLanActiveIpAddr": "ip", "PixFailoverLanStandbyIpAddr": "ip",
        "PixFailoverLanSubnetMask": "ip", "PixFailoverStandbyMgmtIpAddr": "ip",
        "PixFailoverStateActiveIpAddr": "ip", "PixFailoverStateStandbyIpAddr": "ip",
        "PixFailoverStateSubnetMask": "ip",
    },
}
_KINDS = {kind: (category, shape) for category, fields in _FIELDS.items() for kind, shape in fields.items()}
_TABLE_FIELDS = {
    "PixSyslogSetupMessageTable": {
        "PixSyslogMsgID": "number", "PixSyslogMsgLoggingLevel": "level", "PixSyslogMsgSuppressed": "bool",
    },
    "PixFailoverIntfMonitorTable": {
        "PixFailoverActiveMask": "mask", "PixFailoverActiveIpAddr": "ip", "PixFailoverStandbyIpAddr": "ip",
        "PixFailoverActiveLinkLocalIPv6Addr": "ip", "PixFailoverStandbyLinkLocalIPv6Addr": "ip",
        "PixFailoverActiveStandbyIPv6Addr": "ip", "PixFailoverIntfName": "interface",
        "PixFailoverIntfMonitored": "bool", "PixFailoverIntfAsrGroup": "number",
    },
    "PixSnmpManagementStationTable": {
        "PixSnmpHostMgmtIf": "bool", "PixSnmpManagementStationIpAddr": "ip",
        "PixSnmpManagementStationUdpPort": "port", "PixSnmpManagementStationVersion": "number",
        "PixSnmpManagementStationIfName": "list_count",
    },
}


def _table_value(value, shape):
    if not value or len(value) > 4096:
        return None
    if shape == "bool" and value in {"true", "false"}:
        return value
    if shape in {"number", "port", "mask"} and re.fullmatch(r"-?[0-9]{1,12}", value):
        if shape != "port" or 0 <= int(value) <= 65535:
            return value
    if shape in {"ip", "mask"}:
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    if shape == "interface" and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value):
        return value
    if shape == "level" and value.lower() in {
        "0", "1", "2", "3", "4", "5", "6", "7", "(emergency)", "(alert)", "(critical)",
        "(error)", "(warning)", "(notification)", "(informational)", "(debugging)",
        "(emergencies)", "(alerts)", "(criticals)", "(errors)", "(warnings)", "(notifications)", "(debugging)",
    }:
        return value
    if shape == "list_count":
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return {"observed_count": len(parsed)}
        except (ValueError, RecursionError):
            pass
    return None


def _table_fields(node, kind):
    allowed = _TABLE_FIELDS.get(kind, {})
    entries = node.findall("map")
    counts = Counter(entry.findtext("key") for entry in entries)
    fields = {}
    for entry in entries[:256]:
        key = entry.findtext("key")
        if key in allowed and counts[key] == 1:
            if (value := _table_value(entry.findtext("value"), allowed[key])) is not None:
                fields[key] = value
    return {"observed_map_entries": len(entries), "fields": fields,
            "typed_fields": {key: _typed_value(value, allowed[key]) for key, value in fields.items()},
            "status": "PARTIAL_TABLE"}


def _typed_value(value, shape):
    """Convert already validated native values while retaining their source spelling."""
    if shape == "bool":
        return value == "true"
    if shape in {"number", "port"} or shape == "mask" and isinstance(value, str) and value.isdigit():
        return int(value)
    return value


def platform_setting(node, base, objects, bindings):
    kind = node.findtext("type")
    if kind not in _KINDS:
        return None
    category, shape = _KINDS[kind]
    value = node.findtext("value")
    details = {"category": category, "effective_assignment_verified": False}
    if shape == "table":
        # Unknown fields can contain credentials. Only fixed keys are projected.
        details.update(_table_fields(node, kind))
        if kind not in _TABLE_FIELDS:
            details["status"] = "UNVERIFIED_TABLE"
    elif shape == "bool" and value in {"true", "false"}:
        details["value"] = value
    elif shape == "number" and value and re.fullmatch(r"-?[0-9]{1,12}", value):
        details["value"] = value
    elif shape == "ip" and value:
        try:
            details["value"] = str(ip_address(value))
        except ValueError:
            pass
    elif shape == "interfaces" and value and len(value) <= 16384 and re.fullmatch(
            r"\[\s*[0-9]{1,24}(?:\s*,\s*[0-9]{1,24})*\s*\]", value):
        ids = re.findall(r"[0-9]{1,24}", value)
        details["interfaces"] = [bindings(uid, "InterfaceRole", objects) for uid in ids[:256]]
        details["observed_interface_count"] = len(ids)
    elif shape == "ip_list" and value and len(value) <= 16384:
        # Accept only a list of literal addresses. Other formats remain unverified.
        entries = value.strip("[]").split(",")
        try:
            details["addresses"] = [str(ip_address(entry.strip())) for entry in entries[:256]]
            details["observed_address_count"] = len(entries)
        except ValueError:
            pass
    if "value" in details:
        details["typed_value"] = _typed_value(details["value"], shape)
    if shape != "table" and not any(key in details for key in ("value", "interfaces", "addresses")):
        details["status"] = "UNVERIFIED_VALUE"
    base["source_attributes"]["resource_type"] = "VMSPlatformSetting"
    return CiscoFTDNativeResource(**base, raw_extra=details)


def is_platform_setting(kind):
    return kind in _KINDS
