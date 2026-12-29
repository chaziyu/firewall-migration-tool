"""Compact, source-scoped projections for archived FMC system settings."""
import re

from .fmc.backup.lina_system import _TIMEOUT_KEYS
from .settings_presentation import setting_presentation

_ORDER = ("General", "DNS & NTP", "Management", "Session Timeouts", "ARP",
          "High Availability", "Logging", "SNMP", "Other Settings")
_PLATFORM_LABELS = {
    "FTDDnsDiagnosticInterface": "DNS diagnostic interface",
    "FTDDnsDomainLookupInterface": "DNS lookup interfaces",
    "FTDEnableDnsNameResolution": "DNS name resolution",
    "MultiDNSServerGroupsTable": "DNS server groups",
    "NGFWTimeSynchMode": "Time synchronization",
    "NGFWTimeSynchNTPServers": "NTP servers",
    "PixLoggingSetupEnableLogging": "Logging enabled",
    "PixLoggingSetupEnableStandby": "Standby logging",
    "PixLoggingSetupEnableTimestamp": "Logging timestamps",
    "PixLoggingSetupEnableTimestampRfc5424": "RFC 5424 timestamps",
    "PixLoggingSetupFacility": "Logging facility",
    "PixLoggingFiltersTable": "Logging filters",
    "PixSyslogSetupMessageTable": "Syslog message overrides",
    "PixSyslogSvrLoggingQSize": "Syslog queue size",
    "PixSnmpManagementStationTable": "SNMP management stations",
    "PixFailoverEnable": "Failover enabled",
    "PixFailoverIntfMonitorTable": "Interface monitoring",
}

_NGFW_METADATA = frozenset({"literal", "group", "containerInstance", "containerModuleNo",
                            "containerSerialNo", "ngfwHA", "attributes.lastModifiedTime"})
_DEVICE_IDENTITY_FIELDS = frozenset({"name", "model", "model_number", "sw_version", "serial_number"})


def _category(name):
    key = name.lower()
    if key in {"policy-map", "class-map", "policy-class", "class-match", "inspect",
               "parameters", "service-policy", "access-group", "mtu"} or key.startswith(
                   ("router ", "routing ", "ospf ", "interface routing")):
        return None
    if key.startswith(("dns", "ntp", "time synchron")) or key == "raw_data.ntp":
        return "DNS & NTP"
    if key.startswith(("logging", "syslog")) or key == "alertconfig":
        return "Logging"
    if key.startswith("snmp"):
        return "SNMP"
    if key.startswith(("failover", "high availability")):
        return "High Availability"
    if key.startswith("timeout"):
        return "Session Timeouts"
    if key.startswith(("arp", "static arp")):
        return "ARP"
    if key.startswith(("http", "ssh", "icmp", "aaa", "dhcp", "mtu", "sysopt")):
        return "Management"
    if key in {"ngfwpolicy", "device_info", "device_name", "domain_name", "raw_data.device_info"}:
        return "General"
    return "Other Settings"


def _scalar(value):
    if value in ("True", "true"):
        return True
    if value in ("False", "false"):
        return False
    return value


def _label(key):
    return _PLATFORM_LABELS.get(key, re.sub(r"(?<=[a-z])(?=[A-Z])", " ", key).replace("_", " "))


def _timeout_fields(values):
    index = 0
    while index + 1 < len(values):
        key = values[index]
        if key not in _TIMEOUT_KEYS and key != "igp stale-route":
            break
        value = values[index + 1]
        index += 2
        qualifier = None
        if key == "uauth" and index < len(values) and values[index] in {"absolute", "inactivity"}:
            qualifier = values[index]
            index += 1
        yield key, value, qualifier
    if index < len(values):
        yield "Unparsed timeout", values[index:], None


def system_configuration_rows(config):
    """Project explicit values; preserve source references and conflicting values."""
    if config.source_plane != "fmc-backup":
        return
    rows = []

    def add(category, setting, value, plane, ref, *, qualifier=None, status="Archived", unit=None,
            native_key=None, fields=None, presentation_value=None, visibility="primary"):
        if category is None:
            return
        rows.append(dict(category=category, setting=setting, value=value, qualifier=qualifier,
                         unit=unit, scope="Selected archive; device ownership unverified",
                         status=status, source_plane=plane, source_refs=[ref],
                         presentation=setting_presentation(category, native_key or setting,
                             value if presentation_value is None else presentation_value,
                             fields=fields, qualifier=qualifier, label=setting, visibility=visibility)))

    for item in config.management_settings:
        attrs = item.source_attributes
        if attrs.get("policy_map_evidence") or attrs.get("acl_binding") or item.setting == "access-group":
            continue
        plane = attrs.get("source_plane", "fmc-backup")
        ref = {k: attrs[k] for k in ("source_id", "source_context", "source_line_number",
                                     "backup_member", "record_position") if k in attrs}
        category = "Device Identity" if item.setting == "device_info" else _category(item.setting)
        if category is None:
            continue
        if item.setting == "timeout":
            fields = ((x["setting"], x["duration"], x.get("qualifier"))
                      for x in item.typed_values["timeouts"]) if "timeouts" in item.typed_values else _timeout_fields(item.values)
            for key, value, qualifier in fields:
                add(category, key, value, plane, ref, qualifier=qualifier,
                    status="Partial" if attrs.get("statement_status") == "partial" else "Archived")
            for entry in item.typed_values.get("unrecognized", ()):
                add(category, entry["setting"], entry["duration"], plane, ref,
                    qualifier="Unrecognized syntax", status="Partial")
        elif (item.setting in {"NGFWPolicy", "AlertConfig", "device_info"} or item.setting.startswith("raw_data.")
              or attrs.get("backup_table") == "raw_data" and item.typed_values):
            if item.typed_values:
                if item.setting == "AlertConfig" and str(item.typed_values.get("type", "")).casefold() == "syslog":
                    add(category, "Syslog destination", item.typed_values, plane, ref,
                        native_key="AlertConfig")
                    continue
                for key, value in item.typed_values.items():
                    metadata = (item.setting == "NGFWPolicy" and (key in _NGFW_METADATA or key.startswith("interfaceList["))) or (
                        item.setting == "device_info" and key not in _DEVICE_IDENTITY_FIELDS)
                    add(category, _label(key), value, plane, ref, qualifier=item.setting, native_key=key,
                        visibility="evidence" if metadata else "primary")
                continue
            for value in item.values:
                key, sep, content = value.partition("=")
                if sep:
                    metadata = item.setting == "NGFWPolicy" and (key in _NGFW_METADATA or key.startswith("interfaceList["))
                    add(category, _label(key), _scalar(content), plane, ref,
                        qualifier=item.setting, native_key=key, visibility="evidence" if metadata else "primary")
                else:
                    add(category, item.setting, value, plane, ref)
        elif item.typed_values and plane == "fmc-backup-lina":
            values = item.typed_values
            if item.setting == "snmp group" and "group" in values:
                add(category, "SNMP group", values["group"], plane, ref,
                    qualifier=f"{values['version']} · {values['security_level']}",
                    native_key=item.setting, presentation_value=values)
                continue
            if item.setting == "snmp user" and "user" in values:
                context = [values["group"], values["version"]]
                context.extend(values[key] for key in ("authentication_protocol", "privacy_protocol") if key in values)
                add(category, "SNMP user", values["user"], plane, ref, qualifier=" · ".join(context),
                    native_key=item.setting, presentation_value=values)
                continue
            if item.setting.startswith("threat-detection ") and "negated" in values:
                add(category, _label(item.setting), "Negated" if values["negated"] else "Configured", plane, ref,
                    qualifier=values.get("statistic"), native_key=item.setting, presentation_value=values)
                continue
            if item.setting == "logging message" and "message_id" in values:
                add(category, "Logging message", values["enabled"], plane, ref,
                    qualifier=f"ID {values['message_id']}", native_key="logging message",
                    presentation_value={"message_id": values["message_id"], "suppressed": not values["enabled"]})
                continue
            if item.setting == "dns servers" and "group" in values:
                add(category, "DNS servers", values["servers"], plane, ref, qualifier=values["group"])
                continue
            if item.setting in {"logging host", "snmp host"} and "address" in values:
                interface = values.get("interface")
                context = [interface] if interface else []
                context.extend(f"{_label(key)} {value}" for key, value in values.items()
                               if key not in {"interface", "address"})
                add(category, _label(item.setting), values["address"], plane, ref,
                    qualifier=" · ".join(context) or None, native_key=item.setting, presentation_value=values)
                continue
            for key, value in values.items():
                add(category, _label(item.setting) if key in {"enabled", "servers"} else
                    f"{_label(item.setting)} · {_label(key)}", value, plane, ref,
                    native_key=item.setting if key in {"enabled", "servers"} else f"{item.setting}.{key}")
        else:
            add(category, _label(item.setting), [_scalar(v) for v in item.values], plane, ref,
                status="Partial" if attrs.get("statement_status") == "partial" else "Archived")

    for item in config.native_resources:
        attrs, raw = item.source_attributes, item.raw_extra
        if attrs.get("resource_type") != "VMSPlatformSetting":
            continue
        category = raw.get("category", "Other Settings")
        if category == "Time synchronization":
            category = "DNS & NTP"
        elif category == "DNS":
            category = "DNS & NTP"
        elif category == "High availability":
            category = "High Availability"
        kind = attrs.get("native_type", "")
        ref = {"source_id": item.source_id, "source_context": item.source_context}
        if "typed_value" in raw:
            add(category, _label(kind), raw["typed_value"], item.source_plane, ref, native_key=kind)
        elif raw.get("typed_fields"):
            fields = raw["typed_fields"]
            # One native table record describes one observation. Keep its fields
            # together so IDs, addresses and flags cannot be mistaken for separate records.
            add(category, _label(kind), {_label(key): value for key, value in fields.items()},
                item.source_plane, {**ref, "native_fields": list(fields)}, native_key=kind, fields=fields)
        elif "addresses" in raw:
            add(category, _label(kind), raw["addresses"], item.source_plane, ref, native_key=kind)
        elif "interfaces" in raw:
            add(category, _label(kind), raw["interfaces"], item.source_plane, ref, native_key=kind)
        else:
            add(category, _label(kind), None, item.source_plane, ref, status="Unverified", native_key=kind)

    from .policy_reporting import access_logging_rows

    for policy in access_logging_rows(config):
        add("Logging", "Access control logging", policy, policy["source_plane"],
            {"policy_id": policy.get("policy_id"), "source_context": policy.get("scope")},
            native_key="access_logging")

    # Identical observations within one source plane retain every provenance entry.
    import json
    grouped = {}
    for row in rows:
        key = json.dumps({k: v for k, v in row.items() if k != "source_refs"}, sort_keys=True, default=str)
        if key in grouped:
            grouped[key]["source_refs"].extend(row["source_refs"])
        else:
            grouped[key] = row
    yield from sorted(grouped.values(), key=lambda row: _ORDER.index(row["category"])
                      if row["category"] in _ORDER else len(_ORDER))


def protocol_inspection_rows(config):
    """Retain LINA hierarchy and explicit bindings as separate evidence rows."""
    if config.source_plane != "fmc-backup":
        return
    records = config.source_metadata.get("lina_policy_map_rows", ())
    by_line = {r["line"]: r for r in records}
    for row in records:
        policy = by_line.get(row.get("policy_line"), {})
        parent_class = by_line.get(row.get("class_line"), {})
        parent = by_line.get(row.get("parent_line"), {})
        kind = row["kind"]
        yield {"kind": kind, "policy": row.get("name") if kind == "policy-map" else policy.get("name"),
               "class_name": row.get("name") if kind == "class-map" else
               row.get("target_name") if kind == "policy-class" else
               parent_class.get("target_name") or parent_class.get("name"),
               "protocol": row.get("protocol"), "variant": row.get("variant") or (
                   row.get("scope") if kind == "inspect-parameter" else None),
               "match": row.get("match"), "match_mode": row.get("match_mode"),
               "target": (row.get("name") if kind == "tcp-map" else
                          parent.get("name") if kind == "tcp-map-parameter" else
                          row.get("target_name") if kind != "policy-class" else None),
               "binding_scope": row.get("scope") if kind == "service-policy" else None,
               "interface": row.get("interface"),
               "acl_ordinal": row.get("acl_ordinal"), "source_line": row["line"],
               "parameter": row.get("parameter"),
               "value": (f"{row['lower']}-{row['upper']} {row['value']}" if "lower" in row else row.get("value")),
               "status": "Archived; enforcement unverified"}


def interface_setting_rows(config):
    """Keep explicit MTU statements in the interface area without guessing a link."""
    if config.source_plane != "fmc-backup":
        return
    for item in config.management_settings:
        if item.setting == "mtu" and len(item.values) == 2:
            yield {"interface": item.values[0], "setting": "MTU", "value": item.typed_values.get("mtu", item.values[1]),
                   "status": "Archived; interface match unverified",
                   "source_refs": [item.source_attributes]}


def routing_setting_rows(config):
    """Keep recognized routing statements with their explicit process context."""
    if config.source_plane != "fmc-backup":
        return
    for item in config.management_settings:
        if item.setting not in {"routing process", "routing statement", "routing family",
                                "routing configuration", "interface routing", "ospf authentication"}:
            continue
        values = item.values
        if not values:
            continue
        yield {"kind": item.setting, "context": " · ".join(values[:-1]) or None,
               "statement": values[-1], "source_line": item.source_attributes.get("source_line_number"),
               "status": "Archived; installation unverified"}
