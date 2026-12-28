"""Conservative typed mapping for one archived FMC deployment.

Only known shapes are projected. The archived device ID is not a device UUID.
Missing/unsupported selectors are never interpreted as any; the whole source
remains partial until the native format and same-revision coverage are verified.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network
import re
from uuid import UUID

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .field_coverage import FieldCoverage, SELECTORS
from .metadata import DeploymentMetadata
from .url_values import archived_url_literal
from ...model import (
    CiscoFTDAccessControlPolicy, CiscoFTDAccessControlRule, CiscoFTDAccessControlDefaultAction,
    CiscoFTDCollectionMetadata, CiscoFTDCollectionPart, CiscoFTDConfig,
    CiscoFTDDeviceInterface, CiscoFTDNetworkAddress, CiscoFTDNetworkGroup,
    CiscoFTDPortObjectGroup, CiscoFTDProtocolPortObject, CiscoFTDReference,
    CiscoFTDSecurityZone, CiscoFTDURLCategory, CiscoFTDManagementSetting,
    CiscoFTDAccessControlLoggingSetting, CiscoFTDSecurityIntelligencePolicy,
)

PLANE = "fmc-backup"
FORMAT = "cisco-fmc-backup-v1"


def _text(value):
    if isinstance(value, str) and len(value) <= 1024:
        return sanitize_raw_text(value)
    return None


def _uuid(value):
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _bool(value):
    if isinstance(value, bool):
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        return {"true": True, "false": False, "1": True, "0": False}.get(value.casefold())
    return None


def _reference(value):
    uid = _uuid(value)
    return CiscoFTDReference(source_id=uid) if uid else None


def _refs(values):
    if not isinstance(values, list):
        return None
    result = [_reference(value) for value in values]
    return result if all(item is not None for item in result) else None


def _identity(row_id, data):
    # Text UUIDs are explicit. Binary UUIDs are not decoded without a
    # confirmed crosswalk; payload UUID may independently establish identity.
    payload_id, text_id = _uuid(data.get("uuid")), _uuid(row_id)
    if payload_id and text_id and payload_id != text_id:
        return None
    return payload_id or text_id


def _base(row_id, data, table, context):
    payload_id, text_id = _uuid(data.get("uuid")), _uuid(row_id)
    if payload_id and text_id and payload_id != text_id:
        return None
    identity = _identity(row_id, data)
    name = _text(data.get("name"))
    if identity is None and name is None:
        return None
    attributes = data.get("attributes")
    domain = attributes.get("domain") if isinstance(attributes, dict) else None
    domain = domain if isinstance(domain, dict) else {}
    return dict(name=name, source_id=identity, source_plane=PLANE,
                domain_id=(_uuid(data.get("domainUuid")) or _uuid(data.get("domainUUID"))
                           or _uuid(data.get("domainId")) or _uuid(domain.get("uuid"))),
                source_context=context,
                source_attributes={"backup_table": table, "source_name_explicit": name is not None,
                                   "domain_name": _text(domain.get("literal"))})


_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def valid_ftd_hostname(value):
    return (len(value) <= 253 and not value.rstrip(".").replace(".", "").isdigit()
            and re.fullmatch(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*\.?", value) is not None)


def _literal(value, *, fqdn=False):
    if not isinstance(value, str) or len(value) > 253:
        return None
    # Explicit alphabetic DNS names cannot be IPv4 literals or ranges.
    # Keep numeric ranges and IPv6 on the normal IP validation path.
    if fqdn and ":" not in value and re.search("[a-zA-Z]", value) and valid_ftd_hostname(value):
        return value, "FQDN"
    try:
        return str(ip_address(value)), "Host"
    except ValueError:
        try:
            ip_network(value, strict=True)
            return value, "Network"
        except ValueError:
            pass
    if "-" in value:
        try:
            first, last = (ip_address(part.strip()) for part in value.split("-", 1))
            if first.version == last.version and int(first) <= int(last):
                return f"{first}-{last}", "Range"
        except ValueError:
            pass
    # The native field carries FQDNs as text in the ip list. Require the
    # accompanying numeric marker. Archived names can have a single label.
    if fqdn and valid_ftd_hostname(value):
        return value, "FQDN"
    return None


def add_auxiliary_settings(config, records):
    """Keep raw_data separate from deployed policies and LINA evidence."""
    metadata = config.source_metadata
    context = f"archive:{metadata['archive_id']}/revision:{metadata['revision']}/raw_data"
    counts = defaultdict(Counter)
    for index, (kind, payload) in enumerate(records, 1):
        info = counts[kind]
        info["rows"] += 1
        values = []
        if kind == "device_info" and isinstance(payload, dict):
            for key in ("model", "sw_version"):
                value = payload.get(key)
                if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._ /():+-]{0,127}", value):
                    values.append(f"{key}={_text(value)}")
        elif kind == "ntp" and isinstance(payload, list) and len(payload) <= 256:
            for address in payload:
                if isinstance(address, str) and re.fullmatch(r"[0-9a-fA-F:.]{2,45}", address):
                    try:
                        ip_address(address)
                    except ValueError:
                        pass
                    else:
                        values.append(address)
                        continue
                info["unsupported_entries"] += 1
        elif kind == "geolocation_country_list" and isinstance(payload, dict) and payload and all(
            key.isdecimal() and isinstance(item, dict) for key, item in payload.items()
        ):
            info["dictionary_entries"] += len(payload)
            info["inventory_only"] += 1
            continue
        if not values:
            info["unsupported"] += 1
            continue
        info["partial"] += 1
        info["values"] += len(values)
        config.management_settings.append(CiscoFTDManagementSetting(
            name="raw_data." + kind, setting=kind, values=values,
            source_attributes={"source_plane": PLANE, "source_context": context, "backup_table": "raw_data",
                               "record_position": index, "backup_source_verified": False}))
        metadata["coverage"]["management"] = {
            "status": "PARTIAL", "reason": "Archived settings only; device state unverified"}
    metadata["auxiliary_accounting"] = dict(counts)


def _management(config, kind, base, data, *, emitted=None):
    # Project only explicit, non-credential settings from the native records.
    if kind == "NGFWPolicy":
        settings = {key: _text(data.get(key)) for key in ("timezone", "mode", "defaultRouter")}
        for key in ("isClustered", "isSnort3Enabled", "complianceMode", "unzonePassive", "defaultSwitch",
                    "transferPackets"):
            settings[key] = _bool(data.get(key))
        for key in ("automatic_application_bypass", "automatic_application_bypass_threshold"):
            value = data.get(key)
            settings[key] = value if type(value) is int else _bool(value)
        sal = data.get("SAL_Config")
        if isinstance(sal, dict):
            settings["SAL_Config.isSALIntegrationEnabled"] = _bool(sal.get("isSALIntegrationEnabled"))
            try:
                settings["SAL_Config.IP"] = str(ip_address(sal.get("IP")))
            except (TypeError, ValueError):
                pass
            port = sal.get("port")
            if isinstance(port, str) and port.isdecimal() and len(port) <= 5 and 0 < int(port) <= 65535:
                settings["SAL_Config.port"] = port
        interfaces = data.get("interfaceList")
        if isinstance(interfaces, list) and len(interfaces) <= 4096:
            for position, value in enumerate(interfaces, 1):
                if uid := _uuid(value):
                    settings[f"interfaceList[{position}]"] = uid
    else:
        settings = {"type": _text(data.get("type")), "enabled": _bool(data.get("enabled"))}
        syslog = data.get("syslog")
        if isinstance(syslog, dict):
            for key in ("severity", "facility", "port", "host"):
                value = syslog.get(key)
                settings[f"syslog.{key}"] = value if type(value) is int else _text(value)
    if emitted is not None:
        emitted.update(settings)
    values = [f"{key}={value}" for key, value in settings.items() if value is not None]
    if not values:
        return False
    config.management_settings.append(CiscoFTDManagementSetting(
        name=base["name"] or base["source_id"], setting=kind, values=values,
        typed_values={key: value for key, value in settings.items() if value is not None},
        source_attributes={key: base[key] for key in ("source_id", "source_plane", "source_context", "domain_id", "device_id")
                           if base.get(key) is not None}))
    return True


def _project_object(config, kind, base, data, *, emitted=None):
    if kind == "AlertConfig":
        return _management(config, kind, base, data, emitted=emitted)
    is_group = _bool(data.get("isGroup"))
    if kind in {"NetworkObject", "ServiceObject"}:
        if is_group is None:
            return False
        base = {**base, "source_attributes": {**base["source_attributes"],
                "native_type": _text(data.get("type"))}}
        if is_group:
            members = _refs(data.get("refUuids"))
            if members is None:
                return False
            if kind == "NetworkObject":
                ips = data.get("ip")
                literals = []
                if ips is not None:
                    if not isinstance(ips, list):
                        return False
                    for value in ips:
                        literal = _literal(value)
                        if literal is None:
                            return False
                        literals.append(CiscoFTDReference(value=literal[0], source_type=literal[1]))
                config.network_groups.append(CiscoFTDNetworkGroup(
                    **base, members=members, literal_members=literals or None,
                    explicit_fields=["members", "literal_members"] if literals else ["members"]))
            else:
                config.port_object_groups.append(CiscoFTDPortObjectGroup(
                    **base, members=members, explicit_fields=["members"]))
            return True
        if data.get("refUuids") not in (None, []):
            return False
        if kind == "NetworkObject":
            ips = data.get("ip")
            # A numeric FQDN identifier is not itself a hostname. Retain an
            # explicit IP literal as partial evidence even when this metadata
            # is present, without asserting FQDN semantics.
            if not isinstance(ips, list) or len(ips) != 1:
                return False
            fqdn_id = data.get("fqdnId")
            has_marker = bool(re.fullmatch("[0-9]+", str(fqdn_id)))
            literal = _literal(ips[0], fqdn=has_marker)
            if literal is None:
                return False
            config.network_addresses.append(CiscoFTDNetworkAddress(
                **{**base, "source_attributes": {**base["source_attributes"],
                                               "native_type": _text(data.get("type")),
                                               "fqdn_id": fqdn_id if literal[1] == "FQDN" else None,
                                               **({"numeric_fqdn_marker": fqdn_id} if has_marker and literal[1] != "FQDN" else {}),
                                               "fqdn_reference_unverified": data.get("fqdnId") is not None}},
                value=literal[0], address_type=literal[1], explicit_fields=["value"]))
            return True
        protocol, port, code = (_text(data.get(key)) for key in ("protocol", "port", "code"))
        if protocol is None:
            return False
        config.protocol_port_objects.append(CiscoFTDProtocolPortObject(
            **{**base, "source_attributes": {**base["source_attributes"], "native_version": _text(data.get("version"))}},
            protocol=protocol, port=port, icmp_code=code,
            explicit_fields=[key for key, value in (("protocol", protocol), ("port", port),
                                                    ("icmp_code", code)) if value is not None]))
        return True
    if kind == "CloudCategory":
        mnemonic = _text(data.get("mnemonic"))
        if (not base["source_id"] or not mnemonic or not mnemonic.strip()
                or data.get("state") != "active" or _bool(data.get("deleted")) is not False
                or _bool(data.get("to_be_deleted")) is not False):
            return False
        config.url_categories.append(CiscoFTDURLCategory(
            **{**base, "name": mnemonic, "source_attributes": {
                **base["source_attributes"], "source_name_explicit": True,
                "native_type": kind, "mnemonic": mnemonic, "index": _text(data.get("index")),
                "description": _text(data.get("description"))}}))
        return True
    if kind == "SecurityZone":
        # The interfaceGroup discriminator is undocumented in this format.
        # A name alone cannot establish zone vs interface group.
        if _bool(data.get("interfaceGroup")) is not False:
            return False
        groups = data.get("interfaces")
        refs = None
        if isinstance(groups, list) and all(isinstance(group, dict) for group in groups):
            flattened = []
            for group in groups:
                items = group.get("interfaces")
                if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                    break
                sensor = _uuid(group.get("sensor_uuid"))
                for item in items:
                    ref = _reference(item.get("interface_uuid"))
                    if ref is None:
                        break
                    ref.source_attributes["device_id"] = sensor
                    if group.get("sensor_uuid") is not None and sensor is None:
                        ref.source_attributes["device_scope_unverified"] = True
                    flattened.append(ref)
                else:
                    continue
                break
            else:
                refs = flattened
        if refs is None:
            return False
        config.security_zones.append(CiscoFTDSecurityZone(
            **base, interfaces=refs, explicit_fields=["interfaces"]))
        return True
    if kind == "NGFWInterface":
        zone = _reference(data.get("securityZoneUuid"))
        interface_type = _text(data.get("interfaceType"))
        device_id = _uuid(data.get("deviceUuid"))
        config.device_interfaces.append(CiscoFTDDeviceInterface(
            **{**base, "source_attributes": {**base["source_attributes"],
                "physical_interface": _text(data.get("physicalInterface")),
                "vlan_tag": data.get("vlanTag") if type(data.get("vlanTag")) is int else None,
                "subinterface_id": data.get("subInterfaceId") if type(data.get("subInterfaceId")) is int else None,
                "mtu": data.get("mtu") if type(data.get("mtu")) is int else None,
                "sensor_policy_uuid": _uuid(data.get("sensorPolicyUuid")),
                "interface_group_uuids": [uid for value in data.get("interfaceGroupUuidList") or []
                                          if (uid := _uuid(value))]}},
            device_id=device_id, zone=zone, interface_type=interface_type,
            explicit_fields=[key for key, value in (("zone", zone), ("interface_type", interface_type))
                             if value is not None]))
        return True
    return False


def _selector(data, key):
    value = data.get(key)
    if isinstance(value, list):
        refs = _refs(value)
        return refs or None
    if not isinstance(value, dict):
        return None
    allowed = {"objects", "literals"} if key in {"sourceNetworks", "destNetworks", "sourcePorts", "services"} else {"objects"}
    if any(item not in (None, [], {}) for field, item in value.items() if field not in allowed):
        return None
    refs = _refs(value.get("objects", []))
    if refs is None:
        return None
    literals = value.get("literals", [])
    if not isinstance(literals, list):
        return None
    for literal in literals:
        if key in {"services", "sourcePorts"}:
            if not isinstance(literal, dict) or set(literal) - {"protocol", "port", "code", "name"}:
                return None
            parts = {k: v for k, v in literal.items() if v not in (None, "")}
            if not parts.get("protocol") or any(
                not isinstance(v, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", v) for v in parts.values()
            ):
                return None
            refs.append(CiscoFTDReference(value=parts, source_type="native-service-literal"))
            continue
        parsed = _literal(literal)
        if not parsed:
            return None
        refs.append(CiscoFTDReference(value=parsed[0], source_type=parsed[1]))
    return refs or None


def _rejection(kind, data):
    if kind in {"NetworkObject", "ServiceObject"}:
        group = _bool(data.get("isGroup"))
        if group is None:
            return "unknown_group_flag"
        if group and _refs(data.get("refUuids")) is None:
            return "invalid_group_references"
        if group:
            return "unsupported_group_literals"
        if data.get("refUuids") not in (None, []):
            return "unexpected_references"
        return "unsupported_literal" if kind == "NetworkObject" else "missing_protocol"
    if kind == "SecurityZone":
        return "unsupported_zone_shape"
    return "unsupported_shape"


def _object_fields(config, kind, data):
    """Describe fields actually projected for a successfully mapped object."""
    group = _bool(data.get("isGroup"))
    result = {"isGroup": group, "type": data.get("type")}
    if group:
        item = (config.network_groups if kind == "NetworkObject" else config.port_object_groups)[-1]
        result["refUuids"] = item.members
        if kind == "NetworkObject":
            result["ip"] = item.literal_members
    elif kind == "NetworkObject":
        item = config.network_addresses[-1]
        result["ip"] = item.value
        result["type"] = item.source_attributes.get("native_type")
        marker = item.source_attributes.get("fqdn_id")
        result["fqdnId"] = marker if marker is not None else item.source_attributes.get("numeric_fqdn_marker")
    else:
        item = config.protocol_port_objects[-1]
        result.update(protocol=item.protocol, port=item.port, code=item.icmp_code,
                      type=item.source_attributes.get("native_type"),
                      version=item.source_attributes.get("native_version"))
    return result


def _logging(data):
    result = {key: _bool(data[key]) for key in
            ("enabled", "beginning", "end", "files", "syslog", "snmp", "dc", "useGlobalLogging")
            if key in data and _bool(data[key]) is not None}
    severity = data.get("syslogSeverity")
    if type(severity) is int or isinstance(severity, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", severity):
        result["syslogSeverity"] = severity
    return result


def _native_rule_id(data):
    value = data.get("id") if isinstance(data, dict) else None
    return value if type(value) is int else None


def _selector_states(data):
    """Record source presence without treating missing or empty selectors as Any."""
    keys = ("sourceNetworks", "destNetworks", "sourcePorts", "services",
            "sourceZones", "destZones", "apps", "users", "urls",
            "sourceDynamicObjects", "destDynamicObjects", "ise", "destIse")
    def empty(value):
        return value in (None, [], {}, "") or isinstance(value, dict) and all(
            child in (None, [], {}, "") for child in value.values())

    return {key: ("ABSENT" if key not in data else "NULL" if data[key] is None
                  else "EMPTY" if empty(data[key]) else "PRESENT")
            for key in keys}


def _rule(base, data, policy, section, order, category=None):
    from .policy_evidence import rule_settings

    if (identifier := _native_rule_id(data)) is not None:
        base = {**base, "source_attributes": {**base["source_attributes"], "native_rule_id": identifier}}
    fields = {}
    disabled = _bool(data.get("disabled"))
    if disabled is not None:
        fields["enabled"] = not disabled
    action = _text(data.get("action"))
    if action is not None:
        fields["action"] = action
    if (comments := _text(data.get("comments"))) is not None:
        fields["comments"] = comments
    for source, target in SELECTORS.items():
        value = _selector(data, source)
        if value is not None:
            fields[target] = value
    logging = data.get("logging")
    if isinstance(logging, dict):
        for target, key in (("log_begin", "beginning"), ("log_end", "end")):
            value = _bool(logging.get(key))
            if value is not None:
                fields[target] = value
        fields["logging"] = _logging(logging)
    conditions = {"sourceDynamicObjects": "source_dynamic_objects", "destDynamicObjects": "destination_dynamic_objects",
                  "ise": "source_security_group_tags", "destIse": "destination_security_group_tags",
                  "users": "users"}
    for key, target in conditions.items():
        obj = data.get(key)
        if key in {"ise", "destIse"} and isinstance(obj, dict):
            refs = _refs(obj.get("security_group_tags"))
        else:
            refs = _selector(data, key)
        if refs:
            fields[target] = refs
    for target, keys in (("intrusion_policy", ("snort3IpsPolicy", "ipsPolicy")),
                         ("variable_set", ("varset",)), ("file_policy", ("filePolicy",))):
        refs = [_reference(data.get(key)) for key in keys]
        if (ref := next((ref for ref in refs if ref is not None), None)) is not None:
            fields[target] = ref
    apps = data.get("apps")
    if isinstance(apps, list):
        filters = []
        for app in apps:
            if not isinstance(app, dict) or app.get("type") != "filter":
                continue
            attrs = {field: [v for v in app[field] if type(v) is int or
                              isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v)]
                     for field in ("types", "risks", "productivities", "categories")
                     if isinstance(app.get(field), list)}
            tags = app.get("tags")
            if isinstance(tags, list):
                attrs["tags"] = [{"id": tag["tagId"], "type": _text(tag.get("tagType"))}
                                 for tag in tags if isinstance(tag, dict) and type(tag.get("tagId")) is int]
            if any(attrs.values()):
                filters.append(CiscoFTDReference(source_type="filter", value=attrs))
        if filters:
            fields["inline_application_filters"] = filters
        for source_type, target in (("app", "applications"), ("filter", "application_filters")):
            selected = [CiscoFTDReference(value=_text(app.get("value")), source_type=source_type)
                        for app in apps if isinstance(app, dict) and app.get("type") == source_type
                        and _text(app.get("value"))]
            if selected:
                fields[target] = selected
    urls = data.get("urls")
    if isinstance(urls, dict):
        url_data = {}
        for key in ("objects", "lists"):
            if (refs := _refs(urls.get(key))) is not None:
                url_data[key] = [ref.source_id for ref in refs]
        if isinstance(urls.get("literals"), list):
            url_data["literals"] = [value for value in urls["literals"] if archived_url_literal(value)]
        categories = []
        for entry in urls.get("categories") if isinstance(urls.get("categories"), list) else []:
            if isinstance(entry, dict) and (ref := _reference(entry.get("category"))):
                categories.append(ref)
                url_data.setdefault("categories", []).append({
                    "category": ref.source_id, "reputation": _text(entry.get("reputation"))})
        if categories:
            fields["url_categories"] = categories
        if url_data:
            fields["urls"] = url_data
    times = data.get("timeRange")
    if isinstance(times, list) and len(times) == 1 and (ref := _reference(times[0])):
        fields["time_range"] = ref
    if (refs := _selector(data, "vlanTags")):
        fields["vlan_tags"] = refs
    # Preserve the presence of unsupported conditions, not arbitrary values
    # that may contain secrets or unverified semantics.
    unmapped = sorted(key for key in (
        "sourceNetworks", "destNetworks", "sourceZones", "destZones",
        "sourcePorts", "services", "apps", "urls", "timeRange", "users",
        "sourceDynamicObjects", "destDynamicObjects", "ise", "destIse",
        "vlanTags", "ipsPolicy", "snort3IpsPolicy", "filePolicy", "varset",
        "sourceTunnelTags", "orig_client_networks", "comments"
    ) if data.get(key) not in (None, [], {})
    and not (isinstance(data[key], dict) and all(v in (None, [], {}) for v in data[key].values()))
    and (
        (key in SELECTORS and SELECTORS[key] not in fields)
        or key in conditions and conditions[key] not in fields
        or key in {"ise", "destIse"} and isinstance(data[key], dict) and any(
            v for k, v in data[key].items() if k != "security_group_tags")
        or key in {"sourceTunnelTags", "orig_client_networks"}
        or key in {"ipsPolicy", "snort3IpsPolicy", "filePolicy", "varset"} and not _uuid(data[key])
        or key == "comments" and "comments" not in fields
          or key == "apps" and (not isinstance(data[key], list) or any(
              not isinstance(app, dict) or app.get("type") not in {"app", "filter"} for app in data[key]))
        or key == "timeRange" and "time_range" not in fields
        or key == "vlanTags" and "vlan_tags" not in fields
          or key == "urls" and ("urls" not in fields and "url_categories" not in fields
              or isinstance(urls, dict) and isinstance(urls.get("literals"), list)
              and len(url_data.get("literals", [])) != len(urls["literals"]))
    ))
    native_settings = rule_settings(data)
    return CiscoFTDAccessControlRule(
        **base, policy_id=policy.source_id, policy_name=policy.name,
        section=section, category=category, position=order, collection_order=order,
        explicit_fields=list(fields),
        raw_extra={"backup_unverified_condition_fields": unmapped,
                   "backup_selector_states": _selector_states(data),
                   "backup_selector_semantics_verified": False,
                   **({"native_rule_settings": native_settings} if native_settings else {})},
        **fields)


def _policy_settings(config, base, policy, data, counts):
    from .policy_evidence import policy_settings, pseudo_rules

    if native := policy_settings(data):
        policy.raw_extra["native_policy_settings"] = native
    advanced = data.get("advanced")
    si = data.get("securityIntelligence")
    children = {**base, "source_id": None, "policy_id": policy.source_id, "policy_name": policy.name}
    if isinstance(advanced, dict) or isinstance(si, dict):
        advanced = advanced if isinstance(advanced, dict) else {}
        nap = advanced.get("networkAnalysis")
        for field, value in (
            ("prefilter_policy", advanced.get("prefilterPolicy")),
            ("identity_policy", advanced.get("identityPolicy")),
            ("network_analysis_policy", nap.get("default_nap") if isinstance(nap, dict) else None),
            ("dns_policy", si.get("dnsPolicy") if isinstance(si, dict) else None),
        ):
            nested = _reference(value)
            direct = getattr(policy, field)
            if nested and direct and direct.source_id != nested.source_id:
                counts["conflicting_policy_association"] += 1
                policy.raw_extra.setdefault("conflicting_associations", {})[field] = [direct.source_id, nested.source_id]
                setattr(policy, field, None)
            elif nested:
                setattr(policy, field, nested)
    if isinstance(si, dict) and si:
        extra = {}
        for key in ("networkWhitelist", "networkBlacklist", "urlWhitelist", "urlBlacklist", "fileBlacklist"):
            group = si.get(key)
            if isinstance(group, dict):
                extra[key] = {field: [ref.source_id for ref in refs] for field in ("object", "list")
                              if (refs := _refs(group.get(field))) is not None}
                if isinstance(group.get("logging"), dict):
                    extra[key]["logging"] = _logging(group["logging"])
                entries = group.get("list")
                if isinstance(entries, list) and any(isinstance(row, dict) for row in entries):
                    members = []
                    for row in entries:
                        if not isinstance(row, dict) or not (uid := _uuid(row.get("uuid"))):
                            counts["unsupported_si_member"] += 1
                            continue
                        members.append({"uuid": uid, "zone": _uuid(row.get("zone")),
                                        "action": _text(row.get("action"))})
                    extra[key]["list"] = members
        if isinstance(si.get("dnsLogging"), dict):
            extra["dns_logging"] = _logging(si["dnsLogging"])
        if (pseudo := pseudo_rules(si.get("pseudoRules"))) is not None:
            extra["pseudo_rules"] = pseudo
        if (dns := _uuid(si.get("dnsPolicy"))):
            extra["dnsPolicy"] = dns
        config.security_intelligence_policies.append(CiscoFTDSecurityIntelligencePolicy(**children, raw_extra=extra))
    logging = data.get("logging")
    if isinstance(logging, dict) and logging:
        settings = {"severity": _text(logging.get("severity")), "syslogServer": _uuid(logging.get("syslogServer")),
                    "usePlatformSettingSyslog": _bool(logging.get("usePlatformSettingSyslog"))}
        for key, prefix in (("fileMalware", "fileMalware"), ("ipsPolicy", "ipsPolicy")):
            nested = logging.get(key)
            if not isinstance(nested, dict):
                continue
            settings[f"{key}.useGlobalLogging"] = _bool(nested.get("useGlobalLogging"))
            if uid := _uuid(nested.get(prefix + "SyslogServer")):
                settings[f"{key}.syslogServer"] = uid
            severity = nested.get(prefix + "SyslogSeverity")
            if type(severity) is int or isinstance(severity, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", severity):
                settings[f"{key}.syslogSeverity"] = severity
        config.access_control_logging_settings.append(CiscoFTDAccessControlLoggingSetting(
            **children, raw_extra={k: value for k, value in settings.items() if value is not None}))


def _project_policies(config, policies, rules, counts):
    used = {}
    for base, data in policies:
        policy = CiscoFTDAccessControlPolicy(**base)
        policy.description = _text(data.get("description"))
        policy.inherit = _bool(data.get("inherit"))
        for field, key in (("base_policy", "basePolicy"), ("prefilter_policy", "prefilterPolicy"),
                           ("network_analysis_policy", "networkAnalysisPolicy"),
                           ("decryption_policy", "decryptionPolicy"), ("dns_policy", "dnsPolicy"),
                           ("identity_policy", "identityPolicy")):
            if (ref := _reference(data.get(key))) is not None:
                setattr(policy, field, ref)
        _policy_settings(config, base, policy, data, counts)
        default = data.get("defaultRule")
        if (identifier := _native_rule_id(default)) is not None:
            policy.source_attributes["default_settings"] = {"native_rule_id": identifier}
        if isinstance(default, dict) and (action := _text(default.get("action"))):
            policy.default_action = CiscoFTDReference(value=action, source_type="action")
            settings = policy.source_attributes.get("default_settings", {})
            if isinstance(default.get("logging"), dict):
                settings["logging"] = _logging(default["logging"])
            for key in ("ipsPolicy", "snort3IpsPolicy", "filePolicy", "varset"):
                if uid := _uuid(default.get(key)):
                    settings[key] = uid
            policy.source_attributes["default_settings"] = settings
            config.access_control_default_actions.append(CiscoFTDAccessControlDefaultAction(
                **{**base, "source_id": None, "name": None}, policy_id=policy.source_id, action=action,
                raw_extra=settings))
        sections = data.get("ruleSets")
        if isinstance(sections, list):
            policy.rules = []
            position = 0
            seen_rule_ids = set()
            for section in sections:
                if not isinstance(section, dict) or not isinstance(section.get("rules"), list):
                    counts["unrecognized_policy_section"] += 1
                    continue
                for ref in section["rules"]:
                    position += 1
                    uid = _uuid(ref)
                    matches = rules.get(uid, ()) if uid else ()
                    if len(matches) != 1:
                        counts["unresolved_ordered_rule"] += 1
                        continue
                    if uid in seen_rule_ids:
                        counts["duplicate_ordered_rule_reference"] += 1
                    seen_rule_ids.add(uid)
                    rbase, rdata = matches[0]
                    policy.rules.append(_rule(rbase, rdata, policy, _text(section.get("name")), position,
                                              _text(section.get("type"))))
                    used[uid] = policy.rules[-1]
        else:
            counts["unrecognized_policy_order"] += 1
        if default is not None and policy.default_action is None:
            counts["unmapped_default_rule"] += 1
        config.access_control_policies.append(policy)
    counts["unassigned_rule_records"] += sum(len(items) for uid, items in rules.items() if uid not in used)
    return used


def profile_deployment_identity(rows, archive_id, revision):
    """Use the same identity checks as full mapping without creating typed objects."""
    metadata = DeploymentMetadata()
    context = f"archive:{archive_id}/revision:{revision}"
    for table, row_id, kind, data in rows:
        if data is not None and (base := _base(row_id, data, table, context)) is not None:
            metadata.observe(kind, data, base["source_id"])
    return metadata.project()


def map_deployment(rows, archive_id: str, revision: str, *, deployment_accounting=None) -> CiscoFTDConfig:
    from .inspection import link_prefilter_rules, project_inspection

    context = f"archive:{archive_id}/revision:{revision}"
    config = CiscoFTDConfig(input_source_type=FORMAT, source_plane=PLANE, source_metadata={
        "source": FORMAT, "archive_id": archive_id, "revision": revision,
        "configuration_state": "ARCHIVED_UNVERIFIED",
        "coverage": {area: {"status": "PARTIAL" if area in {"objects", "acp", "zones", "interfaces"} else "UNAVAILABLE",
                            "reason": "Archived snapshot; native field and deployment semantics not yet verified"}
                     for area in ("objects", "acp", "zones", "interfaces", "routing", "nat", "vpn", "management", "ha")}
    })
    counts = Counter()
    coverage = FieldCoverage()
    accounting = {}

    def account(kind, outcome, reason=None, *, payload, rule=None, emitted=None):
        coverage.observe(kind, payload, outcome == "mapped", rule, emitted)
        entry = accounting.setdefault(kind, {"discovered": 0, "mapped": 0, "rejected": 0,
                                              "unsupported": 0, "reasons": {}})
        entry[outcome] += 1
        if reason:
            entry["reasons"][reason] = entry["reasons"].get(reason, 0) + 1

    policies = []
    rules = defaultdict(list)
    metadata = DeploymentMetadata()
    for table, row_id, kind, data in rows:
        entry = accounting.setdefault(kind, {"discovered": 0, "mapped": 0, "rejected": 0,
                                             "unsupported": 0, "reasons": {}})
        entry["discovered"] += 1
        if data is None or (base := _base(row_id, data, table, context)) is None:
            counts["invalid_or_unidentified_record"] += 1
            account(kind, "rejected", "invalid_or_unidentified_record", payload=data)
            continue
        metadata.observe(kind, data, base["source_id"])
        emitted = None
        if kind == "NGFWPolicy":
            emitted = {}
            _management(config, kind, base, data, emitted=emitted)
            account(kind, "mapped", payload=data, emitted=emitted)
            continue
        if kind in {"NGFWHA", "Domain"}:
            account(kind, "mapped", payload=data, emitted=metadata.ha_records[-1] if kind == "NGFWHA" else None)
            continue
        if kind == "FirewallPolicy":
            from .policy_evidence import policy_settings, pseudo_rules

            policies.append((base, data))
            emitted = policy_settings(data)
            si = data.get("securityIntelligence")
            if isinstance(si, dict) and (pseudo := pseudo_rules(si.get("pseudoRules"))) is not None:
                emitted["si_pseudo_rules"] = pseudo
            account(kind, "mapped", payload=data, emitted=emitted)
        elif kind == "FirewallRule":
            uid = base["source_id"]
            if uid:
                rules[uid].append((base, data))
            else:
                counts["unidentified_rule"] += 1
                account(kind, "rejected", "unidentified_rule", payload=data)
        elif project_inspection(config, kind, base, data):
            if kind in {"RuleClassification", "PKI_ExternalCA", "NetworkDiscovery"}:
                emitted = config.native_resources[-1].raw_extra
            elif kind == "IdentityRealm":
                realm = config.realms[-1]
                emitted = {
                    **realm.source_attributes,
                    "type": realm.realm_type,
                    "enabled": realm.enabled,
                    "baseDN": realm.base_dn,
                    "groupDN": realm.group_dn,
                    "groupAttribute": realm.group_attribute,
                    "adPrimaryDomain": realm.ad_primary_domain,
                    "included_groups": realm.included_groups,
                    "excluded_groups": realm.excluded_groups,
                    "included_users": realm.included_users,
                    "excluded_users": realm.excluded_users,
                }
            account(kind, "mapped", payload=data,
                    rule=config.prefilter_rules[-1] if kind == "PrefilterRule" else None,
                    emitted=emitted)
        elif not _project_object(config, kind, base, data, emitted=(emitted := {} if kind == "AlertConfig" else None)):
            counts[f"unmapped_{kind}"] += 1
            reason = _rejection(kind, data)
            if base["source_id"] and kind in {"NetworkObject", "NGFWInterface", "CloudCategory"}:
                config.source_metadata.setdefault("native_unmapped_definitions", []).append({
                    "source_id": base["source_id"], "domain_id": base["domain_id"],
                    "kind": kind, "group": _bool(data.get("isGroup")), "reason": reason,
                })
            counts[f"rejected_{kind}_{reason}"] += 1
            account(kind, "rejected" if kind in {"NetworkObject", "ServiceObject", "SecurityZone", "NGFWInterface"}
                    else "unsupported", reason, payload=data)
        elif kind == "CloudCategory":
            item = config.url_categories[-1]
            account(kind, "mapped", payload=data, emitted={"mnemonic": item.name, "description": item.source_attributes["description"],
                                                          "index": item.source_attributes.get("index")})
        else:
            if kind in {"NetworkObject", "ServiceObject"}:
                emitted = _object_fields(config, kind, data)
            elif kind in {"IPListObject", "DNSListObject", "URLListObject", "SHAListObject", "URLObject"}:
                emitted = config.native_resources[-1].raw_extra
            account(kind, "mapped", payload=data, emitted=emitted)
    used = _project_policies(config, policies, rules, counts)
    link_prefilter_rules(config)
    for uid, records in rules.items():
        for _, payload in records:
            account("FirewallRule", "mapped" if uid in used else "rejected",
                    None if uid in used else "unassigned_or_ambiguous_rule", payload=payload, rule=used.get(uid))
    if deployment_accounting:
        discovered = Counter()
        for table in deployment_accounting.values():
            discovered.update(table.get("type_counts", {}))
        for kind, total in discovered.items():
            entry = accounting.setdefault(kind, {"discovered": 0, "mapped": 0, "rejected": 0,
                                                 "unsupported": 0, "reasons": {}})
            remaining = total - entry["discovered"]
            if remaining > 0:
                entry["discovered"] += remaining
                entry["unsupported"] += remaining
                entry["reasons"]["type_not_mapped"] = remaining
    metadata_result = metadata.project()
    config.source_metadata["archived_device_evidence"] = metadata_result
    for area, records in (
        ("inspection", (*config.intrusion_policies, *config.network_analysis_policies,
                        *config.dns_policies, *config.prefilter_policies, *config.variable_sets)),
        ("identity", (*config.identity_policies, *config.realms)),
        ("management", config.management_settings),
        ("logging", config.access_control_logging_settings),
        ("security_intelligence", [item for item in config.native_resources
                                   if item.source_attributes.get("resource_type") in {"IPListObject", "DNSListObject", "URLListObject", "SHAListObject"}]),
        ("url_objects", [item for item in config.native_resources
                         if item.source_attributes.get("resource_type") == "URLObject"]),
    ):
        if records:
            config.source_metadata["coverage"][area] = {
                "status": "PARTIAL",
                "reason": "Recognized archived records only; assignments and operational state unverified",
            }
    if metadata_result["ha_records"]:
        config.source_metadata["coverage"]["ha"] = {
            "status": "PARTIAL", "reason": "Archived HA records; membership and operational state unverified"
        }
    config.source_metadata["mapping_issues"] = {key: count for key, count in counts.items() if count}
    config.source_metadata["field_shapes"] = dict(coverage.shapes)
    config.source_metadata["field_accounting"] = coverage.rows()
    config.source_metadata["record_accounting"] = accounting
    config.collection_metadata = CiscoFTDCollectionMetadata(
        status="PARTIAL", provided=True, parts=[
            CiscoFTDCollectionPart(name=name, status="PARTIAL", complete=False)
            for name in ("networkaddresses", "networkgroups", "protocolportobjects",
                         "portobjectgroups", "securityzones", "access_policies")
        ])
    config.unsupported_evidence = [{
        "source_path": "fmc-backup/source", "reason":
        "Experimental archived deployment subset; device identity, default actions, selectors, "
        "policy applicability, LINA and completeness are unverified. Not suitable for policy simulation or migration."
    }] + [{"source_path": "fmc-backup/mapping", "reason": f"{kind}: {count}"}
          for kind, count in counts.items() if count]
    return config
