"""Project only recognized archived FMC inspection shapes."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from ipaddress import ip_network
import re

from ...model import (
    CiscoFTDDNSPolicy, CiscoFTDDNSRule, CiscoFTDIdentityPolicy, CiscoFTDIntrusionPolicy,
    CiscoFTDNativeResource, CiscoFTDNetworkAnalysisPolicy, CiscoFTDPrefilterPolicy,
    CiscoFTDPrefilterRule, CiscoFTDRealm, CiscoFTDRealmUserGroup, CiscoFTDReference,
    CiscoFTDVariableSet,
)
from .mapper import _bool, _literal, _logging, _native_rule_id, _reference, _selector, _text, _uuid
from .metadata import safe_backup_description
from .url_values import archived_unverified_host_pattern, archived_url_literal

_LISTS = {"IPListObject", "URLListObject", "DNSListObject", "SHAListObject", "URLObject"}
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _list(value):
    return value if isinstance(value, list) else []


def _string_list(value, *, max_items=2048):
    if not isinstance(value, list):
        return None
    out = []
    for item in value[:max_items]:
        text = _text(item)
        if text:
            out.append(text)
    return out


def _safe_directory_configurations(value):
    """Allowlist safe AD/LDAP directory fields; redact passwords to presence flags."""
    if not isinstance(value, list):
        return None
    safe_entries = []
    for entry in value[:128]:
        if not isinstance(entry, dict):
            continue
        item = {}
        for key in ("hostname", "interface", "description"):
            if (val := _text(entry.get(key))) is not None:
                item[key] = val
        for key in ("port", "realmID", "auth_session_timeout", "active_auth_session_timeout",
                    "failed_auth_session_timeout", "guest_session_timeout", "ts_agent_session_timeout"):
            raw = entry.get(key)
            if type(raw) is int or isinstance(raw, str) and raw.isdecimal() and len(raw) <= 12:
                item[key] = int(raw) if isinstance(raw, str) else raw
        for key in ("enabled", "useRoutingToSelectInterface"):
            if (flag := _bool(entry.get(key))) is not None:
                item[key] = flag
        if "ldapPassword" in entry:
            item["ldap_password_configured"] = bool(entry.get("ldapPassword"))
        if "adJoinPassword" in entry:
            item["ad_join_password_configured"] = bool(entry.get("adJoinPassword"))
        if item:
            safe_entries.append(item)
    return safe_entries


def _project_identity_realm(config, base, data):
    attrs = {**base["source_attributes"], "source_plane": "ftd_deployment_db"}
    for key in ("auth_session_timeout", "active_auth_session_timeout", "failed_auth_session_timeout",
                "guest_session_timeout", "ts_agent_session_timeout", "updateInterval", "updateHours", "realmID"):
        value = data.get(key)
        if type(value) is int or isinstance(value, str) and value.isdecimal() and len(value) <= 12:
            attrs[key] = value
    for key in ("use_for_rua", "enable_ruadownload"):
        if (flag := _bool(data.get(key))) is not None:
            attrs[key] = flag
    if (bind_user := _text(data.get("ldapUsername"))) is not None:
        attrs["ldapUsername"] = bind_user
    if (ad_user := _text(data.get("adJoinUsername"))) is not None and ad_user.lower() != "none":
        attrs["adJoinUsername"] = ad_user
    if "ldapPassword" in data:
        attrs["ldap_password_configured"] = bool(data.get("ldapPassword"))
    if "adJoinPassword" in data:
        attrs["ad_join_password_configured"] = bool(data.get("adJoinPassword"))
    directories = _safe_directory_configurations(data.get("directory_configurations"))
    if isinstance(data.get("directory_configurations"), list):
        attrs["directory_count"] = len(data["directory_configurations"])
    included_groups = _string_list(data.get("included_groups"))
    excluded_groups = _string_list(data.get("excluded_groups"))
    included_users = _string_list(data.get("included_users"))
    excluded_users = _string_list(data.get("excluded_users"))
    if included_groups is not None:
        attrs["included_group_count"] = len(included_groups)
    realm = CiscoFTDRealm(
        **{**base, "source_attributes": attrs},
        realm_type=_text(data.get("type")),
        enabled=_bool(data.get("enabled")),
        hidden=_bool(data.get("hidden")),
        description=safe_backup_description(data.get("description")),
        base_dn=_text(data.get("baseDN")),
        group_dn=_text(data.get("groupDN")),
        group_attribute=_text(data.get("groupAttribute")),
        ad_primary_domain=_text(data.get("adPrimaryDomain")),
        directory_configurations=directories,
        included_groups=included_groups,
        excluded_groups=excluded_groups,
        included_users=included_users,
        excluded_users=excluded_users,
    )
    config.realms.append(realm)
    if included_groups:
        realm_ref = CiscoFTDReference(
            source_id=base.get("source_id"),
            name=base.get("name"),
            source_type="IdentityRealm",
        )
        seen = set()
        for group_name in included_groups:
            if group_name in seen:
                continue
            seen.add(group_name)
            config.realm_user_groups.append(CiscoFTDRealmUserGroup(
                name=group_name,
                source_id=f"{base.get('source_id') or base.get('name') or 'realm'}:group:{group_name}",
                source_plane=base.get("source_plane") or "fmc-backup",
                source_context=base.get("source_context"),
                domain_id=base.get("domain_id"),
                device_id=base.get("device_id"),
                realm=realm_ref,
                for_policy=True,
                source_attributes={
                    "source_plane": "ftd_deployment_db",
                    "realm_name": base.get("name"),
                    "realm_type": realm.realm_type,
                    "membership_filter": "included",
                },
            ))
    return True


def _rule_fields(data, *, include_ports=False, unsupported=None):
    fields = {}
    selectors = [
        ("source_zones", "sourceZones"), ("destination_zones", "destZones"),
        ("source_networks", "sourceNetworks"), ("destination_networks", "destNetworks"),
        ("vlan_tags", "vlanTags"),
    ]
    if include_ports:
        selectors.extend([("source_ports", "sourcePorts"), ("destination_ports", "services")])
    for target, source in selectors:
        if (refs := _selector(data, source)) is not None:
            fields[target] = refs
        elif unsupported is not None and data.get(source) not in (None, [], {}):
            value = data[source]
            if not isinstance(value, dict) or any(v not in (None, [], {}) for v in value.values()):
                unsupported.append(source)
    return fields


def _prefilter_default_settings(data):
    """Retain explicit default-rule fields without treating empty selectors as Any."""
    if not isinstance(data, dict):
        return {}
    result = {}
    if (identifier := _native_rule_id(data)) is not None:
        result["native_rule_id"] = identifier
    if (action := _text(data.get("action"))) is not None:
        result["action"] = action
    for key in ("disabled", "biDirectional", "generateMirrorRule"):
        if (flag := _bool(data.get(key))) is not None:
            result[key] = flag
    if (uid := _uuid(data.get("tunnelTag"))) is not None:
        result["tunnelTag"] = uid
    if isinstance(data.get("logging"), dict):
        result["logging"] = _logging(data["logging"])
    unsupported = []
    fields = _rule_fields(data, include_ports=True, unsupported=unsupported)
    result["selectors"] = {key: [ref.model_dump(exclude_none=True) for ref in refs]
                           for key, refs in fields.items()}
    result["selector_states"] = {key: ("ABSENT" if key not in data else "NULL" if data[key] is None
                                     else "EMPTY" if data[key] in ([], {}) or
                                     isinstance(data[key], dict) and all(v in (None, [], {})
                                                                        for v in data[key].values())
                                     else "PRESENT")
                                for key in ("sourceZones", "destZones", "sourceNetworks", "destNetworks",
                                            "sourcePorts", "services", "vlanTags")}
    result["unsupported_selectors"] = unsupported
    return result


def _safe_list(kind, data):
    # File hashes and unverified list encodings are never copied into reports.
    key = {"IPListObject": "ipStr", "URLListObject": "entryStr", "DNSListObject": "entryStr",
           "URLObject": "url"}.get(kind)
    if kind == "SHAListObject":
        return {"entries": [], "entry_count_observed": None, "source_state": "EXCLUDED",
                "entries_complete": False, "wildcard_matching_verified": None}
    value = data.get(key) if key else None
    if isinstance(value, str) and not value.strip():
        values = []
    elif isinstance(value, str):
        values = re.split(r"[,;\r\n]+", value)
    elif isinstance(value, list):
        values = value
    else:
        values = []
    accepted, host_patterns = [], []
    for position, item in enumerate(values[:4096], 1):
        if not isinstance(item, str) or len(item) > 2048:
            continue
        if kind == "URLObject" and item != item.strip():
            continue
        item = item.strip()
        if kind == "IPListObject":
            try:
                ip_network(item, strict=False)
            except ValueError:
                continue
        elif kind == "URLObject" and archived_url_literal(item):
            pass
        elif kind == "URLObject" and archived_unverified_host_pattern(item):
            host_patterns.append({"position": position, "value": item})
            continue
        elif not re.fullmatch(r"(?:https?://)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?:/[A-Za-z0-9_./-]*)?", item):
            continue
        accepted.append(item)
    source_state = ("ABSENT" if key not in data else "NULL" if value is None else
                    "EMPTY" if not values and isinstance(value, (str, list)) else
                    "UNVERIFIED_FORMAT" if not isinstance(value, (str, list)) else "PRESENT")
    return {"entries": accepted, **({"unverified_host_patterns": host_patterns} if host_patterns else {}),
            "entry_count_observed": len(values),
            "source_state": source_state,
            "entries_complete": bool(key and isinstance(value, (str, list))
                                     and len(accepted) == len(values) <= 4096),
            "wildcard_matching_verified": False if any("*" in x for x in accepted) else None}


def _discovery_rules(rules):
    # Bound the whole projection, including selectors, for a single native record.
    projected, remaining = [], 4096
    for position, rule in enumerate(rules[:4096], 1):
        if not isinstance(rule, dict):
            continue
        action = rule.get("action")
        action_value = action.get("action") if isinstance(action, dict) else action
        item = {"position": position, "uuid": _uuid(rule.get("uuid")),
                "action": action_value if type(action_value) is int else None,
                "description": safe_backup_description(rule.get("description"))}
        if isinstance(action, dict) and isinstance(action.get("objects"), dict):
            item["action_object_field_count"] = len(action["objects"])
        for key in ("networks", "zones", "destPorts", "srcPorts"):
            if isinstance(rule.get(key), list):
                item[key + "_count"] = len(rule[key])
        if isinstance(rule.get("networks"), list):
            networks = []
            for index, entry in enumerate(rule["networks"][:remaining], 1):
                if not isinstance(entry, dict):
                    continue
                if entry.get("type") == "literal" and (literal := _literal(entry.get("value"))):
                    networks.append({"position": index, "type": "literal",
                                     "value": literal[0], "literal_type": literal[1]})
                elif entry.get("type") == "object" and (uid := _uuid(entry.get("value"))):
                    networks.append({"position": index, "type": "object", "uuid": uid})
            remaining -= min(len(rule["networks"]), remaining)
            item["networks"] = networks
            item["networks_unverified_count"] = len(rule["networks"]) - len(networks)
        projected.append(item)
    return projected


def _certificate_date(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    match = re.fullmatch(r"([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4}) (GMT|UTC)", value)
    try:
        if match:
            month, day, hour, minute, second, year, _ = match.groups()
            datetime(int(year), _MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second))
        else:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value


def _external_ca_metadata(data):
    """Read public certificate metadata only. Never retain certificate or key bodies."""
    from .policy_evidence import native_token

    result = {}
    for key in ("email", "issuer_country", "issuer_locality", "issuer_org", "issuer_ou", "issuer_state",
                "subject_country", "subject_locality", "subject_org", "subject_ou", "subject_state"):
        if (value := safe_backup_description(data.get(key))) is not None:
            result[key] = value
    for key in ("fingerprint_sha1", "public_key_sha1"):
        if key in data:
            value = data[key]
            result[key + "_present"] = isinstance(value, str) and bool(value.strip())
    for key in ("issuer_dn", "issuer_cn", "subject_dn", "subject_cn"):
        if (value := _text(data.get(key))) is not None:
            result[key] = value
    for key in ("version", "State", "Action"):
        if (value := native_token(data.get(key))) is not None:
            result[key] = value
    version = data.get("version")
    if isinstance(version, str) and re.fullmatch(r"[0-9]{1,3} \(0x[0-9a-fA-F]{1,4}\)", version):
        result["version"] = version
    serial = data.get("serial_number")
    if isinstance(serial, str):
        serial = serial.strip()
    if isinstance(serial, str) and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F](?:[0-9a-fA-F :]{0,158}[0-9a-fA-F])?", serial):
        result["serial_number"] = serial
    cert = data.get("cert")
    if not isinstance(cert, str) or len(cert) > 65536:
        return result
    if not re.fullmatch(r"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*", cert):
        return result
    from cryptography import x509
    try:
        parsed = x509.load_pem_x509_certificate(cert.encode("ascii"))
        details = {
            "subject": parsed.subject.rfc4514_string(),
            "issuer": parsed.issuer.rfc4514_string(),
            "serial_hex": format(parsed.serial_number, "X"),
            "not_valid_before": parsed.not_valid_before_utc.isoformat(),
            "not_valid_after": parsed.not_valid_after_utc.isoformat(),
            "signature_oid": parsed.signature_algorithm_oid.dotted_string,
        }
        try:
            details["is_ca"] = parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            pass
        result["certificate_metadata"] = {key: value for key, raw in details.items()
                                          if (value := _text(raw) if isinstance(raw, str) else raw) is not None}
    except (ValueError, UnicodeError):
        pass
    return result


def _discovery_advanced(data):
    """Retain explicit native discovery settings without interpreting state codes."""
    result = {}
    specs = {
        "iocSettings": ("state",),
        "vulnerabilitiesForImpactAssessment": ("useThirdPartyVulnMapping", "useNetDiscovVulnMapping"),
        "networkDiscoveryDataStorageSettings": (
            "dropDuplicateNetflowEvents", "hostTimeout", "serviceTimeout",
            "hostLimitReachedAction", "clientAppTimeout",
        ),
        "entityLimits": ("MaxPayloads", "MaxHostClientApps", "MaxHostServices", "MaxHostServiceInfo"),
        "general": ("captureBanners", "updateInterval"),
    }
    if not isinstance(data, dict):
        return result
    for section, keys in specs.items():
        source = data.get(section)
        if not isinstance(source, dict):
            continue
        values = {}
        for key in keys:
            value = source.get(key)
            if type(value) is int and -(2**31) <= value < 2**32:
                values[key] = value
            elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
                values[key] = value
        if section == "iocSettings" and isinstance(source.get("rules"), list):
            values["rule_count"] = len(source["rules"])
        if values:
            result[section] = values
    logging = data.get("loggingConfig")
    if isinstance(logging, dict):
        counts = {key + "_count": len(logging[key])
                  for key in ("networkDiscoveryLogging", "hostInputEventLogging")
                  if isinstance(logging.get(key), list)}
        if counts:
            result["loggingConfig"] = counts
    return result


def _resource_details(kind, data):
    # Only explicit metadata. Never copy certificate bodies, keys, file hashes or user identifiers.
    if kind in {"IntrusionLayer", "IntrusionPDL"}:
        from .intrusion_layers import layer_coverage, layer_settings, layer_variables
        from .intrusion_rule_evidence import layer_reference_evidence, link_pdl_state_sources, rule_state_evidence

        details = {"description": safe_backup_description(data.get("desc"))}
        if uid := _uuid(data.get("owner")):
            details["native_owner_uuid"] = uid
        for key in ("mode", "shared", "read_only"):
            if type(data.get(key)) is int:
                details[key] = data[key]
        for key in ("advanced_configs", "rule_configs", "variables", "targets", "layer_info"):
            if isinstance(data.get(key), dict):
                details[key + "_field_count"] = len(data[key])
        if (states := rule_state_evidence(kind, data.get("rule_configs"))) is not None:
            details["rule_states"] = states
        if (layers := layer_reference_evidence(data.get("layer_info"))) is not None:
            details["layer_references"] = layers
        if kind == "IntrusionPDL" and "rule_states" in details:
            link_pdl_state_sources(details["rule_states"], details.get("layer_references"))
        advanced = data.get("advanced_configs")
        settings = layer_settings(advanced)
        if settings:
            details["advanced_settings"] = settings
        if settings is not None:
            details["advanced_settings_coverage"] = layer_coverage(advanced, settings)
        if variables := layer_variables(data.get("variables")):
            details["variable_scopes"] = variables
        if isinstance(data.get("dependencies"), list):
            deps = data["dependencies"]
            details["dependency_ids"] = [uid for item in deps[:4096] if (uid := _uuid(item))]
            details["dependency_count"] = len(deps)
        return details
    if kind == "FileList":
        details = {"type": _text(data.get("type")), "sourcefire_provided": _bool(data.get("sourcefire_provided"))}
        for key in ("lists", "files"):
            if isinstance(data.get(key), list):
                details[key + "_count"] = len(data[key])
        return details
    if kind == "RuleClassification":
        return {key: data[key] for key in ("priority", "ord", "read_only") if type(data.get(key)) is int} | {
            "class": _text(data.get("class")), "description": _text(data.get("description"))}
    if kind == "PKI_ExternalCA":
        algorithm = data.get("signature_algorithm")
        if not isinstance(algorithm, str) or not re.fullmatch(
            r"(?:sha(?:1|224|256|384|512)|md5)(?:With(?:RSAEncryption|RSA|ECDSA))?", algorithm, re.I
        ):
            algorithm = None
        return {**_external_ca_metadata(data), "valid_start_date": _certificate_date(data.get("valid_start_date")),
                "valid_end_date": _certificate_date(data.get("valid_end_date")),
                "signature_algorithm": algorithm, "is_cert_authority": _bool(data.get("is_cert_authority"))}
    if kind == "GeolocationConfiguration":
        master = data.get("master_list")
        details = {}
        if isinstance(master, dict):
            for key in ("geo_literals", "geo_objects"):
                values = master.get(key)
                if not isinstance(values, list):
                    continue
                details[key + "_count"] = len(values)
                accepted = []
                for value in values[:4096]:
                    token = (_uuid(value) if key == "geo_objects" else
                             value if isinstance(value, str) and re.fullmatch(r"[A-Za-z]{2}", value) else None)
                    if token:
                        accepted.append(token)
                details[key] = accepted
                details[key + "_unverified_count"] = len(values) - len(accepted)
        return details
    if kind == "URLReputation":
        details = {key: _text(data.get(key)) for key in ("min", "max", "unknown")}
        native_id = data.get("id")
        if isinstance(native_id, str) and re.fullmatch(r"[0-9]{1,12}", native_id):
            details["native_id"] = native_id
        return details
    if kind == "NetworkDiscovery":
        details = {}
        if "description" in data:
            details["description"] = safe_backup_description(data.get("description"))
        if isinstance(data.get("hrules"), list):
            details["rules"] = _discovery_rules(data["hrules"])
            details["rule_count"] = len(data["hrules"])
        users = data.get("userConfig")
        if isinstance(users, dict):
            details["user_config"] = {key: flag for key in ("imap", "sip", "ftp", "mdns", "http", "ldap", "pop3",
                                                             "captureFailedLoginAttempts")
                                      if (flag := _bool(users.get(key))) is not None}
        if advanced := _discovery_advanced(data.get("advancedConfig")):
            details["advanced_config"] = advanced
        identity = data.get("identityConfig")
        if isinstance(identity, dict):
            evidence = {}
            if isinstance(identity.get("sources"), list):
                evidence["source_count"] = len(identity["sources"])
            conflicts = identity.get("conflictSettings")
            if isinstance(conflicts, dict):
                for key in ("autoResolve", "generateConflict"):
                    value = conflicts.get(key)
                    if type(value) is int and -(2**31) <= value < 2**32:
                        evidence[key] = value
            if evidence:
                details["identity_config"] = evidence
        return details
    return None


def project_inspection(config, kind, base, data):
    if (details := _resource_details(kind, data)) is not None:
        config.native_resources.append(CiscoFTDNativeResource(
            **{**base, "source_attributes": dict(base["source_attributes"], resource_type=kind)}, raw_extra=details))
        return True
    if kind in {"Snort3IntrusionPolicy", "IntrusionPolicy", "Snort3NetworkAnalysisPolicy"}:
        from .intrusion_rule_evidence import policy_layer_evidence

        attrs = dict(base["source_attributes"], native_type=kind)
        if type(data.get("mode")) is int:
            attrs["native_mode"] = data["mode"]
        extra = {}
        if references := policy_layer_evidence(data):
            extra["native_layer_references"] = references
        parent = data.get("basePolicy")
        if (ref := _reference(parent)) is not None:
            extra["base_policy_id"] = ref.source_id
        elif (label := _text(parent)):
            extra["base_policy_label_unverified"] = label
        base = {**base, "source_attributes": attrs, "raw_extra": extra}
        if kind == "Snort3NetworkAnalysisPolicy":
            config.network_analysis_policies.append(CiscoFTDNetworkAnalysisPolicy(**{**base, "raw_extra": {**extra, "description": _text(data.get("description"))}}))
        else:
            config.intrusion_policies.append(CiscoFTDIntrusionPolicy(
                **base, description=_text(data.get("description")),
                snort_version="3" if kind == "Snort3IntrusionPolicy" else None,
                base_policy=_reference(parent)))
        return True
    if kind == "DNSPolicy":
        rules = None
        if isinstance(data.get("rules"), list):
            rules = []
            for position, rule in enumerate(data["rules"], 1):
                if not isinstance(rule, dict):
                    continue
                attrs = dict(base["source_attributes"], parent_policy_id=base["source_id"],
                             native_rule_id=rule.get("id") if type(rule.get("id")) is int else None)
                disabled = _bool(rule.get("disabled"))
                attrs["system_default"] = _bool(rule.get("systemDefault"))
                attrs["native_index"] = rule.get("idx") if type(rule.get("idx")) is int else None
                lists = [ref for v in _list(rule.get("dnsLists")) if (ref := _reference(v))]
                if isinstance(rule.get("dnsLists"), list):
                    attrs["unverified_list_count"] = len(rule["dnsLists"]) - len(lists)
                rules.append(CiscoFTDDNSRule(
                    name=_text(rule.get("name")), source_plane=base["source_plane"],
                    source_context=base["source_context"], source_attributes=attrs,
                    parent_policy_id=base["source_id"], parent_policy_name=base["name"],
                    position=position, collection_order=position, action=_text(rule.get("action")),
                    enabled=not disabled if disabled is not None else None, lists_feeds=lists or None, **_rule_fields(rule)))
        config.dns_policies.append(CiscoFTDDNSPolicy(
            **base, description=_text(data.get("description")), rules=rules,
            raw_extra={"pseudo_rules": [{"uuid": _uuid(row.get("uuid")), "name": _text(row.get("name")),
                                        **{key: row[key] for key in ("type", "id", "ruleIDX") if type(row.get(key)) is int}}
                                       for row in _list(data.get("pseudoRules")) if isinstance(row, dict)]}))
        return True
    if kind == "IdentityPolicy":
        from .policy_evidence import native_token, policy_settings

        settings = {}
        if (flag := _bool(data.get("isCaptiveRuleEnabled"))) is not None:
            settings["isCaptiveRuleEnabled"] = flag
        for key, maximum in (("redirect_port", 65535), ("max_login_attempts", 2147483647)):
            value = data.get(key)
            if type(value) is int and (1 if key == "redirect_port" else 0) <= value <= maximum:
                settings[key] = value
        if uid := _uuid(data.get("auth_cert")):
            settings["auth_cert"] = uid
        elif isinstance(data.get("auth_cert"), str):
            settings["auth_cert_present"] = bool(data["auth_cert"])
        # Page content and directory filters can contain sensitive information.
        if uid := _uuid(data.get("mapping_filter")):
            settings["mapping_filter"] = uid
        for key in ("active_auth_page", "html_active_auth_response", "mapping_filter"):
            if key in settings:
                continue
            if isinstance(data.get(key), str):
                settings[key + "_present"] = bool(data[key])
        if "geoBlocking" in data:
            geo = policy_settings({"geoBlocking": data["geoBlocking"]}).get("geoBlocking")
            if geo is not None:
                settings["geoBlocking"] = geo
        categories = []
        for category_position, category in enumerate(_list(data.get("categories")), 1):
            if not isinstance(category, dict):
                continue
            rules = []
            for position, rule in enumerate(_list(category.get("rules")), 1):
                if not isinstance(rule, dict):
                    continue
                unsupported = []
                fields = _rule_fields(rule, include_ports=True, unsupported=unsupported)
                rules.append({"position": position, "unsupported_selectors": unsupported,
                              "id": rule.get("id") if type(rule.get("id")) is int else _uuid(rule.get("id")),
                              "name": _text(rule.get("name")), "action": _text(rule.get("action")),
                              "disabled": _bool(rule.get("disabled")),
                              "selectors": {key: [r.model_dump(exclude_none=True) for r in refs]
                                            for key, refs in fields.items()}})
            permission = category.get("permission")
            permission = permission if type(permission) is int else native_token(permission)
            categories.append({"position": category_position, "name": _text(category.get("name")), "type": _text(category.get("type")),
                               "permission": permission, "rules": rules})
        config.identity_policies.append(CiscoFTDIdentityPolicy(
            **{**base, "raw_extra": {"categories": categories, "native_settings": settings,
                                     "description": safe_backup_description(data.get("description"))}}))
        return True
    if kind == "PrefilterPolicy":
        sections = []
        for section_number, section in enumerate(_list(data.get("ruleSets")), 1):
            if isinstance(section, dict) and isinstance(section.get("rules"), list):
                sections.append({"name": _text(section.get("name")), "position": section_number,
                                 "rules": [_uuid(r) for r in section["rules"]]})
        default = data.get("defaultRule")
        if (identifier := _native_rule_id(default)) is not None:
            base["source_attributes"]["default_rule_id"] = identifier
        config.prefilter_policies.append(CiscoFTDPrefilterPolicy(
            **{**base, "raw_extra": {"rule_sets": sections,
                                    "description": safe_backup_description(data.get("description")),
                                    "default_action": _text(default.get("action")) if isinstance(default, dict) else None,
                                    "default_settings": _prefilter_default_settings(default)}}))
        return True
    if kind == "PrefilterRule":
        unsupported = []
        if (identifier := _native_rule_id(data)) is not None:
            base["source_attributes"]["native_rule_id"] = identifier
        if isinstance(data.get("logging"), dict):
            base["source_attributes"]["logging"] = _logging(data["logging"])
        fields = _rule_fields(data, include_ports=True, unsupported=unsupported)
        base["source_attributes"].update(disabled=_bool(data.get("disabled")), unsupported_selectors=unsupported)
        refs = [ref for values in fields.values() for ref in values]
        conditions = {key: [ref.model_dump(exclude_none=True) for ref in values]
                      for key, values in fields.items()}
        settings = {key: flag for key in ("biDirectional", "generateMirrorRule")
                    if (flag := _bool(data.get(key))) is not None}
        if (uid := _uuid(data.get("tunnelTag"))) is not None:
            settings["tunnelTag"] = uid
        if (comment := safe_backup_description(data.get("comments"))) is not None:
            settings["comments"] = comment
        config.prefilter_rules.append(CiscoFTDPrefilterRule(
            **base, action=_text(data.get("action")), conditions=conditions, references=refs,
            raw_extra={"native_rule_settings": settings}))
        return True
    if kind == "VariableSet":
        attrs = dict(base["source_attributes"], description=_text(data.get("description")),
                     is_default=_bool(data.get("is_default")),
                     is_deletable=_bool(data.get("is_deletable")),
                     sourcefire_provided=_bool(data.get("sourcefire_provided")),
                     variable_count=len(data["variables"]) if isinstance(data.get("variables"), dict) else None)
        config.variable_sets.append(CiscoFTDVariableSet(**{**base, "source_attributes": attrs, "raw_extra": {"variables": _variables(data.get("variables"))}}))
        return True
    if kind == "IdentityRealm":
        return _project_identity_realm(config, base, data)
    if kind in _LISTS:
        attrs = dict(base["source_attributes"], resource_type=kind)
        for key in ("entryCount", "needUpdate", "numOfIPv4", "numOfIPv6", "listType"):
            if type(data.get(key)) is int:
                attrs[key] = data[key]
        list_type = data.get("listType")
        if isinstance(list_type, str) and re.fullmatch(r"-?[0-9]{1,10}", list_type):
            attrs["listType"] = list_type
        for key in ("priority", "systemObject"):
            value = data.get(key)
            if isinstance(value, str) and value.casefold() in {"true", "false", "0", "1"}:
                attrs[key] = value
            elif type(value) in (bool, int) and value in (0, 1):
                attrs[key] = value
        extra = _safe_list(kind, data)
        if "md5Sum" in data:
            value = data["md5Sum"]
            extra["checksum_present"] = isinstance(value, str) and bool(value.strip())
        if kind == "URLObject":
            from .policy_evidence import native_token

            native_type = data.get("type")
            if type(native_type) is int or (native_type := native_token(native_type)) is not None:
                attrs["type"] = native_type
            extra["is_group"] = _bool(data.get("isGroup"))
            refs = data.get("refUuids")
            extra["member_ids"] = [uid for ref in refs if (uid := _uuid(ref))] if isinstance(refs, list) else None
            extra["member_reference_count"] = len(refs) if isinstance(refs, list) else None
            extra["unverified_member_count"] = (len(refs) - len(extra["member_ids"])
                                                 if isinstance(refs, list) else None)
        config.native_resources.append(CiscoFTDNativeResource(
            **{**base, "source_attributes": attrs, "raw_extra": extra}))
        return True
    return False


def link_prefilter_rules(config):
    rules = defaultdict(list)
    for rule in config.prefilter_rules:
        rules[rule.source_id].append(rule)
    owners = defaultdict(list)
    policy_ids = defaultdict(int)
    for policy in config.prefilter_policies:
        policy_ids[policy.source_id] += 1
        position = 0
        for section in policy.raw_extra.get("rule_sets", []):
            for uid in section["rules"]:
                position += 1
                if uid and policy.source_id:
                    owners[uid].append((policy, position, section["position"]))
    for uid, matches in rules.items():
        links = owners.get(uid, [])
        if len(matches) == len(links) == 1 and policy_ids[links[0][0].source_id] == 1:
            policy, position, section_position = links[0]
            if policy.domain_id and matches[0].domain_id and policy.domain_id != matches[0].domain_id:
                matches[0].source_attributes["assignment_status"] = "OUT_OF_SCOPE"
                continue
            matches[0].source_attributes["section_position"] = section_position
            matches[0].position = position
            matches[0].source_attributes.update(parent_policy_id=policy.source_id, parent_policy_name=policy.name)
        elif links:
            for rule in matches:
                rule.source_attributes["assignment_status"] = "AMBIGUOUS"


def _variables(data):
    result = []
    if not isinstance(data, dict):
        return result
    for variable in data.values():
        if not isinstance(variable, dict):
            continue
        item = {"name": _text(variable.get("name")), "type": _text(variable.get("type")),
                "overridden": _bool(variable.get("overridden"))}
        for key in ("default", "custom"):
            if not isinstance(variable.get(key), dict):
                continue
            item[key] = {}
            for direction in ("included", "excluded"):
                group = variable[key].get(direction)
                if not isinstance(group, dict):
                    continue
                target = item[key][direction] = {}
                for family in ("objects", "groups", "variables", "literals"):
                    values = group.get(family)
                    if not isinstance(values, list):
                        continue
                    safe = [v for v in values if isinstance(v, str) and (
                        _uuid(v) if family in {"groups", "objects"} else
                        re.fullmatch(r"\$?[A-Za-z_][A-Za-z0-9_]{0,127}", v) if family == "variables" else
                        re.fullmatch(r"[!0-9a-fA-F.:/-]{1,128}|any", v))]
                    target[family] = safe
                    if len(safe) != len(values):
                        target[family + "_omitted"] = len(values) - len(safe)
        result.append(item)
    return result


def add_inspection_overrides(config, rows):
    from ...model import CiscoFTDIntrusionRuleOverride

    policies = defaultdict(list)
    for policy in config.intrusion_policies:
        if policy.source_id:
            policies[policy.source_id].append(policy)
    stats = config.source_metadata["intrusion_override_counts"] = {"ips_rule_overrides": 0, "ips_rule_group_overrides": 0}
    for table, row in rows:
        if row is None:
            stats[table] = None
            continue
        stats[table] = stats.get(table, 0) + 1
        uid = _uuid(row.get("policy_uuid"))
        matches = policies.get(uid, [])
        parent = matches[0] if len(matches) == 1 else None
        extra = {"table": table, "assignment": "unique" if parent else "unverified"}
        for key in ("base_policy_uuid", "group_uuid"):
            if key in row:
                extra[key] = _uuid(row[key])
        for key in ("gid", "sid", "rev", "security_level", "rule_action", "group_state"):
            value = row.get(key)
            if type(value) is int or isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", value):
                extra[key] = value
        config.intrusion_rule_overrides.append(CiscoFTDIntrusionRuleOverride(
            source_plane="fmc-backup", source_context=f"archive:{config.source_metadata['archive_id']}/revision:{config.source_metadata['revision']}",
            parent_policy_id=uid, parent_policy_name=parent.name if parent else None,
            rule_id=str(extra["sid"]) if "sid" in extra else None, action=extra.get("rule_action"),
            state=extra.get("group_state"), raw_extra=extra))
        if parent:
            parent.source_attributes["override_count"] = parent.source_attributes.get("override_count", 0) + 1
