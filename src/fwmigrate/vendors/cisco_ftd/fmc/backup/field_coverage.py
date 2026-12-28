"""Selected deployment field outcomes. No dynamic labels or source values leave this module."""

from collections import defaultdict, Counter
import re

# Only direct assignments can be verified by extraction. Compound native structures
# need separate validation even when their containing record was emitted.
SPECS = {
    "NetworkObject": "ip isGroup refUuids fqdnId type",
    "ServiceObject": "protocol port code isGroup refUuids type version",
    "FirewallRule": "id action disabled comments sourceNetworks destNetworks sourceZones destZones sourcePorts services "
    "apps logging urls timeRange users vlanTags ipsPolicy snort3IpsPolicy filePolicy varset "
    "sourceDynamicObjects destDynamicObjects ise destIse sourceTunnelTags orig_client_networks safe_search "
    "safe_search_action http_hdr_inject http_hdr_name http_hdr_val",
    "FirewallPolicy": "description inherit ruleSets defaultRule logging advanced securityIntelligence basePolicy "
    "geoBlocking htmlResponses certVisibilityEnabled tlsFingerprintEnabled",
    "NGFWInterface": "securityZoneUuid interfaceType deviceUuid physicalInterface mtu vlanTag subInterfaceId "
    "interfaceGroupUuidList sensorPolicyUuid",
    "SecurityZone": "interfaces",
    "Domain": "parentUuid",
    "NGFWPolicy": "deviceUuid accessPolicy timezone mode defaultRouter isClustered isSnort3Enabled complianceMode automatic_application_bypass",
    "NGFWHA": "primary_device original_primary_device secondary_devices",
    "CloudCategory": "mnemonic description index state deleted to_be_deleted",
    "AlertConfig": "type enabled syslog",
    "NetworkDiscovery": "description hrules userConfig",
    "DNSPolicy": "description rules pseudoRules",
    "IdentityPolicy": "rules categories",
    "PrefilterPolicy": "rules ruleSets defaultRule",
    "PrefilterRule": "id logging action disabled sourceZones destZones sourceNetworks destNetworks sourcePorts services vlanTags",
    "VariableSet": "variables description is_default sourcefire_provided",
    "IdentityRealm": "type enabled auth_session_timeout active_auth_session_timeout failed_auth_session_timeout "
    "guest_session_timeout ts_agent_session_timeout updateInterval updateHours realmID use_for_rua enable_ruadownload "
    "baseDN groupDN groupAttribute adPrimaryDomain ldapUsername adJoinUsername included_groups excluded_groups "
    "included_users excluded_users directory_configurations",
    "FileList": "type sourcefire_provided lists files",
    "RuleClassification": "description class priority ord read_only",
    "PKI_ExternalCA": "type valid_start_date valid_end_date signature_algorithm is_cert_authority",
    "GeolocationConfiguration": "type",
    "URLReputation": "min max unknown",
    **{
        kind: "basePolicy description mode"
        for kind in (
            "IntrusionPolicy",
            "Snort3IntrusionPolicy",
            "Snort3NetworkAnalysisPolicy",
        )
    },
    **{
        kind: "type entryCount entryStr needUpdate ipStr numOfIPv4 numOfIPv6 listType url isGroup refUuids"
        for kind in (
            "IPListObject",
            "URLListObject",
            "DNSListObject",
            "SHAListObject",
            "URLObject",
        )
    },
}
FIELDS = {k: frozenset(v.split()) for k, v in SPECS.items()}
SELECTORS = dict(
    sourceNetworks="source_networks",
    destNetworks="destination_networks",
    sourceZones="source_zones",
    destZones="destination_zones",
    sourcePorts="source_ports",
    services="destination_ports",
)
SECRET = re.compile(
    "password|secret|token|credential|private.?key|community|pre.shared|passphrase|hash|psk",
    re.I,
)


RULE_TARGETS = {
    "id": "native_rule_id",
    **SELECTORS,
    "disabled": "enabled",
    "apps": "applications",
    "timeRange": "time_range",
    "vlanTags": "vlan_tags",
    "ipsPolicy": "intrusion_policy",
    "snort3IpsPolicy": "intrusion_policy",
    "varset": "variable_set",
    "filePolicy": "file_policy",
    "sourceDynamicObjects": "source_dynamic_objects",
    "destDynamicObjects": "destination_dynamic_objects",
    "ise": "source_security_group_tags",
    "destIse": "destination_security_group_tags",
}


class FieldCoverage:
    def __init__(self):
        self.counts = defaultdict(Counter)
        self.shapes = defaultdict(Counter)

    def observe(self, kind, data, mapped, rule=None, emitted=None):
        if not isinstance(data, dict):
            self.counts[kind + ".payload"]["Unavailable"] += 1
            return
        known = FIELDS.get(kind, ())
        for key in known:
            value = data.get(key)
            shape = ("absent" if key not in data else "null" if value is None else
                     "empty" if isinstance(value, (list, dict, str)) and not value else "populated")
            self.shapes[kind + "." + key][shape] += 1
        for key, value in data.items():
            if key in {"name", "uuid", "domainUuid"} or (key == "id" and key not in known) or (
                key not in known and SECRET.search(key)
            ):
                self.counts[kind + ".metadata_or_sensitive"]["Excluded"] += 1
                continue
            if key not in known:
                shape = ("null" if value is None else "empty" if isinstance(value, (str, list, dict))
                         and not value else "populated")
                self.shapes[kind + ".other"][shape] += 1
                status = "Unverified" if shape == "populated" and kind in {"FirewallRule", "CloudCategory"} else "Unsupported"
                self.counts[kind + ".other"][status] += 1
                continue
            status = "Unverified"
            if not mapped:
                status = "Unsupported"
            elif value is None:
                status = "Unavailable"
            elif kind == "CloudCategory" and key in {"state", "deleted", "to_be_deleted"}:
                status = "Validation only"
            elif kind in {"NetworkObject", "ServiceObject"} and emitted is not None:
                if key == "fqdnId":
                    status = "Partial" if emitted.get(key) is not None else "Unverified"
                elif key in emitted:
                    projected = emitted[key]
                    status = ("Not configured" if projected in ([], "") or
                              key == "ip" and value == [] and str(data.get("isGroup")).lower() in ("true", "1") else
                              "Unsupported" if projected is None else
                              "Partial" if key in {"ip", "refUuids"} and isinstance(projected, list) else "Extracted")
                elif key == "refUuids" and value == []:
                    status = "Not configured"
                else:
                    status = "Unverified"
            elif kind == "FirewallPolicy" and emitted is not None and key in {
                "advanced", "geoBlocking", "htmlResponses", "certVisibilityEnabled",
                "tlsFingerprintEnabled", "securityIntelligence",
            }:
                if key == "advanced":
                    status = "Partial" if any(k not in {"geoBlocking", "htmlResponses", "certVisibilityEnabled",
                                                        "tlsFingerprintEnabled", "si_pseudo_rules"} for k in emitted) else "Unverified"
                elif key == "securityIntelligence":
                    status = "Partial" if "si_pseudo_rules" in emitted else "Unverified"
                else:
                    status = "Partial" if key in emitted else "Unverified"
            elif (kind, key) in {("NetworkDiscovery", "hrules"), ("NetworkDiscovery", "userConfig"),
                                 ("IdentityRealm", "directory_configurations"), ("AlertConfig", "syslog")}:
                expected = list if key in {"hrules", "directory_configurations"} else dict
                if not isinstance(value, expected):
                    status = "Unsupported"
                elif not value:
                    status = "Not configured"
                elif emitted is not None and (
                    (key == "hrules" and bool(emitted.get("rules")))
                    or (key == "userConfig" and bool(emitted.get("user_config")))
                    or (key == "directory_configurations" and "directory_count" in emitted)
                    or (key == "syslog" and any(k.startswith("syslog.") and v is not None
                                               for k, v in emitted.items()))
                ):
                    status = "Partial"
                else:
                    status = "Unverified"
            elif kind == "NGFWHA" and key in {"primary_device", "original_primary_device", "secondary_devices"}:
                target = {"primary_device": "primary_uuid", "original_primary_device": "original_primary_uuid",
                          "secondary_devices": "secondary_uuids"}[key]
                status = "Extracted" if emitted is not None and emitted.get(target) is not None else "Unsupported"
            elif kind in {"IdentityRealm", "AlertConfig", "NetworkDiscovery", "PKI_ExternalCA"} and emitted is not None:
                status = "Extracted" if emitted.get(key) is not None else "Unsupported"
            elif emitted is not None and (key in emitted or kind == "RuleClassification"):
                status = "Extracted" if emitted.get(key) is not None else "Unsupported"
            elif key == "id" and rule is not None:
                status = "Extracted" if "native_rule_id" in rule.source_attributes else "Unsupported"
            elif kind == "PrefilterRule" and key == "logging" and rule is not None:
                status = "Partial" if rule.source_attributes.get("logging") else "Unverified"
            elif kind == "PrefilterRule" and rule is not None:
                if key in rule.source_attributes["unsupported_selectors"]:
                    status = "Unsupported"
                elif RULE_TARGETS.get(key, key) in rule.conditions:
                    status = "Partial"
                elif key in {"action", "disabled"}:
                    status = "Extracted" if (rule.action if key == "action" else
                                              rule.source_attributes.get("disabled")) is not None else "Unsupported"
            elif kind == "FirewallRule" and key == "orig_client_networks":
                status = "Unavailable" if isinstance(value, dict) and all(
                    item in (None, [], {}) for item in value.values()) else "Unsupported"
            elif kind == "FirewallRule" and key in {"comments", "timeRange"} and value == []:
                status = "Unavailable"
            elif (kind, key) in {("IdentityPolicy", "categories"), ("PrefilterPolicy", "ruleSets"),
                                 ("PrefilterPolicy", "defaultRule")}:
                status = "Partial" if isinstance(value, dict if key == "defaultRule" else list) and value else "Unverified"
            elif kind in {"Snort3IntrusionPolicy", "IntrusionPolicy", "Snort3NetworkAnalysisPolicy"}:
                if key == "mode":
                    status = "Unverified" if type(value) is int else "Unsupported"
                elif key == "description":
                    status = "Extracted" if isinstance(value, str) and len(value) <= 1024 else "Unsupported"
            elif kind == "VariableSet" and key == "variables":
                status = "Partial" if isinstance(value, dict) else "Unsupported"
            elif kind == "DNSPolicy" and key in {"rules", "pseudoRules"}:
                status = "Partial" if isinstance(value, list) else "Unsupported"
            elif kind == "FileList" and key in {"files", "lists"}:
                status = "Not configured" if value == [] else "Excluded"
            elif kind in {"IPListObject", "DNSListObject", "URLListObject", "URLObject", "SHAListObject"}:
                if key in {"ipStr", "entryStr", "url"} and emitted is not None:
                    state = emitted.get("source_state")
                    status = ("Not configured" if state == "EMPTY" else "Excluded" if state == "EXCLUDED"
                              else "Partial" if emitted.get("entries_complete") else "Unverified")
                elif key == "refUuids" and kind == "URLObject" and emitted is not None:
                    status = ("Not configured" if emitted.get("member_reference_count") == 0 else
                              "Partial" if emitted.get("member_reference_count") is not None
                              and not emitted.get("unverified_member_count") else "Unverified")
            elif rule is not None:
                target = RULE_TARGETS.get(key, key)
                if key.startswith("http_hdr_"):
                    status = "Excluded"
                elif key in {"safe_search", "safe_search_action"}:
                    status = "Partial" if key in rule.raw_extra.get("native_rule_settings", {}) else "Unverified"
                elif key in rule.raw_extra["backup_unverified_condition_fields"]:
                    status = "Unsupported"
                elif key in SELECTORS:
                    status = "Partial" if getattr(rule, target) else "Unverified"
                elif key in {"disabled", "action", "comments"}:
                    status = (
                        "Extracted"
                        if getattr(rule, target) is not None
                        else "Unsupported"
                    )
                elif target in rule.explicit_fields:
                    status = "Partial"
            elif kind == "NGFWInterface" and key in {
                "mtu",
                "vlanTag",
                "subInterfaceId",
            }:
                status = "Extracted" if type(value) is int else "Unsupported"
            elif kind == "FirewallPolicy" and key in {
                "ruleSets",
                "defaultRule",
                "advanced",
                "securityIntelligence",
            }:
                status = (
                    "Partial"
                    if isinstance(value, list if key == "ruleSets" else dict) and value
                    else "Unverified"
                )
            elif kind in {"NetworkObject", "ServiceObject"}:
                if key == "isGroup":
                    status = "Extracted"
                elif (
                    key == "refUuids"
                    and value == []
                    and str(data.get("isGroup")).lower() in ("true", "1")
                ):
                    status = "Not configured"
                elif key == "refUuids" and value:
                    status = "Partial"
                elif key == "ip" and value:
                    status = "Partial"
            self.counts[kind + "." + key][status] += 1
        if kind == "FirewallRule":
            for key in SELECTORS.keys() - data.keys():
                self.counts[kind + "." + key]["Unavailable"] += 1

    def rows(self):
        return [
            {
                "name": path,
                "target": RULE_TARGETS.get(path.split(".")[1], path.split(".")[1])
                if path.startswith("FirewallRule.")
                and status not in {"Excluded", "Unsupported"}
                else None,
                "status": status,
                "count": n,
                "verification": "Direct mapping"
                if status == "Extracted"
                else "Eligibility check" if status == "Validation only"
                else "N/A"
                if status == "Excluded"
                else "Pending",
                "source_plane": "fmc-backup",
            }
            for path, counts in sorted(self.counts.items())
            for status, n in sorted(counts.items())
        ]
