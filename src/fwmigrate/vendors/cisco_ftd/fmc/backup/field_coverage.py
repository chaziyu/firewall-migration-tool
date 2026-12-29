"""Selected deployment field outcomes. No dynamic labels or source values leave this module."""

from collections import defaultdict, Counter
import re

# Only direct assignments can be verified by extraction. Compound native structures
# need separate validation even when their containing record was emitted.
SPECS = {
    "NetworkObject": "ip isGroup refUuids fqdnId type",
    "ServiceObject": "protocol port code isGroup refUuids type version",
    **{kind: "desc mode shared read_only advanced_configs rule_configs variables targets layer_info dependencies owner"
       for kind in ("IntrusionLayer", "IntrusionPDL")},
    "FirewallRule": "id action disabled comments sourceNetworks destNetworks sourceZones destZones sourcePorts services "
    "apps logging urls timeRange users vlanTags ipsPolicy snort3IpsPolicy filePolicy varset "
    "sourceDynamicObjects destDynamicObjects ise destIse sourceTunnelTags orig_client_networks safe_search "
    "safe_search_action http_hdr_inject http_hdr_name http_hdr_val",
    "FirewallPolicy": "description inherit ruleSets defaultRule logging advanced securityIntelligence basePolicy "
    "geoBlocking htmlResponses certVisibilityEnabled tlsFingerprintEnabled",
    "NGFWInterface": "securityZoneUuid interfaceType deviceUuid physicalInterface mtu vlanTag subInterfaceId "
    "interfaceGroupUuidList sensorPolicyUuid literal group attributes",
    "SecurityZone": "interfaces interfaceGroup type",
    "Domain": "parentUuid parent_domain qualified_name description",
    "NGFWPolicy": "deviceUuid accessPolicy timezone mode defaultRouter defaultSwitch isClustered isSnort3Enabled "
    "complianceMode automatic_application_bypass automatic_application_bypass_threshold "
    "unzonePassive transferPackets SAL_Config interfaceList group containerInstance containerModuleNo "
    "containerSerialNo literal ngfwHA attributes chassisUrl inlineSetList",
    "NGFWHA": "primary_device original_primary_device secondary_devices size bootstrap_complete policy_ref",
    "CloudCategory": "mnemonic description index state deleted to_be_deleted newly_added",
    "AlertConfig": "type enabled syslog inuse",
    "NetworkDiscovery": "description hrules userConfig identityConfig advancedConfig netflow",
    "DNSPolicy": "description rules pseudoRules",
    "IdentityPolicy": "rules categories isCaptiveRuleEnabled redirect_port max_login_attempts auth_cert "
    "active_auth_page html_active_auth_response mapping_filter geoBlocking description",
    "PrefilterPolicy": "rules ruleSets defaultRule description",
    "PrefilterRule": "id logging action disabled sourceZones destZones sourceNetworks destNetworks sourcePorts services "
    "vlanTags biDirectional generateMirrorRule comments tunnelTag",
    "VariableSet": "variables description is_default sourcefire_provided is_deletable",
    "IdentityRealm": "type enabled hidden auth_session_timeout active_auth_session_timeout failed_auth_session_timeout "
    "guest_session_timeout ts_agent_session_timeout updateInterval updateHours realmID use_for_rua enable_ruadownload "
    "baseDN groupDN groupAttribute adPrimaryDomain ldapUsername adJoinUsername included_groups excluded_groups "
    "included_users excluded_users directory_configurations description proxy",
    "FileList": "type sourcefire_provided lists files",
    "RuleClassification": "description class priority ord read_only",
    "PKI_ExternalCA": "type valid_start_date valid_end_date signature_algorithm is_cert_authority "
    "cert public_key modulus serial_number issuer_dn issuer_cn subject_dn subject_cn version State Action "
    "fingerprint_sha1 public_key_sha1 crl crl_serials email issuer_country issuer_locality issuer_org issuer_ou "
    "issuer_state subject_country subject_locality subject_org subject_ou",
    "GeolocationConfiguration": "type master_list",
    "URLReputation": "id min max unknown",
    **{
        kind: "basePolicy description mode"
        for kind in (
            "IntrusionPolicy",
            "Snort3IntrusionPolicy",
            "Snort3NetworkAnalysisPolicy",
        )
    },
    "IntrusionPolicy": "basePolicy description mode PDL_uuid PDLRef layers",
    **{
        kind: "type entryCount entryStr needUpdate ipStr numOfIPv4 numOfIPv6 listType priority systemObject url isGroup refUuids md5Sum"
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
REVIEWED_FIELDS = {
    "Domain": {"description"}, "IdentityPolicy": {"description"},
    "IdentityRealm": {"description", "proxy"}, "NGFWPolicy": {"inlineSetList"},
    "NetworkDiscovery": {"netflow"}, "PrefilterRule": {"comments", "tunnelTag"},
    "PKI_ExternalCA": set("crl crl_serials email issuer_country issuer_locality issuer_org issuer_ou "
                          "issuer_state subject_country subject_locality subject_org subject_ou".split()),
}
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
            if mapped and key in REVIEWED_FIELDS.get(kind, ()) and value is None:
                status = "Unavailable"
            elif mapped and key in REVIEWED_FIELDS.get(kind, ()) and isinstance(value, (str, list, dict)) and not value:
                status = "Not configured"
            elif mapped and key in REVIEWED_FIELDS.get(kind, ()):
                if kind == "PrefilterRule" and rule is not None:
                    settings = rule.raw_extra.get("native_rule_settings", {})
                    status = ("Partial" if key == "tunnelTag" and settings.get(key) else
                              "Extracted" if key == "comments" and settings.get(key) else "Unverified")
                elif key in {"description", "email", "issuer_country", "issuer_locality", "issuer_org", "issuer_ou",
                             "issuer_state", "subject_country", "subject_locality", "subject_org", "subject_ou"}:
                    status = "Extracted" if emitted and emitted.get(key) is not None else "Unverified"
            elif not mapped:
                status = "Unsupported"
            elif value is None:
                status = "Unavailable"
            elif kind == "CloudCategory" and key in {"state", "deleted", "to_be_deleted", "newly_added"}:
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
            elif kind in {"IPListObject", "DNSListObject", "URLListObject", "SHAListObject", "URLObject"} and emitted is not None:
                if key == "md5Sum":
                    status = "Partial" if "checksum_present" in emitted else "Unverified"
                elif key in {"ipStr", "entryStr", "url"} and kind != "SHAListObject":
                    state = emitted.get("source_state")
                    status = ("Not configured" if state == "EMPTY" else
                              "Partial" if emitted.get("entries") or emitted.get("unverified_host_patterns") else "Unverified")
                elif key == "isGroup" and kind == "URLObject":
                    status = "Extracted" if emitted.get("is_group") is not None else "Unverified"
                elif key == "refUuids" and kind == "URLObject":
                    status = ("Not configured" if value == [] else
                              "Partial" if emitted.get("member_ids") else "Unverified")
                elif key == "type" and kind == "URLObject":
                    status = "Extracted" if emitted.get("type") is not None else "Unverified"
                elif key in {"entryCount", "needUpdate", "numOfIPv4", "numOfIPv6", "listType", "priority", "systemObject"}:
                    status = "Extracted" if key in emitted else "Unverified"
            elif kind == "GeolocationConfiguration" and key == "master_list" and emitted is not None:
                names = ("geo_literals", "geo_objects")
                empty = all(emitted.get(name + "_count") == 0 for name in names)
                observed = any(emitted.get(name) or emitted.get(name + "_count") == 0 for name in names)
                status = "Not configured" if empty else "Partial" if observed else "Unverified"
            elif kind == "SecurityZone" and key == "interfaceGroup":
                status = "Validation only" if value in (False, 0, "false", "0") else "Unverified"
            elif kind == "NGFWInterface" and emitted is not None and key == "interfaceGroupUuidList":
                refs = emitted.get(key)
                status = ("Unsupported" if not isinstance(value, list) else
                          "Not configured" if not value else
                          "Partial" if refs and len(refs) <= len(value) else "Unverified")
            elif kind == "NGFWInterface" and emitted is not None and key == "literal":
                status = "Extracted" if emitted.get(key) is not None else "Unverified"
            elif kind == "NGFWInterface" and emitted is not None and key == "group":
                status = "Extracted" if emitted.get(key) is not None else "Unverified"
            elif kind == "SecurityZone" and emitted is not None and key == "interfaces":
                refs = emitted.get(key)
                status = "Not configured" if refs == [] and value == [] else "Partial" if refs is not None else "Unverified"
            elif kind == "SecurityZone" and emitted is not None and key == "type":
                status = "Extracted" if emitted.get(key) is not None else "Unverified"
            elif kind in {"VariableSet", "DNSPolicy"} and emitted is not None and key in {"variables", "rules", "pseudoRules"}:
                projected = emitted.get(key)
                status = ("Not configured" if value in ([], {}) else
                          "Partial" if projected else "Unverified")
            elif kind in {"IntrusionPolicy", "Snort3IntrusionPolicy", "Snort3NetworkAnalysisPolicy"} and emitted is not None:
                if key == "mode":
                    status = "Partial" if "native_mode" in emitted else "Unverified"
                elif key == "basePolicy":
                    status = "Partial" if emitted.get("base_policy_id") or emitted.get("base_policy_label_unverified") else "Unverified"
                elif key == "description":
                    status = ("Not configured" if value == "" else
                              "Extracted" if emitted.get("description") is not None else "Unverified")
                elif key in {"PDL_uuid", "PDLRef", "layers"}:
                    status = "Partial" if emitted.get("native_layer_references") else "Unverified"
            elif kind in {"IntrusionLayer", "IntrusionPDL"} and emitted is not None:
                if key == "desc":
                    status = ("Not configured" if value == "" else
                              "Extracted" if emitted.get("description") is not None else "Unverified")
                elif key == "owner":
                    status = "Partial" if emitted.get("native_owner_uuid") else "Unverified"
                elif key in {"mode", "shared", "read_only"}:
                    status = "Extracted" if key in emitted else "Unsupported"
                elif key + "_field_count" in emitted or key == "dependencies" and "dependency_count" in emitted:
                    status = "Partial"
            elif kind == "IdentityPolicy" and emitted is not None:
                if key == "categories":
                    status = "Partial" if emitted.get("categories") else "Unverified"
                elif key in {"active_auth_page", "html_active_auth_response", "mapping_filter"}:
                    status = "Extracted" if key in emitted else "Partial" if key + "_present" in emitted else "Unverified"
                elif key == "auth_cert" and "auth_cert_present" in emitted:
                    status = "Partial"
                elif key == "geoBlocking":
                    status = "Partial" if key in emitted else "Unverified"
                elif key in emitted:
                    status = "Extracted"
            elif kind == "FirewallPolicy" and key == "logging" and emitted is not None:
                status = "Partial" if emitted.get("logging") else "Unverified"
            elif kind == "FirewallPolicy" and emitted is not None and key in {
                "advanced", "geoBlocking", "htmlResponses", "certVisibilityEnabled",
                "tlsFingerprintEnabled", "securityIntelligence",
            }:
                if key == "advanced":
                    status = "Partial" if any(k not in {"geoBlocking", "htmlResponses", "certVisibilityEnabled",
                                                        "tlsFingerprintEnabled", "si_pseudo_rules", "description",
                                                        "logging"} for k in emitted) else "Unverified"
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
            elif kind == "NGFWHA" and key == "policy_ref":
                refs = (emitted or {}).get("policy_ref", {})
                status = "Partial" if refs.get("entries") else "Unverified"
            elif kind == "Domain" and key in {"parent_domain", "parentUuid", "qualified_name"}:
                target = {"qualified_name": "qualified_name", "parentUuid": "parent_uuid_field",
                          "parent_domain": "parent_uuid"}[key]
                status = "Extracted" if emitted is not None and emitted.get(target) is not None else "Unverified"
            elif kind == "NGFWPolicy" and key == "SAL_Config" and emitted is not None:
                status = ("Partial" if any(k.startswith("SAL_Config.") and v is not None
                                           for k, v in emitted.items()) else "Unverified")
            elif kind == "NGFWPolicy" and key == "chassisUrl":
                status = "Excluded"
            elif kind == "NGFWPolicy" and key == "attributes" and emitted is not None:
                status = "Partial" if "attributes.lastModifiedTime" in emitted else "Unverified"
            elif kind == "NGFWPolicy" and key == "interfaceList" and emitted is not None:
                status = ("Not configured" if value == [] else "Partial"
                          if any(k.startswith("interfaceList[") for k in emitted) else "Unverified")
            elif kind == "PrefilterPolicy" and key == "defaultRule" and emitted is not None:
                default = emitted.get("defaultRule", {})
                status = ("Partial" if any(k in default for k in ("action", "native_rule_id", "logging"))
                          else "Unverified")
            elif kind == "NetworkDiscovery" and key in {"identityConfig", "advancedConfig"}:
                target = "identity_config" if key == "identityConfig" else "advanced_config"
                status = "Partial" if emitted and emitted.get(target) else "Unverified"
            elif kind == "PKI_ExternalCA" and key in {"cert", "public_key", "modulus"}:
                status = ("Partial" if emitted and emitted.get("certificate_metadata") else "Unverified"
                          ) if key == "cert" else "Excluded"
            elif kind == "PKI_ExternalCA" and key in {"fingerprint_sha1", "public_key_sha1"}:
                status = "Partial" if emitted and emitted.get(key + "_present") else "Unverified"
            elif kind == "NGFWInterface" and key == "attributes":
                status = "Partial" if emitted and emitted.get(key) else "Unverified"
            elif kind == "URLReputation" and key == "id":
                status = "Partial" if emitted and emitted.get("native_id") else "Unverified"
            elif kind in {"IdentityRealm", "AlertConfig", "NetworkDiscovery", "PKI_ExternalCA"} and emitted is not None:
                status = ("Partial" if key == "inuse" and "native_inuse" in emitted else
                          "Extracted" if emitted.get(key) is not None else "Unsupported")
            elif emitted is not None and (key in emitted or kind == "RuleClassification"):
                status = "Extracted" if emitted.get(key) is not None else "Unsupported"
            elif key == "id" and rule is not None:
                status = "Extracted" if "native_rule_id" in rule.source_attributes else "Unsupported"
            elif kind == "PrefilterRule" and key == "logging" and rule is not None:
                status = "Partial" if rule.source_attributes.get("logging") else "Unverified"
            elif kind == "PrefilterRule" and rule is not None:
                if key in SELECTORS and (value == [] or isinstance(value, dict) and
                        set(value) <= {"objects", "literals"} and all(v == [] for v in value.values())):
                    status = "Not configured"
                elif key in {"biDirectional", "generateMirrorRule"}:
                    settings = rule.raw_extra.get("native_rule_settings", {})
                    status = "Extracted" if key in settings else "Unverified"
                elif key in rule.source_attributes["unsupported_selectors"]:
                    status = "Unsupported"
                elif RULE_TARGETS.get(key, key) in rule.conditions:
                    status = "Partial"
                elif key in {"action", "disabled"}:
                    status = "Extracted" if (rule.action if key == "action" else
                                              rule.source_attributes.get("disabled")) is not None else "Unsupported"
            elif kind == "FirewallRule" and key == "orig_client_networks":
                # The archive stores four separate selector lists. An explicit
                # empty list is evidence of no configured entry in that list.
                network_keys = {"objects", "literals", "geo_objects", "geo_literals"}
                projected = (rule.raw_extra.get("native_rule_settings", {}).get("original_client_networks", {})
                             if rule is not None else {})
                status = ("Not configured" if isinstance(value, dict) and value
                          and set(value) <= network_keys and all(isinstance(item, list) and not item
                                                         for item in value.values())
                          else "Partial" if any(projected.get(key) for key in
                                                ("object_ids", "ip_literals", "geo_object_ids"))
                          else "Unverified" if projected else "Unsupported")
            elif kind == "FirewallRule" and key in {"ise", "destIse", "sourceDynamicObjects",
                                                       "destDynamicObjects", "sourceTunnelTags"} and (
                value == [] or isinstance(value, dict) and value
                and all(item in (None, [], {}) for item in value.values())
            ):
                # An empty archived selector does not establish an unrestricted match.
                status = "Not configured"
            elif kind == "FirewallRule" and key in {"comments", "timeRange"} and value == []:
                status = "Unavailable"
            elif (kind, key) in {("IdentityPolicy", "categories"), ("PrefilterPolicy", "ruleSets")}:
                status = "Partial" if isinstance(value, dict if key == "defaultRule" else list) and value else "Unverified"
            elif kind in {"Snort3IntrusionPolicy", "IntrusionPolicy", "Snort3NetworkAnalysisPolicy"}:
                if key in {"PDL_uuid", "PDLRef", "layers"}:
                    target = {"PDL_uuid": "pdl_uuid", "PDLRef": "pdl_ref", "layers": "layers"}[key]
                    refs = (emitted or {}).get("native_layer_references", {})
                    status = "Partial" if refs.get(target) else "Unverified"
                elif key == "mode":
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
                if key == "md5Sum":
                    status = "Partial" if emitted and "checksum_present" in emitted else "Unverified"
                elif key in {"ipStr", "entryStr", "url"} and emitted is not None:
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
                elif key == "apps" and value == []:
                    status = "Not configured"
                elif key == "apps":
                    status = ("Partial" if rule.applications or rule.application_filters
                              or rule.inline_application_filters else "Unverified")
                elif key == "safe_search":
                    status = "Extracted" if rule.safe_search is not None else "Unverified"
                elif key == "safe_search_action":
                    status = "Partial" if key in rule.raw_extra.get("native_rule_settings", {}) else "Unverified"
                elif key in {"sourceNetworks", "destNetworks"} and key in rule.raw_extra.get(
                    "native_rule_settings", {}
                ).get("partial_network_selectors", {}):
                    status = "Partial"
                elif key in rule.raw_extra["backup_unverified_condition_fields"]:
                    status = "Unsupported"
                elif key in SELECTORS:
                    empty = (value == [] or isinstance(value, dict) and bool(value)
                             and set(value) <= {"objects", "literals", "geo_objects", "geo_literals"}
                             and all(isinstance(item, list) and not item for item in value.values()))
                    status = "Not configured" if empty else "Partial" if getattr(rule, target) else "Unverified"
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
                    "Not configured" if key == "ruleSets" and value == [] else "Partial"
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
