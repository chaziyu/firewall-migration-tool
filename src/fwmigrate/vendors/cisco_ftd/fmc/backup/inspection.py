"""Project only recognized archived FMC inspection shapes."""
from __future__ import annotations

from collections import defaultdict
from ipaddress import ip_network
import re

from ...model import (
    CiscoFTDDNSPolicy, CiscoFTDDNSRule, CiscoFTDIdentityPolicy, CiscoFTDIntrusionPolicy,
    CiscoFTDNativeResource, CiscoFTDNetworkAnalysisPolicy, CiscoFTDPrefilterPolicy,
    CiscoFTDPrefilterRule, CiscoFTDRealm, CiscoFTDVariableSet,
)
from .mapper import _bool, _reference, _selector, _text, _uuid

_LISTS = {"IPListObject", "URLListObject", "DNSListObject", "SHAListObject", "URLObject"}


def _list(value):
    return value if isinstance(value, list) else []


def _rule_fields(data):
    fields = {}
    for target, source in (("source_zones", "sourceZones"), ("destination_zones", "destZones"),
                           ("source_networks", "sourceNetworks"), ("destination_networks", "destNetworks"),
                           ("vlan_tags", "vlanTags")):
        if (refs := _selector(data, source)) is not None:
            fields[target] = refs
    return fields


def _safe_list(kind, data):
    # File hashes and unverified list encodings are never copied into reports.
    key = {"IPListObject": "ipStr", "URLListObject": "entryStr", "DNSListObject": "entryStr",
           "URLObject": "url"}.get(kind)
    value = data.get(key) if key else None
    if isinstance(value, str):
        values = re.split(r"[,;\r\n]+", value)
    elif isinstance(value, list):
        values = value
    else:
        values = []
    accepted = []
    for item in values[:4096]:
        if not isinstance(item, str) or len(item) > 2048:
            continue
        item = item.strip()
        if kind == "IPListObject":
            try:
                ip_network(item, strict=False)
            except ValueError:
                continue
        elif not re.fullmatch(r"(?:https?://)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?:/[A-Za-z0-9_./-]*)?", item):
            continue
        accepted.append(item)
    return {"entries": accepted, "entry_count_observed": len(values),
            "entries_complete": bool(key and value is not None and len(accepted) == len(values) <= 4096)}


def _resource_details(kind, data):
    # Only explicit metadata. Never copy certificate bodies, keys, file hashes or user identifiers.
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
        return {key: _text(data.get(key)) for key in ("valid_start_date", "valid_end_date", "signature_algorithm")} | {
            "is_cert_authority": _bool(data.get("is_cert_authority"))}
    if kind == "GeolocationConfiguration":
        master = data.get("master_list")
        return {key + "_count": len(master[key]) for key in ("geo_literals", "geo_objects")
                if isinstance(master, dict) and isinstance(master.get(key), list)}
    if kind == "URLReputation":
        return {key: _text(data.get(key)) for key in ("min", "max", "unknown")}
    if kind == "NetworkDiscovery":
        details = {}
        if isinstance(data.get("hrules"), list):
            details["rules"] = [{"uuid": _uuid(rule.get("uuid")), "action": _text(rule.get("action")),
                                 **{key + "_count": len(rule[key]) for key in ("networks", "zones", "destPorts", "srcPorts")
                                    if isinstance(rule.get(key), list)}}
                                for rule in data["hrules"] if isinstance(rule, dict)]
        users = data.get("userConfig")
        if isinstance(users, dict):
            details["user_config"] = {key: flag for key in ("imap", "sip", "ftp", "mdns", "http", "ldap", "pop3",
                                                             "captureFailedLoginAttempts")
                                      if (flag := _bool(users.get(key))) is not None}
        return details
    return None


def project_inspection(config, kind, base, data):
    if (details := _resource_details(kind, data)) is not None:
        config.native_resources.append(CiscoFTDNativeResource(
            **{**base, "source_attributes": dict(base["source_attributes"], resource_type=kind)}, raw_extra=details))
        return True
    if kind in {"Snort3IntrusionPolicy", "IntrusionPolicy", "Snort3NetworkAnalysisPolicy"}:
        attrs = dict(base["source_attributes"], native_type=kind)
        if type(data.get("mode")) is int:
            attrs["native_mode"] = data["mode"]
        extra = {}
        parent = data.get("basePolicy")
        if (ref := _reference(parent)) is not None:
            extra["base_policy_id"] = ref.source_id
        elif (label := _text(parent)):
            extra["base_policy_label_unverified"] = label
        base = {**base, "source_attributes": attrs, "raw_extra": extra}
        if kind == "Snort3NetworkAnalysisPolicy":
            config.network_analysis_policies.append(CiscoFTDNetworkAnalysisPolicy(**base))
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
                rules.append(CiscoFTDDNSRule(
                    name=_text(rule.get("name")), source_plane=base["source_plane"],
                    source_context=base["source_context"], source_attributes=attrs,
                    parent_policy_id=base["source_id"], parent_policy_name=base["name"],
                    position=position, collection_order=position, action=_text(rule.get("action")),
                    enabled=not disabled if disabled is not None else None, **_rule_fields(rule)))
        config.dns_policies.append(CiscoFTDDNSPolicy(
            **base, description=_text(data.get("description")), rules=rules))
        return True
    if kind == "IdentityPolicy":
        categories = []
        for category in _list(data.get("categories")):
            if not isinstance(category, dict):
                continue
            rules = []
            for rule in _list(category.get("rules")):
                if not isinstance(rule, dict):
                    continue
                fields = _rule_fields(rule)
                rules.append({"name": _text(rule.get("name")), "action": _text(rule.get("action")),
                              "disabled": _bool(rule.get("disabled")),
                              "selectors": {key: [r.model_dump(exclude_none=True) for r in refs]
                                            for key, refs in fields.items()}})
            categories.append({"name": _text(category.get("name")), "type": _text(category.get("type")),
                               "rules": rules})
        config.identity_policies.append(CiscoFTDIdentityPolicy(
            **{**base, "raw_extra": {"categories": categories}}))
        return True
    if kind == "PrefilterPolicy":
        sections = []
        for section in _list(data.get("ruleSets")):
            if isinstance(section, dict) and isinstance(section.get("rules"), list):
                sections.append({"name": _text(section.get("name")),
                                 "rules": [uid for r in section["rules"] if (uid := _uuid(r))]})
        default = data.get("defaultRule")
        config.prefilter_policies.append(CiscoFTDPrefilterPolicy(
            **{**base, "raw_extra": {"rule_sets": sections,
                                    "default_action": _text(default.get("action")) if isinstance(default, dict) else None}}))
        return True
    if kind == "PrefilterRule":
        fields = _rule_fields(data)
        refs = [ref for values in fields.values() for ref in values]
        conditions = {key: [ref.model_dump(exclude_none=True) for ref in values]
                      for key, values in fields.items()}
        config.prefilter_rules.append(CiscoFTDPrefilterRule(
            **base, action=_text(data.get("action")), conditions=conditions, references=refs))
        return True
    if kind == "VariableSet":
        attrs = dict(base["source_attributes"], description=_text(data.get("description")),
                     is_default=_bool(data.get("is_default")),
                     sourcefire_provided=_bool(data.get("sourcefire_provided")),
                     variable_count=len(data["variables"]) if isinstance(data.get("variables"), dict) else None)
        config.variable_sets.append(CiscoFTDVariableSet(**{**base, "source_attributes": attrs}))
        return True
    if kind == "IdentityRealm":
        attrs = {**base["source_attributes"]}
        for key in ("auth_session_timeout", "guest_session_timeout", "updateInterval"):
            value = data.get(key)
            if type(value) is int or isinstance(value, str) and value.isdecimal() and len(value) <= 12:
                attrs[key] = value
        if isinstance(data.get("directory_configurations"), list):
            attrs["directory_count"] = len(data["directory_configurations"])
        config.realms.append(CiscoFTDRealm(**{**base, "source_attributes": attrs}, realm_type=_text(data.get("type")),
                                          enabled=_bool(data.get("enabled"))))
        return True
    if kind in _LISTS:
        attrs = dict(base["source_attributes"], resource_type=kind)
        for key in ("entryCount", "needUpdate"):
            if type(data.get(key)) is int:
                attrs[key] = data[key]
        extra = _safe_list(kind, data)
        if kind == "URLObject":
            extra["is_group"] = _bool(data.get("isGroup"))
            refs = data.get("refUuids")
            extra["member_ids"] = [uid for ref in refs if (uid := _uuid(ref))] if isinstance(refs, list) else None
        config.native_resources.append(CiscoFTDNativeResource(
            **{**base, "source_attributes": attrs, "raw_extra": extra}))
        return True
    return False


def link_prefilter_rules(config):
    rules = defaultdict(list)
    for rule in config.prefilter_rules:
        rules[rule.source_id].append(rule)
    owners = defaultdict(list)
    for policy in config.prefilter_policies:
        position = 0
        for section in policy.raw_extra.get("rule_sets", []):
            for uid in section["rules"]:
                position += 1
                owners[uid].append((policy, position))
    for uid, matches in rules.items():
        links = owners.get(uid, [])
        if len(matches) == len(links) == 1:
            policy, position = links[0]
            matches[0].position = position
            matches[0].source_attributes.update(parent_policy_id=policy.source_id, parent_policy_name=policy.name)
        elif links:
            for rule in matches:
                rule.source_attributes["assignment_status"] = "AMBIGUOUS"
