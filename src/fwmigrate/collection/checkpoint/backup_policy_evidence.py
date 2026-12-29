"""Bounded projections for nested Check Point policy settings."""

import json
import re
import ipaddress


def _country_rule_candidates(value):
    """Project explicit, recognizable fields without interpreting private codes."""
    if not isinstance(value, list) or len(value) > 256:
        return [], bool(value)
    rules = []
    incomplete = False
    for item in value:
        if (isinstance(item, list) and len(item) == 2
                and isinstance(item[0], str) and isinstance(item[1], dict)):
            item = item[1]
        if not isinstance(item, dict):
            incomplete = True
            continue
        fields = {key.lower(): val for key, val in item.items() if isinstance(key, str)}
        country = fields.get("country", fields.get("countrycode"))
        if isinstance(country, dict):
            country = country.get("Uid") or country.get("uid")
        rule = {}
        if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country):
            rule["country"] = country
        elif isinstance(country, str) and _UUID.fullmatch(country):
            rule["country_uid"] = country.lower()
        else:
            incomplete = True
            continue
        allowed = {
            "action": {"accept", "drop"},
            "direction": {"fromcountry", "tocountry", "fromandtocountry", "both"},
            "track": {"none", "log", "alert"},
        }
        for field, tokens in allowed.items():
            if field not in fields:
                continue
            val = fields[field]
            token = re.sub(r"[ _-]", "", val).lower() if isinstance(val, str) and len(val) <= 80 else ""
            if token in tokens:
                rule[field] = val
            else:
                incomplete = True
        rules.append(rule)
    return rules, incomplete


def compact_geo_settings(value):
    """Retain explicit settings only, excluding serialized object metadata."""
    try:
        data = json.loads(value)
    except (ValueError, RecursionError):
        return None
    if isinstance(data, list) and len(data) == 2 and isinstance(data[0], str):
        data = data[1]
    if not isinstance(data, dict):
        return None
    data = {key.lower(): item for key, item in data.items() if isinstance(key, str)}
    result = {}
    for key in ("othersCountriesBlock", "enforcedReservedAddr", "updateCountriesList"):
        if isinstance(data.get(key.lower()), bool):
            result[key] = data[key.lower()]
    for key in ("defaultCountriesBlockAlert", "defaultCountriesDirection", "othersCountriesBlockAlert",
                "othersCountriesDirection"):
        item = data.get(key.lower())
        if isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", item):
            result[key] = item
    size = data.get("logsuppressionsize")
    if type(size) is int and 0 <= size <= 10**12:
        result["logSuppressionSize"] = size
    if "countriesruleslist" in data:
        result["country_rules_present"] = bool(data["countriesruleslist"])
        rules, incomplete = _country_rule_candidates(data["countriesruleslist"])
        if rules:
            result["country_rule_candidates"] = rules
        if incomplete:
            result["country_rules_unparsed"] = True
    return result or None


_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def parser_topic_index(rows):
    """Index topic objects only. Timeout settings are a separate object family."""
    index = {}
    for row in rows:
        if ((row.get("cpmitable") or "").lower() != "sd_topics"
                or not isinstance(row.get("objid"), str) or not _UUID.fullmatch(row["objid"])):
            continue
        domain = row.get("domainid")
        for uid in {row.get("objid"), row.get("checkpointobjid")}:
            if domain and isinstance(uid, str) and _UUID.fullmatch(uid):
                index.setdefault(uid.lower(), []).append((domain, row))
    return index


def parser_topic_candidate(index, uid, domain, shared_domains):
    if not isinstance(uid, str) or not _UUID.fullmatch(uid):
        return None
    candidates = index.get(uid.lower(), ())
    local = [item for item in candidates if item[0] == domain]
    visible = local if local else [item for item in candidates if item[0] in shared_domains]
    if len(visible) != 1:
        return None
    scope, row = visible[0]
    result = {"uid": row["objid"], "domain_uid": scope, "source_table": "sd_topics",
              "semantics": "scoped-candidate-link"}
    source_class = row.get("cpmitype")
    if isinstance(source_class, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", source_class):
        result["source_class"] = source_class
    return result


def parser_topic_data_domain_evidence(index, uid, domain, data_domains):
    """Describe a unique data-domain match without treating it as local scope."""
    if not isinstance(uid, str) or not _UUID.fullmatch(uid):
        return None
    candidates = index.get(uid.lower(), ())
    if len(candidates) != 1:
        return None
    scope, row = candidates[0]
    if scope == domain or scope not in data_domains:
        return None
    return {"uid": row["objid"], "domain_uid": scope, "source_table": "sd_topics",
            "semantics": "cross-domain-match-unverified"}


def validate_policy_fields(table, fields):
    """Validate newly selected fields before they enter the inventory."""
    safe, unparsed = {}, []
    for field, value in fields.items():
        valid = False
        if field == "blockbycountriessettings":
            valid = isinstance(value, dict) and bool(value)
        elif isinstance(value, str):
            if field in {"ipaddress4", "ipaddress6"}:
                try:
                    valid = ipaddress.ip_address(value).version == (4 if field == "ipaddress4" else 6)
                except ValueError:
                    pass
            elif field in {"fixedipsprofile", "threatpreventionmainprofile", "logmaintenanceprofile", "logforwardtarget"}:
                valid = bool(_UUID.fullmatch(value))
            elif field == "additionalsettingsclassname":
                valid = bool(re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_.$]{0,127}", value))
            else:
                valid = bool(re.fullmatch(r"(?:[tf]|-?[0-9]{1,12})", value))
        if valid:
            safe[field] = value
        else:
            unparsed.append(field)
    return safe, unparsed
