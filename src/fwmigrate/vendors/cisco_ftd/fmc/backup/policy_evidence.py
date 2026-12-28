"""Allowlisted native policy settings from a single archived deployment.

Field names describe the archive. Their presence does not establish effective
policy behavior or equivalence with a REST setting.
"""
import re

from .mapper import _bool, _uuid


_SCALARS = {
    "advanced": {
        "flags": "domainNameReputationEnforcement inspectTrafficDuringApply urlCacheMissEnabled",
        "numbers": "bypassTime cloudTimeout fileCaptureSizeMax fileCaptureSizeMin fileSandboxSizeMax "
                   "fileSandboxSizeMin fileTypeLimit malwareLimit threatIntelligenceDirectorEnabled urlLength",
    },
    "adaptiveProfile": {"flags": "halfOn", "numbers": "attribute_update_interval", "tokens": "state"},
    "detection": {"flags": "vlan_agnostic"},
    "elephantFlowConfiguration": {
        "flags": "bypass_enabled enable high_cpu_check qos_enabled",
        "numbers": "cpu_utilization kilo_bytes_threshold packet_drop_threshold qos_id time_threshold window_duration",
    },
    "eventQueue": {"flags": "no_stream_inserts", "numbers": "max_queue_events"},
    "intelligentAppBypass": {"tokens": "mode", "numbers": "bytes_per_second_limit drop_fraction_limit "
                            "flow_duration_limit flow_rate_per_second_limit flow_velocity latency_limit "
                            "performance_sample_rate processor_utilization_limit total_pkts_per_flow_limit"},
    "latencyPacketThreshold": {"flags": "applyFromSRU state", "numbers": "max_pkt_time"},
    "latencyRuleThreshold": {"flags": "applyFromSRU state", "numbers": "max_rule_time suspend_timeout threshold"},
    "pcre": {"flags": "pcre_match_limit_state pcre_match_recursion_limit_state",
             "numbers": "pcre_match_limit pcre_match_recursion_limit"},
    "perfMonitor": {"flags": "console_flow summary", "numbers": "pktcnt time"},
    "ruleProcessing": {"flags": "order_events", "numbers": "log max_queue"},
    "streamGlobal": {"numbers": "max_active_responses min_response_seconds prune_log_max"},
}


def native_token(value):
    """Accept bounded identifiers only, never free text or markup."""
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        return value
    return None


def _scalars(data, spec):
    result = {}
    if not isinstance(data, dict):
        return result
    for category, keys in spec.items():
        for key in keys.split():
            value = data.get(key)
            if category == "flags":
                value = _bool(value)
            elif category == "numbers":
                value = value if type(value) is int else None
            else:
                value = native_token(value)
            if value is not None:
                result[key] = value
    return result


def policy_settings(data):
    """Keep known scalar paths and explicit references, excluding HTML and secrets."""
    advanced = data.get("advanced")
    advanced = advanced if isinstance(advanced, dict) else {}
    result = _scalars(advanced, _SCALARS["advanced"])
    for key, spec in _SCALARS.items():
        if key == "advanced":
            continue
        if values := _scalars(advanced.get(key), spec):
            result[key] = values
    for key in ("identityPolicy", "prefilterPolicy", "sslPolicy"):
        if uid := _uuid(advanced.get(key)):
            result[key] = uid
    for key, fields in (("intrusionDefaults", ("ipsPolicy", "varset")),
                        ("networkAnalysis", ("default_nap",))):
        nested = advanced.get(key)
        if isinstance(nested, dict):
            values = {field: uid for field in fields if (uid := _uuid(nested.get(field)))}
            if values:
                result[key] = values
    responses = data.get("htmlResponses")
    if isinstance(responses, dict):
        values = {key: token for key in ("blockType", "bypassType")
                  if (token := native_token(responses.get(key)))}
        # Response bodies can contain arbitrary content and are never retained.
        for key in ("blockHtml", "bypassHtml"):
            if isinstance(responses.get(key), str):
                values[key + "_present"] = bool(responses[key])
        if values:
            result["htmlResponses"] = values
    geo = data.get("geoBlocking")
    master = geo.get("master_list") if isinstance(geo, dict) else None
    if isinstance(master, dict):
        refs = master.get("geo_objects")
        literals = master.get("geo_literals")
        result["geoBlocking"] = {
            "object_ids": [uid for value in refs[:4096] if (uid := _uuid(value))]
            if isinstance(refs, list) else None,
            "literal_count": len(literals) if isinstance(literals, list) else None,
            "object_count": len(refs) if isinstance(refs, list) else None,
        }
    for key in ("certVisibilityEnabled", "tlsFingerprintEnabled"):
        if (value := _bool(data.get(key))) is not None:
            result[key] = value
    return result


def rule_settings(data):
    result = {}
    if (value := _bool(data.get("safe_search"))) is not None:
        result["safe_search"] = value
    action = data.get("safe_search_action")
    if type(action) is int or (action := native_token(action)) is not None:
        result["safe_search_action"] = action
    # Header values may contain credentials. Record presence only.
    for key in ("http_hdr_inject", "http_hdr_name", "http_hdr_val"):
        if data.get(key) is not None:
            result[key + "_present"] = True
    return result


def pseudo_rules(value):
    if not isinstance(value, list):
        return None
    rows = []
    for position, item in enumerate(value[:4096], 1):
        if not isinstance(item, dict) or not (uid := _uuid(item.get("uuid"))):
            continue
        kind = item.get("type")
        row = {"position": position, "uuid": uid}
        if type(item.get("id")) is int:
            row["id"] = item["id"]
        if type(kind) is int or (kind := native_token(kind)) is not None:
            row["type"] = kind
        rows.append(row)
    return {"entries": rows, "observed_count": len(value), "unmapped_count": len(value) - len(rows)}
