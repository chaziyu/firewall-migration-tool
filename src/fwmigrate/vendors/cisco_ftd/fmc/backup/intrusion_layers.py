"""Extract explicit, allowlisted intrusion-layer settings without resolving inheritance."""

from ipaddress import ip_address, ip_network
from itertools import islice
import re

from .mapper import _uuid

_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_SENSITIVE_NAME = re.compile(r"password|passphrase|secret|credential|token|private|psk|key", re.I)


def _variable_name(value):
    return isinstance(value, str) and bool(_VARIABLE_NAME.fullmatch(value)) and not _SENSITIVE_NAME.search(value)


def _variable_operand(value, kind):
    if value.casefold() == "any":
        return True
    if value.startswith("$"):
        return _variable_name(value[1:])
    if kind == "portvar":
        if not re.fullmatch(r"(?:[0-9]{1,5}|[0-9]{1,5}:[0-9]{0,5}|:[0-9]{1,5})", value):
            return False
        parts = value.split(":")
        return all(int(part) <= 65535 for part in parts if part) and (
            len(parts) == 1 or not all(parts) or int(parts[0]) <= int(parts[1]))
    try:
        ip_network(value, strict=False)
        return True
    except ValueError:
        if "-" not in value:
            return False
    try:
        first, last = (ip_address(part) for part in value.split("-", 1))
        return first.version == last.version and int(first) <= int(last)
    except ValueError:
        return False


def _variable_expression(value, kind):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or not re.fullmatch(r"[A-Za-z0-9_$.:/!\[\], -]+", value)):
        return False
    tokens = re.findall(r"\[|\]|,|!|[^\s,\[\]!]+", value)
    if not tokens or len(tokens) > 1024:
        return False
    depth = 0
    need_operand = True
    negated = False
    for token in tokens:
        if not need_operand and depth == 0 and token not in {",", "]"}:
            return False
        if token == "!":
            if negated:
                return False
            negated = True
            need_operand = True
        elif token == "[":
            if depth >= 8:
                return False
            depth += 1
            need_operand, negated = True, False
        elif token == "]":
            if depth == 0 or need_operand:
                return False
            depth -= 1
            need_operand, negated = False, False
        elif token == ",":
            if need_operand:
                return False
            need_operand, negated = True, False
        elif _variable_operand(token, kind):
            need_operand, negated = False, False
        else:
            return False
    return depth == 0 and not need_operand


def layer_variables(value):
    """Retain explicit network/port expressions in each native variable scope."""
    if not isinstance(value, dict):
        return None
    result = {}
    for scope in ("global_vars", "pdl_vars", "policy_vars", "sourcefire_vars"):
        group = value.get(scope)
        if not isinstance(group, dict):
            continue
        entries = []
        for entry in islice(group.values(), 4096):
            if not isinstance(entry, dict):
                continue
            kind, name, expression = (entry.get(key) for key in ("type", "name", "value"))
            if not isinstance(kind, str) or kind not in {"ipvar", "portvar"} or not _variable_name(name):
                continue
            if _variable_expression(expression, kind):
                entries.append({"name": name, "type": kind, "value": expression})
        result[scope] = {"observed_count": len(group), "entries": entries,
                         "unprojected_count": len(group) - len(entries)}
    return result


# Paths and field names are observed in archived layer data. Values retain
# their native representation. State codes have no inferred meaning.
_PATHS = {
    "adaptive_profile": {"data": "attribute_update_interval"},
    "checksum_mode": {"data": "icmp ip tcp udp"},
    "cip": {"data": "max_cip_connections max_unconnected_messages ports unconnected_timeout"},
    "dce_rpc": {
        "global": "defrag max_frag_len memcap reassemble_threshold",
        "server.default": "no_autodetect_http_proxy smb_file_inspection_depth smb_max_chain policy target",
    },
    "decoding": {"data": "decode ipopt tcpopt tcpopt_experimental tcpopt_obsolete ttcp"},
    "detection": {"data": "vlan_agnostic"},
    "event_queue": {"data": "max_queue_events no_stream_inserts"},
    "ftp_telnet": {
        "global": "check_encrypted encrypted_traffic inspection_type",
        "ftp_client.default": "ignore_telnet_erase_cmds max_resp_len",
        "ftp_server.default": "chk_str_fmt def_max_param_len ignore_telnet_erase_cmds ports",
        "telnet": "ayt_attack_thresh detect_anomalies normalize ports",
    },
    "gtp": {"data": "ports"},
    "imap": {"data": "bitenc_decode_depth ports qp_decode_depth uu_decode_depth"},
    "dns": {"data": "enable_experimental_types enable_obsolete_types enable_rdata_overflow ports"},
    "http_inspect": {
        "global": "compress_depth decompress_depth detect_anomalous_servers proxy_alert",
        "server.default": "allow_proxy_use chunk_size client_flow_depth consec_chunks enable_cookie "
        "enable_hostname_logging enable_uri_logging enable_xff extended_response_inspection "
        "inspect_gzip inspect_uri_only max_header_length max_headers max_spaces no_alerts "
        "normalize_cookies normalize_headers normalize_utf oversize_dir_length ports post_depth "
        "server_flow_depth tab_uri_delimiter unlimited_decompress profile",
    },
    "ip_defragment": {
        "global": "max_frags prealloc_memcap",
        "server.default": "detect_anomalies min_fragment_length min_ttl overlap_limit timeout policy",
    },
    "latency_packet_threshold": {"data": "log_expensive_packets max_pkt_time"},
    "latency_rule_threshold": {"data": "max_rule_time suspend_timeout threshold"},
    "modbus": {"data": "ports"},
    "normalize": {"data": "block ips pad req_pay req_urg req_urp rsv tcp trim_tcp"},
    "pcre": {"data": "pcre_match_limit pcre_match_limit_state pcre_match_recursion_limit pcre_match_recursion_limit_state"},
    "perf_monitor": {"data": "pktcnt time"},
    "pop": {"data": "bitenc_decode_depth ports qp_decode_depth uu_decode_depth"},
    "portscan": {"data": "detect_ack_scans memcap"},
    "rpc_decode": {"data": "alert_fragments no_alert_incomplete no_alert_large_fragments no_alert_multiple_requests ports"},
    "rule_processing": {"data": "log max_queue order_events"},
    "sensitive_data": {"global": "alert_threshold mask_output"},
    "sip": {"data": "max_call_id_len max_contact_len max_content_len max_dialogs max_from_len max_requestName_len "
                    "max_to_len max_uri_len max_via_len ports"},
    "smtp": {"data": "bitenc_decode_depth email_hdrs_log_depth log_email_hdrs log_filename log_mailfrom "
                     "log_rcptto max_command_line_len max_header_line_len max_response_line_len ports "
                     "qp_decode_depth uu_decode_depth inspection_type normalize"},
    "ssh": {"data": "autodetect enable_badmsgdir enable_paysize enable_protomismatch enable_respoverflow "
                    "enable_srvoverflow max_client_bytes max_encrypted_packets max_server_version_len server_ports"},
    "ssl": {"data": "max_heartbeat_length noinspect_encrypted ports trustservers"},
    "stream_tcp": {
        "global": "ignore_any_rules max_tcp max_udp memcap prune_log_max",
        "server.default": "check_session_hijacking detect_anomalies dont_reassemble_async "
        "dont_store_large_packets flush_factor max_queued_bytes max_queued_segs max_window "
        "min_ttl overlap_limit ports_list_both ports_list_client ports_list_server timeout "
        "use_static_footprint_sizes policy",
    },
    "stream_udp": {"data": "ignore_any_rules timeout"},
    "threshold_global": {"data": "count gen_id hitcount"},
}


# Retain only observed enum values at their specific native paths.
_TOKENS = {
    ("dce_rpc", "server.default", "policy"): {"WinXP"},
    ("dce_rpc", "server.default", "target"): {"default"},
    ("ftp_telnet", "global", "inspection_type"): {"stateful"},
    ("http_inspect", "server.default", "profile"): {"all"},
    ("ip_defragment", "server.default", "policy"): {"windows"},
    ("rule_processing", "data", "order_events"): {"content_length"},
    ("smtp", "data", "inspection_type"): {"stateful"},
    ("smtp", "data", "normalize"): {"cmds"},
    ("stream_tcp", "server.default", "policy"): {"windows"},
}


def _scalar(value):
    if type(value) is int and -(2**31) <= value <= 2**32 - 1:
        return value
    if isinstance(value, str) and len(value) <= 256 and (
        re.fullmatch(r"[-+0-9 ,:]+", value) or value.casefold() in {"true", "false", "any"}
    ):
        return value
    return None


def layer_settings(value):
    if not isinstance(value, dict):
        return None
    result = {}
    for name, paths in _PATHS.items():
        section = value.get(name)
        if not isinstance(section, dict):
            continue
        item = {}
        if type(section.get("state")) is int:
            item["native_state"] = section["state"]
        if uid := _uuid(section.get("source_id")):
            item["source_id"] = uid
        settings = {}
        unprojected = 0
        for path, fields in paths.items():
            node = section
            for part in path.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if not isinstance(node, dict):
                continue
            selected = {}
            for key in fields.split():
                raw = node.get(key)
                scalar = _scalar(raw)
                if scalar is None and isinstance(raw, str) and raw in _TOKENS.get((name, path, key), ()):
                    scalar = raw
                if scalar is not None:
                    selected[key] = scalar
            unprojected += len(node) - len(selected)
            if selected:
                settings[path] = selected
        if settings:
            item["settings"] = settings
        if unprojected:
            item["unprojected_path_field_count"] = unprojected
        if item:
            result[name] = item
    return result


def layer_coverage(value, projected):
    """Count observed fields at supported paths without exposing unknown keys."""
    if not isinstance(value, dict):
        return None
    return {
        "observed_section_count": len(value),
        "unrecognized_section_count": sum(name not in _PATHS for name in value),
        "projected_setting_count": sum(
            len(fields) for section in projected.values()
            for fields in section.get("settings", {}).values()
        ),
        "unprojected_path_field_count": sum(
            section.get("unprojected_path_field_count", 0) for section in projected.values()
        ),
    }
