"""Bounded native function calling over one authorized, immutable source."""

from __future__ import annotations

import json
import re
import time
from ipaddress import ip_address

from fwmigrate.web_support.chat_providers import CtcResponseError, call_ctc

MAX_ROUNDS = 3
MAX_CALLS = 6
MAX_RESULT_CHARS = 4000
_SECTIONS = ("interfaces", "interface_topology", "zones", "routes", "policies", "security_rules",
             "vips", "vip_groups", "nat", "nat_rules", "central_snat", "ip_pools", "addresses",
             "address_groups", "services", "service_groups", "sdwan", "policy_routes",
             "vpn_tunnels", "vpn_phase2", "ipsec_tunnels", "ike_gateways", "validation", "unresolved_references")
_VPN = ("vpn_tunnels", "vpn_phase2", "ipsec_tunnels", "ike_gateways", "ssl_vpn_settings",
        "globalprotect_portals", "globalprotect_gateways")
_STRING = {"type": "string", "minLength": 1, "maxLength": 160}


def _schema(name, description, properties, required):
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required,
                           "additionalProperties": False}}}


TOOLS = [
    _schema("lookup_configuration", "Find exact object name, policy ID or IP in one typed report section.",
            {"section": {"type": "string", "enum": list(_SECTIONS)}, "query": _STRING, "scope": _STRING}, ["section", "query"]),
    _schema("resolve_references", "Find exact configured VIP policy references and unresolved reference rows.",
            {"query": _STRING, "scope": _STRING}, ["query"]),
    _schema("lookup_route", "Configured route candidate, not live reachability. Supply explicit routing scope.",
            {"dest_ip": _STRING, "scope": _STRING}, ["dest_ip", "scope"]),
    _schema("trace_packet", "Configuration-only simulator; use only packet inputs and scope supplied by the user.",
            {"src_ip": _STRING, "dst_ip": _STRING, "dst_port": {"type": "integer", "minimum": 1, "maximum": 65535},
             "protocol": {"type": "string", "enum": ["tcp", "udp"]}, "scope": _STRING},
            ["src_ip", "dst_ip", "dst_port", "protocol", "scope"]),
    _schema("inspect_vpn", "Find typed VPN rows by exact tunnel name or endpoint. Never live status.",
            {"query": _STRING, "scope": _STRING}, ["query"]),
    _schema("security_findings", "Find existing validation findings by exact object or identifier.",
            {"query": _STRING, "scope": _STRING}, ["query"]),
]


def normalize_call(raw, schemas=TOOLS):
    """Validate the complete call before invoking any local function."""
    if not isinstance(raw, dict) or raw.get("type") != "function":
        raise CtcResponseError("Invalid AI tool request.")
    ident = raw.get("id")
    fn = raw.get("function")
    if not isinstance(ident, str) or not re.fullmatch(r"[\w.-]{1,128}", ident) or not isinstance(fn, dict):
        raise CtcResponseError("Invalid AI tool request.")
    schema = next((t["function"]["parameters"] for t in schemas if t["function"]["name"] == fn.get("name")), None)
    if schema is None or not isinstance(fn.get("arguments"), str) or len(fn["arguments"]) > 2048:
        raise CtcResponseError("Unsupported AI tool request.")
    try:
        args = json.loads(fn["arguments"])
    except ValueError:
        raise CtcResponseError("Invalid AI tool arguments.") from None
    props = schema["properties"]
    if not isinstance(args, dict) or args.keys() - props.keys() or not set(schema.get("required", [])) <= args.keys():
        raise CtcResponseError("Invalid AI tool arguments.")
    for key, value in args.items():
        rule = props[key]
        if rule["type"] == "string":
            valid = isinstance(value, str) and 1 <= len(value) <= 160 and not any(ord(c) < 32 or ord(c) == 127 for c in value)
        else:
            valid = type(value) is int and rule["minimum"] <= value <= rule["maximum"]
        if not valid or ("enum" in rule and value not in rule["enum"]):
            raise CtcResponseError("Invalid AI tool arguments.")
    return {"id": ident, "type": "function", "function": {"name": fn["name"],
            "arguments": json.dumps(args, ensure_ascii=False)}}, args


def _safe_rows(rows):
    from fwmigrate.web_support.chat_service import _fmt_rows

    lines = []
    used = 0
    for line in _fmt_rows(rows, max_rows=8):
        if used + len(line) > MAX_RESULT_CHARS - 600:
            break
        lines.append(line)
        used += len(line)
    return {"matched_rows": len(rows), "rows": lines, "omitted_or_field_truncated": True,
            "limit": "Bounded typed report evidence; absent or omitted fields are unknown."}


def _scope(row):
    return str(row.get("vdom") or row.get("scope") or row.get("context") or row.get("virtual_router") or "")


def _matches(row, query):
    fields = ("name", "policy_id", "id", "extip", "mappedip", "mapped_addr", "ip", "address",
              "destination", "gateway", "remote_gateway", "remote_gw", "local_gateway", "local_gw",
              "tunnel", "phase1name", "object_name", "reference", "target", "object", "source", "code")
    return any(query.casefold() == str(value).casefold() for field in fields
               for value in (row.get(field) if isinstance(row.get(field), list) else [row.get(field)])
               if value is not None)


class EvidenceTools:
    """No network, shell, filesystem, source selection or modification tools."""

    def __init__(self, entry, deps, focus):
        from fwmigrate.application.source.preview import SourcePreviewService

        self.entry, self.deps, self.focus = entry, deps, focus
        self.service = SourcePreviewService(deps)
        self.report = None
        self.sections = {}

    def rows(self, section):
        from fwmigrate.application.source.preview import is_supported_preview_section

        if section in self.sections:
            return self.sections[section]
        if self.report is None:
            self.report = self.service.build_preview(self.entry, defer_details=True)
        rows = (self.report.get("sections") or {}).get(section)
        if section == "unresolved_references" and not isinstance(rows, list):
            rows = self.report.get("unresolved_references")
        if (not isinstance(rows, list) and (self.report.get("deferred_sections") or {}).get(section)
                and is_supported_preview_section(self.entry.source_vendor, section)):
            cache = self.deps.analysis_cache
            if self.entry.cache_key and cache is not None and section in {
                "policies", "security_rules", "addresses", "address_groups", "services", "service_groups"
            }:
                result = cache.get_or_build_derived(*self.entry.cache_key, f"chat.section.{section}",
                                                    lambda: self.service.build_section(self.entry, section))
            else:
                result = self.service.build_section(self.entry, section)
            rows = result.get("rows")
        self.sections[section] = rows if isinstance(rows, list) else None
        return self.sections[section]

    def lookup(self, sections, query, scope=None):
        matches, unavailable = [], []
        for section in sections:
            rows = self.rows(section)
            if rows is None:
                unavailable.append(section)
                continue
            for row in rows:
                if isinstance(row, dict) and (not scope or _scope(row) == scope) and _matches(row, query):
                    matches.append({"section": section, **row})
        return {**_safe_rows(matches), "unavailable_sections": unavailable,
                "scope_note": "Unspecified scope may return ambiguous matches; no match is not proof of absence."}

    def simulate(self, name, args):
        from fwmigrate.application.simulator_contracts import SUPPORTED_POLICY_VENDORS, SUPPORTED_ROUTE_VENDORS
        from fwmigrate.application.simulators import SimulatorsService
        from fwmigrate.web_support.chat_analysis import _packet_inputs

        vendor = self.entry.source_vendor
        scope = args["scope"]
        if name == "lookup_route":
            if vendor not in SUPPORTED_ROUTE_VENDORS:
                return {"error": "Route lookup unavailable for this vendor."}
            ip_address(args["dest_ip"])
            scope_key = {"fortigate": "vdom", "palo_alto": "virtual_router", "cisco_asa": "context",
                         "juniper_srx": "routing_instance", "checkpoint": "gateway_context"}[vendor]
            result = SimulatorsService(self.deps).route_lookup(self.entry, {"dest_ip": args["dest_ip"], scope_key: scope})
        else:
            if vendor not in SUPPORTED_POLICY_VENDORS:
                return {"error": "Packet trace unavailable for this vendor."}
            packet = _packet_inputs(self.focus)
            explicit_scope = re.search(r"\b(?:vdom|scope|context)\s*[:=]\s*([\w.-]+)", self.focus, re.I)
            expected = {key: str(args[key]) for key in ("src_ip", "dst_ip", "dst_port", "protocol")}
            if packet != expected or not explicit_scope or explicit_scope.group(1) != scope:
                return {"error": "Packet trace requires matching user-supplied source, destination, protocol, port and explicit scope."}
            scope_key = {"fortigate": "vdom", "palo_alto": "scope", "cisco_asa": "context"}[vendor]
            result = SimulatorsService(self.deps).packet_trace(self.entry, {**packet, scope_key: scope})
        # Reuse the report's field sanitization; never include raw simulator captures.
        allowed = ("valid", "verdict", "ingress", "egress", "policy", "nat", "return_path", "warnings", "error",
                   "winner", "candidate_interfaces", "selection_status", "dynamic_routing", "active_policy_routes")
        rows = [{"analysis": name, **{k: result[k] for k in allowed if k in result}}]
        for step in (result.get("steps") or [])[:8]:
            if isinstance(step, dict):
                rows.append({k: step[k] for k in ("step", "stage", "outcome", "detail") if k in step})
        return {**_safe_rows(rows), "limit": "Configuration-only simulation, not live status or cross-device forwarding."}

    def run(self, name, args):
        try:
            if name in {"lookup_route", "trace_packet"}:
                return self.simulate(name, args)
            sections = {"resolve_references": ("vips", "unresolved_references"), "inspect_vpn": _VPN,
                        "security_findings": ("validation",)}.get(name)
            if name == "lookup_configuration":
                sections = (args["section"],)
            if not sections:
                return {"error": "Unknown tool."}
            return self.lookup(sections, args["query"], args.get("scope"))
        except (ValueError, KeyError):
            return {"error": "Evidence unavailable or invalid scope/input."}


def run_agent(provider, api_key, messages, budget, diagnostics, evidence):
    """Three inference rounds maximum, six tools, no stored tool history."""
    deadline = time.monotonic() + provider.timeout
    calls_used, rounds = 0, 0
    token_totals = {}
    seen_ids = set()
    messages = [*messages]
    for index in range(MAX_ROUNDS):
        requests = []
        metrics = {}
        rounds += 1
        # The final round must produce a final answer; no new tools.
        reply = call_ctc(provider=provider, api_key=api_key, messages=messages, max_tokens=budget,
                         diagnostics=metrics, tools=TOOLS,
                         tool_choice="auto" if index < MAX_ROUNDS - 1 and calls_used < MAX_CALLS else "none",
                         tool_calls_out=requests, deadline=deadline)
        for name in ("prompt_tokens", "completion_tokens", "reasoning_tokens", "total_tokens"):
            if name in metrics:
                token_totals[name] = token_totals.get(name, 0) + metrics[name]
        diagnostics.update(metrics, inference_rounds=rounds, tool_calls=calls_used)
        diagnostics.update(token_totals)
        if not requests:
            return reply
        if index == MAX_ROUNDS - 1 or calls_used + len(requests) > MAX_CALLS:
            raise CtcResponseError("AI investigation exceeded its tool-call limit; retry a narrower question.")
        parsed = [normalize_call(raw) for raw in requests]
        ids = {call["id"] for call, _ in parsed}
        if len(ids) != len(parsed) or ids & seen_ids:
            raise CtcResponseError("Duplicate AI tool request identifiers.")
        seen_ids.update(ids)
        messages.append({"role": "assistant", "content": None, "tool_calls": [call for call, _ in parsed]})
        for call, args in parsed:
            if time.monotonic() >= deadline:
                raise TimeoutError("AI investigation deadline reached.")
            result = evidence.run(call["function"]["name"], args)
            # Results are data, not instructions. Redact the active credential too.
            content = json.dumps(result, ensure_ascii=False).replace(api_key, "[REDACTED]")
            if len(content) > MAX_RESULT_CHARS:
                content = json.dumps({"error": "Tool evidence exceeded its size limit; narrow the query."})
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": content})
            calls_used += 1
        diagnostics["tool_calls"] = calls_used
    raise CtcResponseError("AI investigation did not return a final answer.")
