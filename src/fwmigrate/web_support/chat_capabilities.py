"""Explicit synthetic capability probes; cache only non-secret results in RAM."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import OrderedDict

from fwmigrate.web_support.chat_providers import call_ctc, provider_error

_cache: OrderedDict = OrderedDict()
_lock = threading.Lock()
_TTL = 1800


def capabilities(provider) -> dict:
    with _lock:
        entry = _cache.get(provider)
        if entry and time.monotonic() - entry[0] < _TTL:
            _cache.move_to_end(provider)
            return dict(entry[1])
        return {}


def probe_capabilities(provider, api_key: str) -> dict:
    """No source data, credentials in prompts, or raw reasoning in results."""
    deadline = time.monotonic() + provider.timeout
    result = {"connection": False, "thinking_requested": False, "reasoning_observed": False,
              "sampling_sent": False, "tools_verified": False, "structured_verified": False,
              "server_context_limit": "unknown"}
    metrics = {}
    try:
        reply = call_ctc(provider=provider, api_key=api_key, max_tokens=1024, deadline=deadline,
                         diagnostics=metrics, messages=[{"role": "user",
                         "content": "Calculate 17 times 23. Return the number only."}])
        result.update(connection=bool(reply), thinking_requested=metrics.get("reasoning_sent") == "native",
                      reasoning_observed=bool(metrics.get("reasoning_observed") or metrics.get("reasoning_tokens", 0)),
                      sampling_sent=metrics.get("top_p_sent") is not None and metrics.get("top_k_sent") is not None)
        for name in ("temperature_sent", "top_p_sent", "top_k_sent", "reasoning_tokens", "finish_reason"):
            if name in metrics:
                result[name] = metrics[name]
    except Exception as exc:
        result["error"] = provider_error(exc)
        return result
    if not provider.gemma_native:
        return result

    # Verify a full tool round trip, not merely acceptance of a tools field.
    marker = secrets.token_hex(6)
    tools = [{"type": "function", "function": {"name": "probe_value",
              "description": "Return the synthetic verification value.",
              "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}}]
    messages = [{"role": "user", "content": "Call probe_value with no arguments, then return its exact value."}]
    calls: list = []
    try:
        call_ctc(provider=provider, api_key=api_key, messages=messages, tools=tools,
                 tool_calls_out=calls, max_tokens=1024, deadline=deadline)
        if len(calls) == 1:
            from fwmigrate.web_support.chat_agent import normalize_call

            call, args = normalize_call(calls[0], tools)
            if not args and call["function"]["name"] == "probe_value":
                messages.extend([{"role": "assistant", "content": None, "tool_calls": [call]},
                                 {"role": "tool", "tool_call_id": call["id"], "content": marker}])
                reply = call_ctc(provider=provider, api_key=api_key, messages=messages,
                                 tools=tools, tool_choice="none", max_tokens=1024, deadline=deadline)
                result["tools_verified"] = reply.strip() == marker
    except Exception:
        # Unsupported, malformed, or unsuccessful probe: fail closed.
        pass
    schema = {"type": "json_schema", "json_schema": {"name": "probe",
              "schema": {"type": "object", "properties": {"value": {"type": "integer", "enum": [7]}},
                         "required": ["value"], "additionalProperties": False}}}
    try:
        reply = call_ctc(provider=provider, api_key=api_key, max_tokens=1024, deadline=deadline,
                         response_format=schema, messages=[{"role": "user", "content": "Return JSON with value 7."}])
        result["structured_verified"] = json.loads(reply) == {"value": 7}
    except Exception:
        pass
    with _lock:
        _cache[provider] = (time.monotonic(), dict(result))
        _cache.move_to_end(provider)
        while len(_cache) > 32:
            _cache.popitem(last=False)
    return result
