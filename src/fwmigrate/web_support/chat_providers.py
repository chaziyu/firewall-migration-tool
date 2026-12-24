"""CTC inference transport and validated local provider provisioning."""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from collections import OrderedDict
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


DEFAULT_GENERATION_TOKENS = 8192
DETAILED_GENERATION_TOKENS = 16384
DEFAULT_CONTEXT_CHARS = 20000
MAX_CONTEXT_CHARS = 50000


@dataclass(frozen=True)
class CtcProvider:
    base_url: str
    model: str
    timeout: float
    reasoning_effort: str = "high"
    generation_tokens: int = DEFAULT_GENERATION_TOKENS
    detailed_generation_tokens: int = DETAILED_GENERATION_TOKENS
    context_chars: int = DEFAULT_CONTEXT_CHARS
    inference_profile: str = "auto"
    temperature: float | None = None
    top_p: float | None = None
    top_k: int | None = None
    agent_enabled: bool = False
    skills_enabled: bool = True

    @property
    def gemma_native(self) -> bool:
        return self.inference_profile == "gemma" or (self.inference_profile == "auto" and "gemma-4" in self.model.lower())

    @property
    def insecure_http(self) -> bool:
        return urllib.parse.urlsplit(self.base_url).scheme == "http"

    @property
    def identity(self) -> str:
        return self.base_url + "|" + self.model


_HTTP_PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))


def _private_ipv4_literal(host: str) -> bool:
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return any(address in network for network in _HTTP_PRIVATE_NETWORKS)


_PROVIDER_FIELDS = frozenset({"enabled", "base_url", "model", "timeout", "allow_http", "reasoning_effort",
                              "generation_tokens", "detailed_generation_tokens", "context_chars",
                              "inference_profile", "temperature", "top_p", "top_k", "agent_enabled", "skills_enabled"})


def provider_config_path() -> Path | None:
    root = os.environ.get("LOCALAPPDATA")
    return Path(root) / "FirewallMigrationTool" / "ai" / "provider.json" if root else None


def read_provider_config(path: Path) -> dict:
    """Read non-secret deployment metadata; reject unknown fields."""
    if path.stat().st_size > 16384:
        raise ValueError("Provider configuration is too large")
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(config, dict) or config.keys() - _PROVIDER_FIELDS:
        raise ValueError("Provider configuration must contain only supported non-secret fields")
    if any(type(value) not in (str, int, float) for value in config.values()):
        raise ValueError("Invalid provider configuration value")
    return config


def ctc_provider(imported_config: dict | None = None) -> CtcProvider | None:
    """Load local deployment settings. Caller must enforce local-only access."""
    config = dict(imported_config) if imported_config is not None else {}
    # V1 imports persisted the old medium default even when omitted from JSON.
    # Upgrade that legacy profile for the high-reasoning experiment; explicit V2
    # settings and process overrides still take precedence. No credential rewrite.
    if imported_config is not None and config.get("reasoning_effort") == "medium" and "generation_tokens" not in config:
        config["reasoning_effort"] = "high"
    # V4 imports persisted agent_enabled=1 even when the administrator omitted it.
    # Require a new explicit opt-in for old imported profiles; retain their credentials.
    if imported_config is not None and "skills_enabled" not in config:
        config.pop("agent_enabled", None)
    path = provider_config_path()
    if imported_config is None and path is not None:
        try:
            config = read_provider_config(path)
        except (OSError, ValueError):
            pass
    for field in _PROVIDER_FIELDS:
        value = os.environ.get("FWMIGRATE_AI_CTC_" + field.upper())
        if value is not None:
            config[field] = value
    return parse_provider_config(config)


def parse_provider_config(config: dict) -> CtcProvider | None:
    """Validate deployment metadata independently of runtime environment overrides."""
    if str(config.get("enabled", 0)) != "1":
        return None
    url = str(config.get("base_url", "")).strip().rstrip("/")
    model = str(config.get("model", "")).strip()
    allow_http = str(config.get("allow_http", 0)) == "1"
    try:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or not model
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c in "|\\\\" for c in url)
            or any(ord(c) < 32 or ord(c) == 127 or c == "|" for c in model) or parsed.port == 0
        ):
            return None
        if parsed.scheme == "http" and (not allow_http or not _private_ipv4_literal(parsed.hostname)):
            return None
        timeout = float(config.get("timeout", 300))
        if not 1 <= timeout <= 300:
            return None
    except ValueError:
        return None
    reasoning = str(config.get("reasoning_effort", "high")).strip().lower()
    if reasoning not in {"off", "low", "medium", "high"}:
        return None
    try:
        generation = int(str(config.get("generation_tokens", DEFAULT_GENERATION_TOKENS)))
        detailed = int(str(config.get("detailed_generation_tokens", DETAILED_GENERATION_TOKENS)))
        context = int(str(config.get("context_chars", DEFAULT_CONTEXT_CHARS)))
    except ValueError:
        return None
    if not (256 <= generation <= detailed <= 32768 and 4000 <= context <= MAX_CONTEXT_CHARS):
        return None
    profile = str(config.get("inference_profile", "auto")).lower()
    agent = str(config.get("agent_enabled", 0))
    skills = str(config.get("skills_enabled", 1))
    if profile not in {"auto", "legacy", "gemma"} or agent not in {"0", "1"} or skills not in {"0", "1"}:
        return None
    try:
        temperature = float(config["temperature"]) if "temperature" in config else None
        top_p = float(config["top_p"]) if "top_p" in config else None
        top_k = int(str(config["top_k"])) if "top_k" in config else None
    except (ValueError, TypeError):
        return None
    if ((temperature is not None and not 0 <= temperature <= 2)
            or (top_p is not None and not 0 < top_p <= 1)
            or (top_k is not None and not 1 <= top_k <= 1024)):
        return None
    return CtcProvider(url, model, timeout, reasoning, generation, detailed, context,
                       profile, temperature, top_p, top_k, agent == "1", skills == "1")


def parse_provisioning(payload: object) -> tuple[dict, CtcProvider, str]:
    """Validate a complete, versioned local CTC provisioning document."""
    allowed = _PROVIDER_FIELDS | {"schema_version", "provider", "api_key"}
    if not isinstance(payload, dict) or payload.keys() - allowed:
        raise ValueError("Unsupported provisioning fields.")
    if type(payload.get("schema_version")) is not int or payload["schema_version"] != 1 or payload.get("provider") != "ctc":
        raise ValueError("Unsupported provider or schema version.")
    config = {field: payload[field] for field in _PROVIDER_FIELDS if field in payload}
    if any(type(value) not in (str, int, float) for value in config.values()):
        raise ValueError("Invalid provider settings.")
    if type(config.get("base_url")) is not str or type(config.get("model")) is not str:
        raise ValueError("Endpoint and model are required.")
    if len(config["base_url"]) > 2048 or len(config["model"]) > 256:
        raise ValueError("Endpoint or model is too long.")
    provider = parse_provider_config(config)
    if provider is None:
        raise ValueError("Invalid or disabled provider configuration.")
    parsed = urllib.parse.urlsplit(provider.base_url)
    # Imports can initiate authenticated outbound requests. Restrict to literal
    # private IPv4 addresses, preventing DNS rebinding and public destinations.
    if not _private_ipv4_literal(parsed.hostname or ""):
        raise ValueError("Imported endpoint must use an approved private IPv4 address.")
    if not parsed.path or any(c in provider.base_url for c in "\\\\%") or parsed.path.endswith("/chat/completions"):
        raise ValueError("Use the API base URL, without the chat/completions suffix.")
    key = payload.get("api_key")
    if not isinstance(key, str) or not 1 <= len(key) <= 4096 or not key.isascii() or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in key):
        raise ValueError("Invalid or missing API token.")
    metadata = {"enabled": 1, "base_url": provider.base_url, "model": provider.model,
                "timeout": provider.timeout, "allow_http": int(provider.insecure_http),
                "reasoning_effort": provider.reasoning_effort, "generation_tokens": provider.generation_tokens,
                "detailed_generation_tokens": provider.detailed_generation_tokens, "context_chars": provider.context_chars}
    metadata.update(inference_profile=provider.inference_profile, agent_enabled=int(provider.agent_enabled),
                    skills_enabled=int(provider.skills_enabled))
    for field in ("temperature", "top_p", "top_k"):
        value = getattr(provider, field)
        if value is not None:
            metadata[field] = value
    return metadata, provider, key


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Bounded process-local negative capability cache. Never cache tokens or prompts.
_rejected_reasoning: OrderedDict[tuple[str, str], None] = OrderedDict()
_reasoning_lock = threading.Lock()


def effective_reasoning_effort(provider: CtcProvider) -> str:
    with _reasoning_lock:
        return "off" if (provider.identity, provider.reasoning_effort) in _rejected_reasoning else provider.reasoning_effort


def _parameter_rejected(exc: urllib.error.HTTPError, fields: tuple[str, ...]) -> bool:
    if exc.code not in (400, 422) or exc.fp is None:
        return False
    try:
        body = json.loads(exc.read(8192))
        error = body.get("error", {})
        if not isinstance(error, dict):
            return False
        message = str(error.get("message", "")).lower()
        code = str(error.get("code", "")).lower()
        param = str(error.get("param", "")).lower()
        return any(field == param or field in message for field in fields) and (
            code in {"unsupported_parameter", "unknown_parameter", "unrecognized_parameter"}
            or any(word in message for word in ("unsupported", "not supported", "unknown parameter", "unrecognized", "unexpected"))
        )
    except (ValueError, OSError, AttributeError):
        return False


def _reasoning_rejected(exc: urllib.error.HTTPError) -> bool:
    return _parameter_rejected(exc, ("reasoning_effort",))


_rejected_native: OrderedDict[tuple, None] = OrderedDict()


def _native_key(provider: CtcProvider) -> tuple:
    return (provider.identity, provider.inference_profile, provider.temperature,
            provider.top_p, provider.top_k, provider.reasoning_effort)


def _remember_rejection(cache: OrderedDict, key: tuple) -> None:
    with _reasoning_lock:
        cache[key] = None
        cache.move_to_end(key)
        while len(cache) > 32:
            cache.popitem(last=False)


class CtcResponseError(ValueError):
    """Safe, fixed response category; never contains upstream text."""


def _completion(body: object, diagnostics: dict, tool_calls_out: list | None = None) -> str:
    if not isinstance(body, dict):
        raise CtcResponseError("AI provider returned malformed JSON response.")
    usage = body.get("usage")
    if isinstance(usage, dict):
        details = usage.get("completion_tokens_details")
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage.get(key)
            if type(value) is int and 0 <= value <= 100000000:
                diagnostics[key] = value
        reasoning = details.get("reasoning_tokens") if isinstance(details, dict) else usage.get("reasoning_tokens")
        if type(reasoning) is int and 0 <= reasoning <= 100000000:
            diagnostics["reasoning_tokens"] = reasoning
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise CtcResponseError("AI provider response did not contain a completion.")
    choice = choices[0]
    reason = choice.get("finish_reason")
    if isinstance(reason, str):
        diagnostics["finish_reason"] = reason if reason in {"stop", "length", "content_filter", "tool_calls", "function_call"} else "other"
    message = choice.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if reason == "content_filter":
        raise CtcResponseError("AI provider filtered the response.")
    if isinstance(message, dict) and message.get("tool_calls"):
        calls = message["tool_calls"]
        if (tool_calls_out is None or reason != "tool_calls" or not isinstance(calls, list)
                or not 1 <= len(calls) <= 6):
            raise CtcResponseError("AI provider requested an unsupported tool call.")
        tool_calls_out.extend(calls)
        return ""
    if reason in ("tool_calls", "function_call"):
        raise CtcResponseError("AI provider requested an unsupported tool call.")
    if not isinstance(content, str) or not content.strip():
        if reason == "length":
            raise CtcResponseError("AI generation limit reached before a final answer. Increase the supported token budget or reduce reasoning effort.")
        raise CtcResponseError("AI provider returned no final answer.")
    # A missing reasoning parser must not expose raw model thought channels.
    if any(marker in content for marker in ("<|channel>", "<|think|>", "<channel|>", "<|tool_call>")):
        raise CtcResponseError("AI provider returned unparsed model channels. Check the server reasoning/tool parser.")
    diagnostics["truncated"] = reason == "length"
    return content.strip()


def call_ctc(*, provider: CtcProvider, api_key: str, messages: list[dict],
             max_tokens: int | None = None, diagnostics: dict | None = None,
             tools: list | None = None, tool_calls_out: list | None = None,
             tool_choice: str = "auto",
             response_format: dict | None = None, deadline: float | None = None) -> str:
    max_tokens = provider.generation_tokens if max_tokens is None else max_tokens
    metrics = diagnostics if diagnostics is not None else {}
    native = provider.gemma_native
    with _reasoning_lock:
        native_rejected = _native_key(provider) in _rejected_native
    payload = {
        "model": provider.model, "messages": messages,
        "temperature": provider.temperature if provider.temperature is not None else (0.6 if native else 0.1),
        "max_tokens": max_tokens, "stream": False,
    }
    effort = effective_reasoning_effort(provider)
    metrics.update(generation_budget=max_tokens, reasoning_requested=provider.reasoning_effort,
                   reasoning_sent="off", reasoning_fallback=False,
                   request_chars=len(json.dumps(messages, ensure_ascii=False)),
                   inference_profile="gemma" if native else "legacy")
    if native and not native_rejected:
        payload["top_p"] = provider.top_p if provider.top_p is not None else 0.95
        payload["top_k"] = provider.top_k if provider.top_k is not None else 64
        payload["chat_template_kwargs"] = {"enable_thinking": effort != "off" and max_tokens > 16}
        metrics["reasoning_sent"] = "native" if payload["chat_template_kwargs"]["enable_thinking"] else "off"
    elif not native:
        if provider.top_p is not None:
            payload["top_p"] = provider.top_p
        if provider.top_k is not None:
            payload["top_k"] = provider.top_k
        if effort != "off" and max_tokens > 16:
            payload["reasoning_effort"] = effort
            metrics["reasoning_sent"] = effort
    else:
        metrics["reasoning_fallback"] = True
    if tools:
        payload.update(tools=tools, tool_choice=tool_choice)
    if response_format is not None:
        payload["response_format"] = response_format
    # Never forward credentials to a redirect target or an inherited HTTP proxy.
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))

    def send():
        req = urllib.request.Request(
            provider.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + api_key},
            method="POST",
        )
        timeout = provider.timeout if deadline is None else min(provider.timeout, deadline - time.monotonic())
        if timeout <= 0:
            raise TimeoutError("AI request deadline reached.")
        with opener.open(req, timeout=timeout) as response:
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                raise CtcResponseError("AI provider response exceeded the size limit.")
            try:
                return json.loads(data)
            except (ValueError, UnicodeError):
                raise CtcResponseError("AI provider returned invalid JSON.") from None

    try:
        body = send()
    except urllib.error.HTTPError as exc:
        if native and "chat_template_kwargs" in payload:
            if not _parameter_rejected(exc, ("chat_template_kwargs", "enable_thinking", "top_k", "top_p")):
                raise
            exc.close()
            _remember_rejection(_rejected_native, _native_key(provider))
            for field in ("chat_template_kwargs", "top_p", "top_k"):
                payload.pop(field, None)
        elif "reasoning_effort" in payload and _reasoning_rejected(exc):
            exc.close()
            _remember_rejection(_rejected_reasoning, (provider.identity, provider.reasoning_effort))
            del payload["reasoning_effort"]
        else:
            raise
        metrics.update(reasoning_sent="off", reasoning_fallback=True)
        body = send()
    metrics["temperature_sent"] = payload["temperature"]
    metrics["top_p_sent"] = payload.get("top_p")
    metrics["top_k_sent"] = payload.get("top_k")
    if native and isinstance(body, dict):
        choices = body.get("choices")
        message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        metrics["reasoning_observed"] = bool(isinstance(message, dict) and
                                             (message.get("reasoning") or message.get("reasoning_content")))
    return _completion(body, metrics, tool_calls_out)


def provider_error(exc: Exception) -> str:
    """Never return upstream response bodies, URLs or credentials."""
    if isinstance(exc, CtcResponseError):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return {
            400: "AI provider rejected the request (HTTP 400). Check supported generation budget and reasoning settings.",
            401: "Authentication failed. Check your API credential.",
            403: "Access denied by the AI provider.",
            404: "AI endpoint or model unavailable.",
            422: "AI provider rejected the request parameters (HTTP 422). Check model limits.",
            429: "AI provider rate limit reached. Retry later.",
        }.get(exc.code, f"AI provider request failed (HTTP {exc.code}).")
    if isinstance(exc, (TimeoutError, urllib.error.URLError, OSError)):
        return "Could not connect to the AI provider or the request timed out."
    return "AI provider returned an invalid response or the request failed."
