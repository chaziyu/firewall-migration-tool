"""CTC inference transport and validated local provider provisioning."""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CtcProvider:
    base_url: str
    model: str
    timeout: float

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


_PROVIDER_FIELDS = frozenset({"enabled", "base_url", "model", "timeout", "allow_http"})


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
    return CtcProvider(url, model, timeout)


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
                "timeout": provider.timeout, "allow_http": int(provider.insecure_http)}
    return metadata, provider, key


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def call_ctc(*, provider: CtcProvider, api_key: str, messages: list[dict[str, str]],
             max_tokens: int = 2048) -> str:
    payload = {
        "model": provider.model, "messages": messages, "temperature": 0.1,
        "max_tokens": max_tokens, "stream": False,
    }
    req = urllib.request.Request(
        provider.base_url + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + api_key},
        method="POST",
    )
    # Never forward credentials to a redirect target or an inherited HTTP proxy.
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=provider.timeout) as response:
        data = response.read(2_000_001)
        if len(data) > 2_000_000:
            raise ValueError("AI response too large")
        body = json.loads(data)
    reply = body["choices"][0]["message"]["content"]
    if not isinstance(reply, str) or not reply.strip():
        raise ValueError("Empty model reply")
    return reply.strip()


def provider_error(exc: Exception) -> str:
    """Never return upstream response bodies, URLs or credentials."""
    if isinstance(exc, urllib.error.HTTPError):
        return {
            401: "Authentication failed. Check your API credential.",
            403: "Access denied by the AI provider.",
            404: "AI endpoint or model unavailable.",
            429: "AI provider rate limit reached. Retry later.",
        }.get(exc.code, f"AI provider request failed (HTTP {exc.code}).")
    if isinstance(exc, (TimeoutError, urllib.error.URLError, OSError)):
        return "Could not connect to the AI provider or the request timed out."
    return "AI provider returned an invalid response or the request failed."
