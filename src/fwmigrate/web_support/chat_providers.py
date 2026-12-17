"""Approved AI provider transport. Endpoints are deployment configuration, never request input."""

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


def ctc_provider(*, desktop: bool = False) -> CtcProvider | None:
    """Prefer verified HTTPS; allow explicit private IPv4 HTTP compatibility."""
    config = {}
    if desktop and os.environ.get("LOCALAPPDATA"):
        try:
            path = Path(os.environ["LOCALAPPDATA"]) / "FirewallMigrationTool" / "ai" / "provider.json"
            config = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(config, dict):
                config = {}
        except (OSError, ValueError):
            pass
    enabled = os.environ.get("FWMIGRATE_AI_CTC_ENABLED", str(config.get("enabled", 0)))
    if enabled != "1":
        return None
    url = os.environ.get("FWMIGRATE_AI_CTC_BASE_URL", str(config.get("base_url", ""))).strip().rstrip("/")
    model = os.environ.get("FWMIGRATE_AI_CTC_MODEL", str(config.get("model", ""))).strip()
    allow_http = os.environ.get("FWMIGRATE_AI_CTC_ALLOW_HTTP", str(config.get("allow_http", 0))) == "1"
    try:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or not model
            or any(c.isspace() for c in url) or parsed.port == 0
        ):
            return None
        if parsed.scheme == "http" and (not allow_http or not _private_ipv4_literal(parsed.hostname)):
            return None
        timeout = float(os.environ.get("FWMIGRATE_AI_CTC_TIMEOUT", str(config.get("timeout", 300))))
        if not 1 <= timeout <= 300:
            return None
    except ValueError:
        return None
    return CtcProvider(url, model, timeout)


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
