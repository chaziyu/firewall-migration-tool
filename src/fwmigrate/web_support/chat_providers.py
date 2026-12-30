"""Google AI (Gemini) OpenAI-compatible REST client with dynamic model discovery."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

CHAT_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
MODELS_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=200"
DEFAULT_MODEL = "gemini-flash-lite-latest"
DEFAULT_TIMEOUT = 120.0
DEFAULT_MAX_TOKENS = 4096
MAX_RESPONSE_BYTES = 2_000_000

FALLBACK_MODELS: tuple[dict[str, str], ...] = (
    {"id": "gemini-flash-lite-latest", "label": "Gemini Flash-Lite Latest"},
    {"id": "gemini-4-hydrogen", "label": "Gemini 4 Hydrogen"},
    {"id": "gemini-4-helium", "label": "Gemini 4 Helium"},
)

ALLOWED_MODEL_IDS = tuple(item["id"] for item in FALLBACK_MODELS)
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,128}$")


class GoogleAIResponseError(RuntimeError):
    """Safe, user-facing error from Google AI response handling."""


def validate_api_key(value: object) -> str:
    """Validate a Google AI API key string strictly."""
    if not isinstance(value, str):
        raise ValueError("Invalid API key.")
    cleaned = value.strip()
    if len(cleaned) < 16 or len(cleaned) > 512 or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise ValueError("Invalid API key format.")
    return cleaned


def validate_model(model: object) -> str:
    """Validate a Gemini model identifier."""
    if not isinstance(model, str):
        raise ValueError("Invalid model ID.")
    cleaned = model.strip()
    if cleaned.startswith("models/"):
        cleaned = cleaned[len("models/"):]
    if not _MODEL_ID_RE.fullmatch(cleaned):
        raise ValueError("Invalid model ID.")
    return cleaned


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(req.full_url, code, "Redirect rejected", headers, fp)


def _model_sort_key(item: dict[str, str]) -> int:
    return ALLOWED_MODEL_IDS.index(item["id"]) if item["id"] in ALLOWED_MODEL_IDS else len(ALLOWED_MODEL_IDS)


def fetch_models(*, api_key: str, timeout: float = 20.0) -> list[dict[str, str]]:
    """Fetch allowed Gemini models (Flash-Lite Latest and Gemini 4 Hydrogen) using the x-goog-api-key header."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(
        MODELS_ENDPOINT,
        headers={"x-goog-api-key": api_key, "Accept": "application/json"},
        method="GET",
    )
    with opener.open(req, timeout=timeout) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise GoogleAIResponseError("Model list response exceeded the size limit.")
        try:
            body = json.loads(data)
        except (ValueError, UnicodeError):
            raise GoogleAIResponseError("Google AI returned invalid JSON for model list.") from None

    raw_models = body.get("models") if isinstance(body, dict) else None
    if not isinstance(raw_models, list):
        raise GoogleAIResponseError("Google AI returned an invalid model list.")

    seen: set[str] = set()
    models: list[dict[str, str]] = []
    for entry in raw_models:
        if not isinstance(entry, dict):
            continue
        methods = entry.get("supportedGenerationMethods")
        if not isinstance(methods, list) or "generateContent" not in methods:
            continue
        raw_name = entry.get("name")
        if not isinstance(raw_name, str):
            continue
        model_id = raw_name[len("models/"):] if raw_name.startswith("models/") else raw_name
        if model_id not in ALLOWED_MODEL_IDS or model_id in seen:
            continue
        seen.add(model_id)
        label = entry.get("displayName")
        models.append({
            "id": model_id,
            "label": label.strip() if isinstance(label, str) and label.strip() else model_id,
        })

    models.sort(key=_model_sort_key)
    return models or list(FALLBACK_MODELS)


def pick_default_model(models: list[dict[str, str]], preferred: str | None = None) -> str:
    """Keep the preferred model if available, otherwise pick the best default."""
    ids = {m["id"] for m in models}
    if preferred and preferred in ids:
        return preferred
    if DEFAULT_MODEL in ids:
        return DEFAULT_MODEL
    return models[0]["id"] if models else DEFAULT_MODEL


def _extract_reply(body: object) -> str:
    if not isinstance(body, dict):
        raise GoogleAIResponseError("Google AI returned an invalid response.")
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise GoogleAIResponseError("Google AI returned no completion choices.")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise GoogleAIResponseError("Google AI returned an invalid message.")
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        return content.strip()
    if isinstance(content, list):
        parts = [
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)
        ]
        joined = "\n".join(part for part in parts if part.strip()).strip()
        if joined:
            return joined
    raise GoogleAIResponseError("Google AI returned an empty response.")


def call_google_ai(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    max_tokens: int = DEFAULT_MAX_TOKENS,
    timeout: float = DEFAULT_TIMEOUT,
    diagnostics: dict | None = None,
) -> str:
    """Send one OpenAI-compatible chat completion request to Google AI (Gemini)."""
    cleaned_model = validate_model(model)
    payload = {
        "model": cleaned_model,
        "messages": messages,
        "max_tokens": max(16, min(int(max_tokens), 16384)),
    }
    headers = {
        "Authorization": "Bearer " + api_key,
        "Content-Type": "application/json",
    }
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(
        CHAT_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with opener.open(req, timeout=timeout) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise GoogleAIResponseError("AI response exceeded the size limit.")
        try:
            body = json.loads(data)
        except (ValueError, UnicodeError):
            raise GoogleAIResponseError("Google AI returned invalid JSON.") from None

    reply = _extract_reply(body)
    if diagnostics is not None and isinstance(body, dict):
        choices = body.get("choices") or []
        finish = choices[0].get("finish_reason") if choices and isinstance(choices[0], dict) else None
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        diagnostics.update(
            model=cleaned_model,
            finish_reason=finish,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
        )
    return reply


def provider_error(exc: Exception) -> str:
    """Return a sanitized error message without exposing API keys or upstream bodies."""
    if isinstance(exc, GoogleAIResponseError):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return {
            400: "Google AI rejected the request (HTTP 400). Check your API key and selected model.",
            401: "Authentication failed (HTTP 401). Check your Google AI API key.",
            403: "Access denied (HTTP 403). Check your Google AI API key permissions.",
            404: "Selected Gemini model was not found (HTTP 404). Refresh the model list.",
            429: "Google AI rate limit or quota reached (HTTP 429). Retry later.",
        }.get(exc.code, f"Google AI request failed (HTTP {exc.code}).")
    if isinstance(exc, (TimeoutError, urllib.error.URLError, OSError)):
        return "Could not reach Google AI or the request timed out."
    return "Google AI returned an invalid response or the request failed."
