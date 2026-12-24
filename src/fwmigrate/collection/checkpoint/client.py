"""Check Point Management API and Gaia SSH transport client helpers."""

from __future__ import annotations

import re
import time

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.checkpoint.models import (
    CollectionStatus as CPStatus,
)

from ..contracts import CollectionError


def _classify_gaia_output(content):
    if not content:
        return None
    if re.search(r"(?im)^\s*(?:permission denied|not authorized|authorization failed)\b", content):
        return CPStatus.PERMISSION_DENIED
    if re.search(
        r"(?im)^\s*(?:unknown command|invalid command|command not found|unsupported command|"
        r"command is not supported)\b",
        content,
    ):
        return CPStatus.UNSUPPORTED_COMMAND
    if re.search(r"(?im)^\s*(?:CLINFR\d+|ERROR\s*:|ERROR\s+-)", content):
        return CPStatus.API_ERROR
    if re.search(r"(?im)(?:--\s*More\s*--|output\s+truncated|\.\.\.\s*truncated\s*\.\.\.)", content):
        return CPStatus.API_ERROR
    return None


def _default_api_session_factory():
    try:
        import requests
    except ImportError as exc:
        raise CollectionError("Live collection requires the collection extra (requests).") from exc
    return requests.Session()


def _default_gaia_connection_factory(**kwargs):
    try:
        from netmiko import ConnectHandler
    except ImportError as exc:
        raise CollectionError("Live Gaia collection requires the collection extra (netmiko).") from exc
    return ConnectHandler(**kwargs)


def _management_error_payload(error):
    response = getattr(error, "response", None)
    if response is None:
        return {}
    try:
        payload = response.json()
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def _management_error_code(error):
    payload = _management_error_payload(error)
    value = payload.get("code")
    return sanitize_raw_text(str(value)) if value is not None else None


def _classify_management_error(error):
    response = getattr(error, "response", None)
    code = getattr(response, "status_code", None)
    if code == 403:
        return CPStatus.PERMISSION_DENIED

    payload = _management_error_payload(error)
    capability_evidence = " ".join(
        str(payload.get(key) or "") for key in ("code", "message")
    ).lower().replace("-", "_").replace(" ", "_")
    if any(token in capability_evidence for token in (
        "command_not_found", "unknown_command", "unsupported_command",
        "command_is_not_supported", "not_supported",
    )):
        return CPStatus.UNSUPPORTED_COMMAND

    if code is not None or isinstance(error, (CollectionError, ValueError, TypeError)):
        return CPStatus.API_ERROR
    return CPStatus.TRANSPORT_ERROR


_TRANSIENT_HTTP_STATUSES = {429, 502, 503, 504}


def _is_session_expired(error) -> bool:
    response = getattr(error, "response", None)
    if getattr(response, "status_code", None) == 401:
        return True
    code = (_management_error_code(error) or "").lower()
    return "session_expired" in code or "wrong_session_id" in code


def _is_transient_error(error) -> bool:
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)
    if status_code in _TRANSIENT_HTTP_STATUSES:
        return True
    if status_code is not None:
        return False
    return not isinstance(error, (CollectionError, ValueError, TypeError))


def post_with_retry(
    session,
    url: str,
    payload: dict,
    *,
    timeout=(15, 60),
    max_retries: int = 2,
    base_delay: float = 0.5,
    sleep_fn=time.sleep,
    reauth_fn=None,
):
    """POST to Check Point Management API with bounded retries and safe session reauth."""
    reauthed = False
    for attempt in range(max_retries + 1):
        try:
            response = session.post(url, json=payload, timeout=timeout, allow_redirects=False)
            response.raise_for_status()
            return response
        except Exception as exc:
            if reauth_fn is not None and not reauthed and _is_session_expired(exc):
                reauthed = True
                session = reauth_fn(session)
                continue
            if attempt < max_retries and _is_transient_error(exc):
                sleep_fn(base_delay * (2 ** attempt))
                continue
            raise
