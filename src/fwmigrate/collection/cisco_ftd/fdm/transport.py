"""OAuth authentication and HTTPS transport for Cisco FDM live collection."""

import os
import time
from urllib.parse import urlparse

from ...contracts import CollectionError, validate_connection

FDM_NATIVE_EXPORT_FORMAT = "cisco-fdm-native-export-v1"
_ALLOWED_METHODS = {"GET", "POST"}


def validate_fdm_options(connection):
    """Validate FDM connection options and enforce TLS certificate verification."""
    options = validate_connection(connection, port=443, optional=("ca_cert", "management_mode"))
    verify = connection.get("verify_tls", True)
    if not isinstance(verify, bool):
        raise ValueError("verify_tls must be a boolean.")
    if not verify:
        raise ValueError("TLS certificate verification cannot be disabled.")
    options["verify_tls"] = verify

    ca_cert = connection.get("ca_cert")
    if ca_cert is not None and not isinstance(ca_cert, str):
        raise ValueError("ca_cert must be a file path string.")
    if options.get("ca_cert"):
        if not os.path.isfile(options["ca_cert"]):
            raise ValueError("Custom CA certificate file was not found.")
    else:
        options.pop("ca_cert", None)

    deployed_only = connection.get("deployed_objects_only", True)
    if not isinstance(deployed_only, bool):
        raise ValueError("deployed_objects_only must be a boolean.")
    options["deployed_objects_only"] = deployed_only

    for key, default_val in (
        ("export_timeout_seconds", 600),
        ("poll_interval_seconds", 2.0),
        ("max_archive_bytes", 100_000_000),
        ("max_extracted_bytes", 250_000_000),
    ):
        val = connection.get(key, default_val)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val <= 0:
            raise ValueError(f"{key} must be a positive number.")
        options[key] = val

    if not options.get("management_mode"):
        options["management_mode"] = "fdm"
    return options


def authenticate(session, base, options, refresh=False):
    """Authenticate or refresh Cisco FDM OAuth access tokens."""
    url = f"{base}/api/fdm/latest/fdm/token"
    if refresh:
        refresh_token = getattr(session, "_fdm_refresh_token", "")
        if not refresh_token:
            raise CollectionError("FDM refresh token is unavailable.")
        payload = {"grant_type": "refresh_token", "refresh_token": refresh_token}
    else:
        payload = {
            "grant_type": "password",
            "username": options["username"],
            "password": options["password"],
        }

    response = session.post(url, json=payload, timeout=(15, 60), allow_redirects=False)
    if getattr(response, "is_redirect", False) or 300 <= response.status_code < 400:
        raise CollectionError("FDM authentication redirect was rejected.")
    if response.status_code == 401:
        raise CollectionError("FDM authentication failed: invalid credentials or expired token.")
    if response.status_code == 403:
        raise CollectionError("FDM authentication denied: account lacks required permissions.")
    response.raise_for_status()

    data = response.json()
    if not isinstance(data, dict):
        raise CollectionError("FDM authentication returned a malformed response.")
    access_token = data.get("access_token")
    if not isinstance(access_token, str) or not access_token.strip():
        raise CollectionError("FDM authentication did not return an access token.")
    session.headers["Authorization"] = f"Bearer {access_token.strip()}"
    refresh_token = data.get("refresh_token")
    if isinstance(refresh_token, str) and refresh_token.strip():
        session._fdm_refresh_token = refresh_token.strip()
    return data


def create_session(options, session_factory=None, authenticate_fn=authenticate):
    """Create an authenticated HTTPS session for Cisco FDM."""
    if session_factory is None:
        try:
            import requests
        except ImportError as exc:
            raise CollectionError("Live collection requires the collection extra (requests).") from exc
        session = requests.Session()
    else:
        session = session_factory()
    session.verify = options["ca_cert"] if options.get("ca_cert") else options.get("verify_tls", True)
    session._fdm_options = options
    base = f'https://{options["host"]}:{options["port"]}'
    try:
        authenticate_fn(session, base, options, refresh=False)
        return session, base
    except Exception:
        session.close()
        raise


def request_fdm(
    session,
    base,
    method,
    url,
    *,
    json_body=None,
    stream=False,
    authenticate_fn=authenticate,
):
    """Execute a same-origin HTTPS request against FDM with token refresh and safe GET retries."""
    upper_method = method.upper()
    if upper_method not in _ALLOWED_METHODS:
        raise ValueError(f"Unsupported FDM HTTP method: {method}")
    parsed, origin = urlparse(url), urlparse(base)
    if parsed.scheme != "https" or parsed.netloc != origin.netloc:
        raise ValueError("FDM request URL is outside the authenticated HTTPS origin.")

    refreshed = False
    max_attempts = 4 if upper_method == "GET" else 2
    for attempt in range(max_attempts):
        kwargs = {"timeout": (15, 60), "allow_redirects": False}
        if stream:
            kwargs["stream"] = True
        if json_body is not None:
            kwargs["json"] = json_body
        try:
            if upper_method == "GET":
                response = session.get(url, **kwargs)
            else:
                response = session.post(url, **kwargs)
        except Exception as exc:
            # Never blindly retry POST /action/configexport on ambiguous timeout.
            if upper_method == "GET" and attempt < max_attempts - 1 and any(
                token in type(exc).__name__.lower() for token in ("timeout", "connectionerror")
            ):
                time.sleep(min(2 ** attempt, 4))
                continue
            raise

        if getattr(response, "is_redirect", False) or 300 <= response.status_code < 400:
            raise ValueError("FDM API redirect was rejected.")

        if response.status_code == 401 and not refreshed:
            options = getattr(session, "_fdm_options", None)
            if not options:
                raise CollectionError("FDM authentication expired.")
            if getattr(session, "_fdm_refresh_token", ""):
                try:
                    authenticate_fn(session, base, options, refresh=True)
                except Exception:
                    authenticate_fn(session, base, options, refresh=False)
            else:
                authenticate_fn(session, base, options, refresh=False)
            refreshed = True
            continue

        if upper_method == "GET" and (response.status_code == 429 or 500 <= response.status_code <= 504):
            if attempt < max_attempts - 1:
                try:
                    retry_after = int(response.headers.get("Retry-After", 0))
                except (TypeError, ValueError):
                    retry_after = 0
                time.sleep(min(max(retry_after, 2 ** attempt), 4))
                continue

        if response.status_code == 403:
            raise CollectionError("FDM account lacks required permissions for this operation.")
        response.raise_for_status()
        return response

    raise CollectionError("FDM API retry limit reached.")
