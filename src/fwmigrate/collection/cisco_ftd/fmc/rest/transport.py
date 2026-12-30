"""Authentication and HTTPS transport for on-premises Cisco FMC REST collection."""

import json
import os
import re
import threading
import time
from urllib.parse import urlparse

from ....contracts import CollectionError, validate_connection
from .discovery import select_domain


class RateLimiter:
    """Thread-safe minimum-interval rate limiter for FMC REST requests."""

    def __init__(self, requests_per_minute=None):
        self._min_interval = (60.0 / requests_per_minute) if requests_per_minute and requests_per_minute > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self):
        if self._min_interval <= 0.0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                time.sleep(self._next_allowed - now)
                now = time.monotonic()
            self._next_allowed = now + self._min_interval


def validate_fmc_options(connection):
    """Validate FMC connection options and enforce TLS certificate verification."""
    options = validate_connection(connection, port=443, optional=("domain", "ca_cert", "scope", "device_id", "management_mode"))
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
    if isinstance(connection.get("device_ids"), (list, tuple)):
        options["device_ids"] = [str(item).strip() for item in connection["device_ids"] if str(item).strip()]
    for key in ("scope", "device_id", "management_mode"):
        if not options.get(key):
            options.pop(key, None)
    return options


def _parse_domain_headers(headers):
    """Parse DOMAINS and DOMAIN_UUID headers returned by FMC auth endpoints."""
    try:
        raw_domains = json.loads(headers.get("DOMAINS", "[]"))
    except (TypeError, json.JSONDecodeError):
        raw_domains = []
    domains = [item for item in raw_domains if isinstance(item, dict)] if isinstance(raw_domains, list) else []
    domain_uuid = headers.get("DOMAIN_UUID")
    if isinstance(domain_uuid, str):
        domain_uuid = domain_uuid.strip()
    else:
        domain_uuid = ""
    if not domains and domain_uuid:
        domains = [{"uuid": domain_uuid, "name": domain_uuid}]
    return domains, domain_uuid


def authenticate(session, base, options, refresh=False):
    """Authenticate or refresh FMC access tokens and return discovered domain metadata."""
    endpoint = "/api/fmc_platform/v1/auth/refreshtoken" if refresh else "/api/fmc_platform/v1/auth/generatetoken"
    kwargs = {"timeout": (15, 60), "allow_redirects": False}
    if refresh:
        kwargs["headers"] = {"X-auth-refresh-token": session.headers.get("X-auth-refresh-token", "")}
    else:
        kwargs["auth"] = (options["username"], options["password"])
    response = session.post(base + endpoint, **kwargs)
    if getattr(response, "is_redirect", False) or 300 <= response.status_code < 400:
        raise CollectionError("FMC authentication redirect was rejected.")
    if response.status_code == 401:
        raise CollectionError("FMC authentication failed: invalid credentials or expired token.")
    if response.status_code == 403:
        raise CollectionError("FMC authentication denied: account lacks required permissions.")
    response.raise_for_status()
    token = response.headers.get("X-auth-access-token")
    if not token:
        raise CollectionError("FMC authentication did not return an access token.")
    session.headers["X-auth-access-token"] = token
    refresh_token = response.headers.get("X-auth-refresh-token")
    if refresh_token:
        session.headers["X-auth-refresh-token"] = refresh_token
    domains, domain_uuid = _parse_domain_headers(response.headers)
    if domain_uuid:
        session._fmc_default_domain_uuid = domain_uuid
    return domains


def create_session(options, session_factory=None, authenticate_fn=authenticate, allow_unselected_domain=False):
    """Create an authenticated HTTPS session and resolve the target FMC domain."""
    if session_factory is None:
        try:
            import requests
        except ImportError as exc:
            raise CollectionError("Live collection requires the collection extra (requests).") from exc
        session = requests.Session()
    else:
        session = session_factory()
    session.verify = options["ca_cert"] if options.get("ca_cert") else options.get("verify_tls", True)
    session._fmc_options = options
    base = f'https://{options["host"]}:{options["port"]}'
    try:
        domains = authenticate_fn(session, base, options)
        session._fmc_domains = domains
        selected = select_domain(domains, options.get("domain"), allow_unselected=allow_unselected_domain)
        return session, base, selected
    except Exception:
        session.close()
        raise


def detect_server_version(session, base, get_fn=None):
    """Retrieve FMC software version metadata after authentication."""
    fetcher = get_fn or get_with_retry
    url = f"{base}/api/fmc_platform/v1/info/serverversion"
    try:
        response = fetcher(session, base, url)
        data = response.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    items = data.get("items")
    record = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else data
    raw_version = record.get("serverVersion") or record.get("version")
    if not isinstance(raw_version, str) or not raw_version.strip():
        return None
    raw_version = raw_version.strip()
    match = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", raw_version)
    return {
        "server_version": raw_version,
        "fmc_version": match.group(1) if match else raw_version,
        "vdb_version": record.get("vdbVersion"),
        "sru_version": record.get("sruVersion"),
    }


def get_with_retry(session, base, url, authenticate_fn=authenticate, rate_limiter=None):
    """Perform a same-origin HTTPS GET with token refresh and bounded transient retries."""
    parsed, origin = urlparse(url), urlparse(base)
    if parsed.scheme != "https" or parsed.netloc != origin.netloc:
        raise ValueError("FMC request URL is outside the authenticated HTTPS origin.")
    refreshed = False
    for attempt in range(4):
        if rate_limiter is not None:
            rate_limiter.acquire()
        try:
            response = session.get(url, timeout=(15, 60), allow_redirects=False)
        except Exception as exc:
            if attempt < 3 and any(token in type(exc).__name__.lower() for token in ("timeout", "connectionerror")):
                time.sleep(min(2 ** attempt, 4))
                continue
            raise
        if getattr(response, "is_redirect", False) or 300 <= response.status_code < 400:
            raise ValueError("FMC API redirect was rejected.")
        if response.status_code == 401 and not refreshed:
            options = getattr(session, "_fmc_options", None)
            if not options:
                raise ValueError("FMC authentication expired.")
            if session.headers.get("X-auth-refresh-token"):
                try:
                    authenticate_fn(session, base, options, refresh=True)
                except Exception:
                    authenticate_fn(session, base, options)
            else:
                authenticate_fn(session, base, options)
            refreshed = True
            continue
        if response.status_code == 429 or 500 <= response.status_code <= 504:
            if attempt < 3:
                try:
                    retry_after = int(response.headers.get("Retry-After", 0))
                except (TypeError, ValueError):
                    retry_after = 0
                time.sleep(min(max(retry_after, 2 ** attempt), 4))
                continue
        response.raise_for_status()
        return response
    raise ValueError("FMC API retry limit reached.")
