"""Check Point Management API authentication and option validation."""

from __future__ import annotations


from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ..contracts import CollectionError, validate_connection


def validate_options(connection):
    options = validate_connection(
        connection,
        port=443,
        optional=("domain", "package", "layer", "gateway", "gaia_member", "gaia_host", "gaia_username", "gaia_password", "gaia_key_file", "ca_bundle"),
    )
    options["verify_tls"] = connection.get("verify_tls", True)
    if not isinstance(options["verify_tls"], bool):
        raise ValueError("verify_tls must be a boolean.")
    if not options["verify_tls"]:
        raise ValueError("TLS certificate verification cannot be disabled.")
    if options["ca_bundle"]:
        from pathlib import Path
        ca_path = Path(options["ca_bundle"])
        if not ca_path.is_file():
            raise ValueError("Custom CA certificate bundle path does not exist.")
    try:
        options["gaia_port"] = int(connection.get("gaia_port", 22))
    except (TypeError, ValueError) as exc:
        raise ValueError("Gaia SSH port must be between 1 and 65535.") from exc
    if options["gaia_host"] and (
        not options["gaia_username"]
        or (not options["gaia_password"] and not options["gaia_key_file"])
        or not 1 <= options["gaia_port"] <= 65535
    ):
        raise ValueError("Gaia SSH host, username, password or key file, and valid port are required together.")
    if options["gaia_key_file"]:
        from pathlib import Path
        if not Path(options["gaia_key_file"]).is_file():
            raise ValueError("Gaia SSH key file does not exist.")
    if any(character in options["gaia_host"] for character in "/@?#\\"):
        raise ValueError("Gaia SSH host must be a hostname or IP address.")
    return options


def open_session(api_session_factory, options):
    session = api_session_factory()
    session.verify = options.get("ca_bundle") or True
    base = f'https://{options["host"]}:{options["port"]}/web_api/'
    payload = {"user": options["username"], "password": options["password"], "read-only": True}
    if options["domain"]:
        payload["domain"] = options["domain"]
    try:
        response = session.post(base + "login", json=payload, timeout=(15, 60), allow_redirects=False)
        response.raise_for_status()
        login_data = response.json()
        sid = login_data.get("sid")
        if not sid:
            raise CollectionError("Check Point login did not return a session ID.")
        if login_data.get("read-only") is False:
            raise CollectionError("Check Point Management API did not grant a read-only session.")
        session.headers["X-chkp-sid"] = sid
        session._fwmigrate_api_version = login_data.get("api-server-version")
        session._fwmigrate_read_only = login_data.get("read-only", True)
        session._fwmigrate_session_timeout = login_data.get("session-timeout")
        domain = login_data.get("domain") if isinstance(login_data.get("domain"), dict) else {}
        session._fwmigrate_domain = sanitize_source_attributes(domain)
        return session, base
    except Exception as exc:
        session.close()
        raise CollectionError("Check Point authentication failed.") from exc


def close_session(session, base):
    try:
        session.post(base + "logout", json={}, timeout=(15, 30), allow_redirects=False)
    except Exception:
        pass
    finally:
        session.close()
