"""HTTP endpoint for Mode 5 FortiGate Portable CLI generation."""

from __future__ import annotations

import json
import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.errors import SourceDecodeError, SourceLimitError
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    _read_uploaded_bytes,
    build_app_dependencies,
)

_LOGGER = logging.getLogger(__name__)


def _parse_str_list(raw: object) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            pass
        return [part.strip() for part in stripped.split(",") if part.strip()]
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if str(x).strip()]
    raise ValueError("Expected a list of names")


def _parse_interface_map(raw: object) -> dict[str, str]:
    if raw is None:
        return {}
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}
        try:
            raw = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError("interface_map must be valid JSON object") from exc
    if not isinstance(raw, dict):
        raise ValueError("interface_map must be an object mapping source to target interface")
    return {str(k).strip(): str(v).strip() for k, v in raw.items() if str(k).strip() and str(v).strip()}


def register_portable_cli_routes(app) -> None:
    """Register /api/fortigate/portable-cli route."""

    @app.route("/api/fortigate/portable-cli", methods=["POST"])
    def fortigate_portable_cli():
        from fwmigrate.application.portable_cli import PortableCliService

        svc = PortableCliService(build_app_dependencies(use_cache=True))
        try:
            uploaded = request.files.get("file")
            if uploaded and uploaded.filename:
                result = svc.generate(
                    raw_bytes=_read_uploaded_bytes(uploaded),
                    filename=uploaded.filename,
                    source_vendor=request.form.get("source_vendor") or request.form.get("vendor") or "fortigate",
                    categories=_parse_str_list(request.form.get("categories")),
                    secret_mode=(request.form.get("secret_mode") or "comment_todo").strip(),
                    vdoms=_parse_str_list(request.form.get("vdoms")),
                    strip_vdom_wrapper=_parse_bool(request.form.get("strip_vdom_wrapper")),
                    interface_map=_parse_interface_map(request.form.get("interface_map")),
                )
            else:
                payload = request.get_json(silent=True, cache=False)
                if not isinstance(payload, dict):
                    raise ValueError("Upload a FortiGate configuration file or send a JSON request.")
                result = svc.generate(
                    source_vendor=payload.get("source_vendor") or "fortigate",
                    source=payload.get("source"),
                    source_digest=payload.get("source_digest"),
                    source_name=payload.get("source_name"),
                    categories=_parse_str_list(payload.get("categories")),
                    secret_mode=str(payload.get("secret_mode") or "comment_todo").strip(),
                    vdoms=_parse_str_list(payload.get("vdoms")),
                    strip_vdom_wrapper=bool(payload.get("strip_vdom_wrapper", False)),
                    interface_map=_parse_interface_map(payload.get("interface_map")),
                )
            return jsonify(result)
        except (ConfigurationDecodeError, SourceDecodeError):
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except SourceLimitError as exc:
            raise SourceSizeError(str(exc)) from exc
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid FortiGate configuration")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("FortiGate Portable CLI generation failed")
            return jsonify({"success": False, "error": "Portable CLI generation failed"}), 500


__all__ = ["register_portable_cli_routes"]
