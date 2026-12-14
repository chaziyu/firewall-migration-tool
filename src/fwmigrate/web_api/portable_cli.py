"""HTTP endpoint for Mode 5 FortiGate Portable CLI generation."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re

from flask import current_app, has_app_context, jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    _ensure_source_size,
    _read_uploaded_source,
)

_LOGGER = logging.getLogger(__name__)
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class _PortableCliParseError(ValueError):
    """Keep parser-specific imports out of web startup while preserving 400 responses."""


def _build_fortigate_portable_cli(*args, **kwargs):
    from fwmigrate.vendors.fortigate.parser import ParserError
    from fwmigrate.vendors.fortigate.portable_cli import build_fortigate_portable_cli
    from fwmigrate.vendors.fortigate.tokenizer import TokenizerError

    try:
        return build_fortigate_portable_cli(*args, **kwargs)
    except (ParserError, TokenizerError) as exc:
        raise _PortableCliParseError(str(exc)) from exc


def _output_filename(original_name: str) -> str:
    p = Path(os.path.basename(original_name or "") or "fortigate.conf")
    return f"{p.stem}_portable.cli"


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


def _extract_loaded_fortigate_text(payload: dict) -> tuple[str, str]:
    vendor = str(payload.get("source_vendor") or "fortigate").strip().lower()
    if vendor != "fortigate":
        raise ValueError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")

    source = payload.get("source")
    if isinstance(source, dict) and isinstance(source.get("source_text"), str):
        name = str(source.get("source_name") or "")[:255]
        text = _ensure_source_size(source["source_text"])
        return text, name

    digest_arg = payload.get("source_digest")
    if not isinstance(digest_arg, str) or not _DIGEST_RE.fullmatch(digest_arg.strip()):
        raise ValueError("Upload a FortiGate configuration file or select a loaded configuration.")
    digest = digest_arg.strip()
    name = str(payload.get("source_name") or "")[:255]
    sealed_store = current_app.extensions.get("sealed_source_store") if has_app_context() else None
    sealed_text = sealed_store.get_text("fortigate", digest) if sealed_store is not None else None
    if sealed_text is None:
        raise SourceCacheExpiredError("Cached source expired; please re-send configuration.")
    return sealed_text, name


def register_portable_cli_routes(app) -> None:
    """Register /api/fortigate/portable-cli route."""

    @app.route("/api/fortigate/portable-cli", methods=["POST"])
    def fortigate_portable_cli():
        try:
            uploaded = request.files.get("file")
            if uploaded and uploaded.filename:
                raw_vendor = (request.form.get("source_vendor") or request.form.get("vendor") or "fortigate").strip().lower()
                if raw_vendor != "fortigate":
                    raise ValueError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")
                source_text = _read_uploaded_source(uploaded)
                source_name = os.path.basename(uploaded.filename)[:255]
                categories = _parse_str_list(request.form.get("categories"))
                secret_mode = (request.form.get("secret_mode") or "comment_todo").strip()
                vdoms = _parse_str_list(request.form.get("vdoms"))
                strip_vdom_wrapper = _parse_bool(request.form.get("strip_vdom_wrapper"))
                interface_map = _parse_interface_map(request.form.get("interface_map"))
            else:
                payload = request.get_json(silent=True, cache=False)
                if not isinstance(payload, dict):
                    raise ValueError("Upload a FortiGate configuration file or send a JSON request.")
                source_text, source_name = _extract_loaded_fortigate_text(payload)
                categories = _parse_str_list(payload.get("categories"))
                secret_mode = str(payload.get("secret_mode") or "comment_todo").strip()
                vdoms = _parse_str_list(payload.get("vdoms"))
                strip_vdom_wrapper = bool(payload.get("strip_vdom_wrapper", False))
                interface_map = _parse_interface_map(payload.get("interface_map"))

            if not source_text.strip():
                raise ValueError("Configuration input is empty.")

            stripped = source_text.lstrip()
            if stripped.startswith("<"):
                raise ValueError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")

            result = _build_fortigate_portable_cli(
                source_text,
                categories=categories,
                secret_mode=secret_mode,
                vdoms=vdoms,
                strip_vdom_wrapper=strip_vdom_wrapper,
                interface_map=interface_map,
            )
            return jsonify({
                "success": True,
                "filename": source_name,
                "output_filename": _output_filename(source_name),
                **result,
            })
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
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
