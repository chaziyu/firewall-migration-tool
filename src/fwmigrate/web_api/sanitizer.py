"""HTTP endpoint for Secrets, Identity, and Full configuration sanitization."""

from __future__ import annotations

import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.errors import SourceDecodeError, SourceLimitError
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    _read_uploaded_bytes,
    _source_session_id,
    build_app_dependencies,
)

_LOGGER = logging.getLogger(__name__)


def _parse_keywords(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    if isinstance(raw, str):
        return tuple(part.strip() for part in raw.split(",") if part.strip())
    return ()


def register_sanitizer_routes(app) -> None:
    """Register /api/source/sanitize route."""

    @app.route("/api/source/sanitize", methods=["POST"])
    def source_sanitize():
        # Keep the anonymizer and extraction models off the app startup path.
        from fwmigrate.application.sanitizer import SanitizerService

        svc = SanitizerService(build_app_dependencies(use_cache=True))
        try:
            uploaded = request.files.get("file")
            if uploaded and uploaded.filename:
                mask_comments_raw = request.form.get("mask_comments")
                result = svc.sanitize(
                    raw_bytes=_read_uploaded_bytes(uploaded),
                    filename=uploaded.filename,
                    source_vendor=request.form.get("source_vendor") or request.form.get("vendor") or "",
                    mode=(request.form.get("mode") or "secrets_only").strip(),
                    shift_private_ips=_parse_bool(request.form.get("shift_private_ips")),
                    mask_comments=True if mask_comments_raw is None else _parse_bool(mask_comments_raw),
                    custom_keywords=_parse_keywords(request.form.get("custom_keywords")),
                )
            else:
                payload = request.get_json(silent=True, cache=False)
                if not isinstance(payload, dict):
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.")
                result = svc.sanitize(
                    source_vendor=payload.get("source_vendor"),
                    source=payload.get("source"),
                    source_digest=payload.get("source_digest"),
                    source_name=payload.get("source_name"),
                    session_id=_source_session_id(),
                    mode=str(payload.get("mode") or "secrets_only").strip(),
                    shift_private_ips=bool(payload.get("shift_private_ips", False)),
                    mask_comments=bool(payload.get("mask_comments", True)),
                    custom_keywords=_parse_keywords(payload.get("custom_keywords")),
                )
            return jsonify(result)
        except (ConfigurationDecodeError, SourceDecodeError):
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except SourceLimitError as exc:
            raise SourceSizeError(str(exc)) from exc
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid sanitization request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Configuration sanitization failed")
            return jsonify({"success": False, "error": "Configuration sanitization failed"}), 500
