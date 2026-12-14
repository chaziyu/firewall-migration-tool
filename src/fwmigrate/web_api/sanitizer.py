"""HTTP endpoint for two-mode Configuration Sanitizer (Secrets Only / Full Anonymization)."""

from __future__ import annotations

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


def _sanitized_filename(original_name: str, vendor: str) -> str:
    default_name = "config.xml" if vendor == "palo_alto" else "config.cfg" if vendor == "cisco_asa" else "config.conf"
    p = Path(os.path.basename(original_name or "") or default_name)
    ext = p.suffix or (".xml" if vendor == "palo_alto" else ".cfg" if vendor == "cisco_asa" else ".conf")
    return f"{p.stem}_sanitized{ext}"


def _parse_keywords(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    if isinstance(raw, str):
        return tuple(part.strip() for part in raw.split(",") if part.strip())
    return ()


def _extract_loaded_text(payload: dict) -> tuple[str, str, str | None, bool]:
    from fwmigrate.source_reporting.sanitizer import normalize_sanitizer_vendor

    vendor = normalize_sanitizer_vendor(str(payload.get("source_vendor") or ""))
    if vendor is None:
        raise ValueError("source_vendor is required when sanitizing loaded configuration")

    source = payload.get("source")
    if isinstance(source, dict) and isinstance(source.get("source_text"), str):
        name = str(source.get("source_name") or "")[:255]
        text = _ensure_source_size(source["source_text"])
        return text, name, vendor, True

    digest_arg = payload.get("source_digest")
    if not isinstance(digest_arg, str) or not _DIGEST_RE.fullmatch(digest_arg.strip()):
        raise ValueError("Upload a configuration file or select a loaded configuration.")
    digest = digest_arg.strip()
    name = str(payload.get("source_name") or "")[:255]
    sealed_store = current_app.extensions.get("sealed_source_store") if has_app_context() else None
    sealed_text = sealed_store.get_text(vendor, digest) if sealed_store is not None else None
    if sealed_text is None:
        raise SourceCacheExpiredError("Cached source expired; please re-send configuration.")
    return sealed_text, name, vendor, True


def register_sanitizer_routes(app) -> None:
    """Register /api/source/sanitize route."""

    @app.route("/api/source/sanitize", methods=["POST"])
    def source_sanitize():
        from fwmigrate.source_reporting.sanitizer import (
            SanitizeOptions,
            build_sanitized_diff,
            normalize_sanitizer_vendor,
            sanitize_config,
        )

        try:
            uploaded = request.files.get("file")
            if uploaded and uploaded.filename:
                source_text = _read_uploaded_source(uploaded)
                source_name = os.path.basename(uploaded.filename)[:255]
                raw_vendor = request.form.get("source_vendor") or request.form.get("vendor") or ""
                vendor_hint = normalize_sanitizer_vendor(raw_vendor) if raw_vendor.strip() else None
                mode = (request.form.get("mode") or "secrets_only").strip()
                shift_private = _parse_bool(request.form.get("shift_private_ips"))
                mask_comments_raw = request.form.get("mask_comments")
                mask_comments = True if mask_comments_raw is None else _parse_bool(mask_comments_raw)
                keywords = _parse_keywords(request.form.get("custom_keywords"))
                pre_redacted = False
            else:
                payload = request.get_json(silent=True, cache=False)
                if not isinstance(payload, dict):
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.")
                source_text, source_name, vendor_hint, pre_redacted = _extract_loaded_text(payload)
                mode = str(payload.get("mode") or "secrets_only").strip()
                shift_private = bool(payload.get("shift_private_ips", False))
                mask_comments = bool(payload.get("mask_comments", True))
                keywords = _parse_keywords(payload.get("custom_keywords"))

            if not source_text.strip():
                raise ValueError("Configuration input is empty.")

            options = SanitizeOptions(
                mode=mode,
                shift_private_ips=shift_private,
                mask_comments=mask_comments,
                custom_keywords=keywords,
            )
            result = sanitize_config(
                source_text,
                options,
                filename=source_name,
                vendor=vendor_hint,
            )
            out_filename = _sanitized_filename(source_name, result.vendor)
            diff_lines, diff_truncated = build_sanitized_diff(
                source_text,
                result.sanitized_text,
                fromfile=source_name or "original",
                tofile=out_filename,
            )
            return jsonify({
                "success": True,
                "vendor": result.vendor,
                "mode": result.mode,
                "filename": source_name,
                "output_filename": out_filename,
                "sanitized_text": result.sanitized_text,
                "total_lines": len(result.sanitized_text.splitlines()),
                "diff_lines": diff_lines,
                "diff_truncated": diff_truncated,
                "counts": result.counts,
                "mapping": result.mapping,
                "warnings": result.warnings,
                "parser_valid": result.parser_valid,
                "pre_redacted": pre_redacted,
            })
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid sanitization request")}), 400
        except HTTPException:
            raise
        except Exception:
            _LOGGER.exception("Configuration sanitization failed")
            return jsonify({"success": False, "error": "Configuration sanitization failed"}), 500
