"""Transport-independent configuration sanitizer application service."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceCacheExpired, SourceLimitError, ValidationError
from fwmigrate.application.source.intake import decode_configuration
from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.sanitization.config_anonymizer import (
    SanitizeOptions,
    build_sanitized_diff,
    normalize_sanitizer_vendor,
    sanitize_config,
)

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def sanitized_filename(original_name: str, vendor: str) -> str:
    default_name = "config.xml" if vendor == "palo_alto" else "config.cfg" if vendor == "cisco_asa" else "config.conf"
    p = Path(os.path.basename(original_name or "") or default_name)
    ext = p.suffix or (".xml" if vendor == "palo_alto" else ".cfg" if vendor == "cisco_asa" else ".conf")
    return f"{p.stem}_sanitized{ext}"


class SanitizerService:
    """Runs secrets, identifier-only, or full configuration sanitization."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def _ensure_size(self, text: str) -> str:
        limit = int(self.deps.max_source_bytes or MAX_BYTES)
        if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
            raise SourceLimitError("Source configuration exceeds the size limit.")
        return text

    def resolve_loaded_text(
        self,
        *,
        source_vendor: str | None,
        source: dict[str, Any] | None = None,
        source_digest: str | None = None,
        source_name: str | None = None,
        session_id: str | None = None,
    ) -> tuple[str, str, str]:
        vendor = normalize_sanitizer_vendor(str(source_vendor or ""))
        if vendor is None:
            raise ValidationError("source_vendor is required when sanitizing loaded configuration")

        if isinstance(source, dict) and isinstance(source.get("source_text"), str):
            name = str(source.get("source_name") or "")[:255]
            text = self._ensure_size(source["source_text"])
            return text, name, vendor

        if not isinstance(source_digest, str) or not _DIGEST_RE.fullmatch(source_digest.strip()):
            raise ValidationError("Upload a configuration file or select a loaded configuration.")
        digest = source_digest.strip()
        name = str(source_name or "")[:255]
        coordinator = self.deps.session_coordinator
        if coordinator is not None:
            sealed_text = coordinator.get_source_text(session_id, vendor, digest)
        else:
            sealed_store = self.deps.sealed_source_store
            sealed_text = sealed_store.get_text(vendor, digest) if sealed_store is not None else None
        if sealed_text is None:
            raise SourceCacheExpired("Cached source expired; please re-send configuration.")
        return sealed_text, name, vendor

    def sanitize(
        self,
        *,
        raw_bytes: bytes | None = None,
        filename: str | None = None,
        source_vendor: str | None = None,
        source: dict[str, Any] | None = None,
        source_digest: str | None = None,
        source_name: str | None = None,
        session_id: str | None = None,
        mode: str = "secrets_only",
        shift_private_ips: bool = False,
        mask_comments: bool = True,
        custom_keywords: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        if raw_bytes is not None:
            limit = int(self.deps.max_source_bytes or MAX_BYTES)
            if len(raw_bytes) > limit:
                raise SourceLimitError("Source configuration exceeds the size limit.")
            source_text = decode_configuration(raw_bytes)
            resolved_name = os.path.basename(filename or "")[:255]
            vendor_hint = normalize_sanitizer_vendor(source_vendor) if (source_vendor or "").strip() else None
            pre_redacted = False
        else:
            source_text, resolved_name, vendor_hint = self.resolve_loaded_text(
                source_vendor=source_vendor,
                source=source,
                source_digest=source_digest,
                source_name=source_name,
                session_id=session_id,
            )
            pre_redacted = True

        if not source_text.strip():
            raise ValidationError("Configuration input is empty.")

        options = SanitizeOptions(
            mode=mode,
            shift_private_ips=shift_private_ips,
            mask_comments=mask_comments,
            custom_keywords=custom_keywords,
        )
        result = sanitize_config(
            source_text,
            options,
            filename=resolved_name,
            vendor=vendor_hint,
        )
        out_filename = sanitized_filename(resolved_name, result.vendor)
        diff_lines, diff_truncated = build_sanitized_diff(
            source_text,
            result.sanitized_text,
            fromfile=resolved_name or "original",
            tofile=out_filename,
        )
        return {
            "success": True,
            "vendor": result.vendor,
            "mode": result.mode,
            "filename": resolved_name,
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
        }
