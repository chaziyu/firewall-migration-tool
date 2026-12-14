"""Transport-independent FortiGate Portable CLI generation service."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceCacheExpired, SourceLimitError, ValidationError
from fwmigrate.application.source.intake import decode_configuration
from fwmigrate.collection.snapshot import MAX_BYTES

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def output_filename(original_name: str) -> str:
    p = Path(os.path.basename(original_name or "") or "fortigate.conf")
    return f"{p.stem}_portable.cli"


class PortableCliService:
    """Generates portable FortiGate CLI scripts from uploaded or cached configurations."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def _ensure_size(self, text: str) -> str:
        limit = int(self.deps.max_source_bytes or MAX_BYTES)
        if len(text) > limit or (not text.isascii() and len(text) * 4 > limit and len(text.encode("utf-8")) > limit):
            raise SourceLimitError("Source configuration exceeds the size limit.")
        return text

    def _extract_loaded_fortigate_text(
        self,
        *,
        source_vendor: str | None,
        source: dict[str, Any] | None = None,
        source_digest: str | None = None,
        source_name: str | None = None,
    ) -> tuple[str, str]:
        vendor = str(source_vendor or "fortigate").strip().lower()
        if vendor != "fortigate":
            raise ValidationError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")

        if isinstance(source, dict) and isinstance(source.get("source_text"), str):
            name = str(source.get("source_name") or "")[:255]
            text = self._ensure_size(source["source_text"])
            return text, name

        if not isinstance(source_digest, str) or not _DIGEST_RE.fullmatch(source_digest.strip()):
            raise ValidationError("Upload a FortiGate configuration file or select a loaded configuration.")
        digest = source_digest.strip()
        name = str(source_name or "")[:255]
        sealed_store = self.deps.sealed_source_store
        sealed_text = sealed_store.get_text("fortigate", digest) if sealed_store is not None else None
        if sealed_text is None:
            raise SourceCacheExpired("Cached source expired; please re-send configuration.")
        return sealed_text, name

    def generate(
        self,
        *,
        raw_bytes: bytes | None = None,
        filename: str | None = None,
        source_vendor: str | None = None,
        source: dict[str, Any] | None = None,
        source_digest: str | None = None,
        source_name: str | None = None,
        categories: list[str] | None = None,
        secret_mode: str = "comment_todo",
        vdoms: list[str] | None = None,
        strip_vdom_wrapper: bool = False,
        interface_map: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if raw_bytes is not None:
            raw_vendor = str(source_vendor or "fortigate").strip().lower()
            if raw_vendor != "fortigate":
                raise ValidationError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")
            limit = int(self.deps.max_source_bytes or MAX_BYTES)
            if len(raw_bytes) > limit:
                raise SourceLimitError("Source configuration exceeds the size limit.")
            source_text = decode_configuration(raw_bytes)
            resolved_name = os.path.basename(filename or "")[:255]
        else:
            source_text, resolved_name = self._extract_loaded_fortigate_text(
                source_vendor=source_vendor,
                source=source,
                source_digest=source_digest,
                source_name=source_name,
            )

        if not source_text.strip():
            raise ValidationError("Configuration input is empty.")
        if source_text.lstrip().startswith("<"):
            raise ValidationError("Portable CLI currently supports FortiGate (.conf / .cfg / .txt) only.")

        from fwmigrate.vendors.fortigate.parser import ParserError
        from fwmigrate.vendors.fortigate.portable_cli import build_fortigate_portable_cli
        from fwmigrate.vendors.fortigate.tokenizer import TokenizerError

        try:
            result = build_fortigate_portable_cli(
                source_text,
                categories=categories,
                secret_mode=secret_mode,
                vdoms=vdoms,
                strip_vdom_wrapper=strip_vdom_wrapper,
                interface_map=interface_map or {},
            )
        except (ParserError, TokenizerError) as exc:
            raise ValidationError(str(exc)) from exc

        return {
            "success": True,
            "filename": resolved_name,
            "output_filename": output_filename(resolved_name),
            **result,
        }
