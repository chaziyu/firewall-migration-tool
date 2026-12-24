"""Inspect source-local ranges of archived CLI log tables."""

from fwmigrate.tsf.cli_logs import cli_kind
from fwmigrate.tsf.scan_sources import scan_sources
from fwmigrate.tsf.source_catalog import source_category


def check_log_coverage(index, *, continuation=None):
    sources = [(source_category(entry.rel_path), entry.rel_path,
                "Unscanned" if getattr(entry, "is_text", True) else "Unsupported")
               for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path)
               if cli_kind(entry.rel_path) in ("globalprotect", "system", "config")]
    _, coverage, token, progress = scan_sources(
        index, sources, scope=["log coverage"], start="", end="", continuation=continuation, metadata_only=True,
    )
    return {"success": True, "coverage": coverage, "continuation": token, "progress": progress}
