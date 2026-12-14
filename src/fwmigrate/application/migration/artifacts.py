"""Transport-independent migration artifact bundle generation."""

from __future__ import annotations

import io
import zipfile
from typing import Any, Mapping

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.application.dependencies import ApplicationDependencies


class MigrationArtifactsService:
    """Packages migration artifacts and source Excel inventories into ZIP bundles."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def build_zip_bundle(
        self,
        *,
        files: Mapping[str, bytes | str],
        bundle_filename: str = "migration_bundle.zip",
    ) -> ArtifactResult:
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arcname, content in files.items():
                    data = content.encode("utf-8") if isinstance(content, str) else content
                    zf.writestr(arcname, data)
            payload = buf.getvalue()
        finally:
            buf.close()
        return ArtifactResult(filename=bundle_filename, mimetype="application/zip", content=payload)

    def build_source_inventory_bytes(self, vendor: str, analysis: Any) -> bytes:
        buf = io.BytesIO()
        try:
            self.deps.source_reporters.get(vendor).export_excel(analysis, buf)
            return buf.getvalue()
        finally:
            buf.close()
