"""Explicit, transport-independent service contracts for the application layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, BinaryIO, TypedDict


class AnalysisOptions(TypedDict, total=False):
    scope: str
    family: str
    search: str
    filter: str
    sort: str
    focus: str
    parent: str
    reference_offset: int
    uncertain: bool
    export: str


@dataclass(frozen=True)
class SourceInput:
    """Normalized source input from an upload, inline evidence, snapshot, or cached digest."""

    vendor: str
    evidence: dict[str, Any] | str | None = None
    raw_bytes: bytes | None = None
    filename: str | None = None
    source_digest: str | None = None
    source_name: str | None = None
    session_id: str | None = None
    use_cache: bool = False
    max_bytes: int | None = None
    evidence_id: str | None = None
    cache_only: bool = False


@dataclass(frozen=True)
class AnalysisResult:
    """Vendor-native analysis result and associated source metadata."""

    source_vendor: str
    source_digest: str
    analysis: Any
    source_name: str | None = None
    collection_status: Any = None
    evidence: dict[str, Any] | None = None
    cache_hit: bool = False
    evidence_id: str | None = None
    cache_key: tuple[str, str] | None = None
    analysis_cached: bool = False


@dataclass(frozen=True)
class CollectionRequest:
    """Live device connection and collection parameters."""

    vendor: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MigrationRequest:
    """Directional migration pair request and options."""

    source_vendor: str
    target_vendor: str
    source: AnalysisResult
    target: AnalysisResult | None = None
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ArtifactResult:
    """Generated binary or text artifact ready for HTTP download or filesystem write."""

    filename: str
    mimetype: str
    content: bytes | BinaryIO

    def close(self) -> None:
        """Close file-backed content; byte-backed artifacts need no cleanup."""
        close = getattr(self.content, "close", None)
        if close is not None:
            close()
