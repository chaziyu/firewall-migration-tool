"""Internal identity for one Cisco FTD source record."""

from __future__ import annotations

from dataclasses import dataclass

from .evidence.provenance import CiscoFTDSourceProvenance
from .scope import CiscoFTDSourceScope


@dataclass(frozen=True, slots=True)
class CiscoFTDSourceIdentity:
    """Hashable identity for a source record, separate from reference lookup."""

    scope: CiscoFTDSourceScope
    source_plane: str
    source_path: str
    native_id: str | None
    object_name: str | None
    parent_keys: tuple[str, ...] = ()
    occurrence: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source_plane, str) or not self.source_plane:
            raise ValueError("source_plane must be non-empty")
        if not isinstance(self.source_path, str) or not self.source_path:
            raise ValueError("source_path must be non-empty")
        if self.occurrence is not None and (
            not isinstance(self.occurrence, int)
            or isinstance(self.occurrence, bool)
            or self.occurrence < 0
        ):
            raise ValueError("occurrence must be non-negative")
        if any(not isinstance(key, str) for key in self.parent_keys):
            raise ValueError("parent_keys must contain only strings")
        object.__setattr__(self, "parent_keys", tuple(self.parent_keys))


def build_source_identity(
    provenance: CiscoFTDSourceProvenance,
    *,
    native_id: str | None,
    object_name: str | None,
) -> CiscoFTDSourceIdentity:
    """Build identity from explicit provenance and the record's native fields."""

    occurrence = provenance.occurrence
    if occurrence is None:
        occurrence = provenance.record_position
    return CiscoFTDSourceIdentity(
        scope=provenance.scope,
        source_plane=provenance.source_plane,
        source_path=provenance.source_path,
        native_id=native_id,
        object_name=object_name,
        parent_keys=provenance.parent_keys,
        occurrence=occurrence,
    )
