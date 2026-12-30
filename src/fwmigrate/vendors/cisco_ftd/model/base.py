"""Vendor-native cisco_ftd base models."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from .evidence.provenance import (
    CiscoFTDSourceProvenance,
    source_provenance_from_record,
    source_scope_from_record,
)
from .scope import CiscoFTDSourceScope
from .source_identity import CiscoFTDSourceIdentity, build_source_identity


class CiscoFTDSourceRecord(BaseModel):
    """Vendor-native record retained from one authoritative FTD source plane."""

    name: Optional[str] = None
    source_id: Optional[str] = None
    source_plane: str
    source_context: Optional[str] = None
    domain_id: Optional[str] = None
    device_id: Optional[str] = None
    explicit_fields: List[str] = Field(default_factory=list)
    source_attributes: Dict[str, Any] = Field(default_factory=dict)
    raw_extra: Dict[str, Any] = Field(default_factory=dict)

    @property
    def source_scope(self) -> CiscoFTDSourceScope:
        """Typed ownership reconstructed from the serialized record fields."""

        return source_scope_from_record(self)

    @property
    def source_provenance(self) -> CiscoFTDSourceProvenance | None:
        """Typed provenance when an explicit safe source locator is available."""

        return source_provenance_from_record(self)

    @property
    def source_identity(self) -> CiscoFTDSourceIdentity | None:
        """Internal identity, separate from public inventory and reference IDs."""

        provenance = self.source_provenance
        if provenance is None:
            return None
        return build_source_identity(
            provenance,
            native_id=self.source_id,
            object_name=self.name,
        )


class CiscoFTDReference(BaseModel):
    source_id: Optional[str] = None
    name: Optional[str] = None
    source_type: Optional[str] = None
    value: Optional[Any] = None
    source_attributes: Dict[str, Any] = Field(default_factory=dict)
