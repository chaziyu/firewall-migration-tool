from __future__ import annotations

from dataclasses import dataclass
import xml.etree.ElementTree as ET
from typing import Any, Dict, Literal, Optional

from pydantic import BaseModel, Field, PrivateAttr, computed_field

from .scope import PANSourceScope


@dataclass(frozen=True)
class PANSourceDocument:
    """Parsed PAN-OS XML input retained for source extraction."""

    root: ET.Element
    hostname: Optional[str] = None
    source_version: Optional[str] = None
    detail_version: Optional[str] = None


class PANSourceRecord(BaseModel):
    """A source-faithful PAN-OS XML record.

    This is deliberately close to PAN-OS XML. It is not a portable firewall
    object and carries no vendor defaults or target-generation state.
    """

    kind: str
    source_path: str
    name: Optional[str] = None
    scope: Optional[PANSourceScope] = None
    rulebase_position: Literal["pre", "local", "post"] | None = None
    values: Dict[str, Any] = Field(default_factory=dict)
    record_id: Optional[int] = None
    source_order: Optional[int] = None
    unsupported: bool = False
    source_ancestry: tuple[tuple[str, str | None, int], ...] = Field(default=(), exclude=True)
    _source_element: Optional[ET.Element] = PrivateAttr(default=None)
    _legacy_raw_xml: Optional[str] = PrivateAttr(default=None)

    def __init__(self, **data):
        legacy_raw_xml = data.pop("raw_xml", None)
        super().__init__(**data)
        self._legacy_raw_xml = legacy_raw_xml

    def _retain_source_element(self, element: ET.Element) -> None:
        self._source_element = element

    @property
    def _appendix_element(self) -> Optional[ET.Element]:
        return self._source_element

    @computed_field
    @property
    def raw_xml(self) -> Optional[str]:
        if self._legacy_raw_xml is not None:
            return self._legacy_raw_xml
        if self._source_element is not None:
            return ET.tostring(self._source_element, encoding="unicode")
        return None


class PANExtractionIssue(BaseModel):
    """Safe diagnostic metadata for a failed typed extraction attempt."""

    source_path: str
    source_name: Optional[str] = None
    source_order: Optional[int] = None
    scope: Optional[PANSourceScope] = None
    domain: Optional[str] = None
    exception_type: str
    message: str
