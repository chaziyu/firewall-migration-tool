"""Shared evidence and origin primitives for PAN-OS transformation results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ValueOrigin = Literal["EXPLICIT", "INHERITED", "VENDOR_DEFAULT", "DERIVED", "UNKNOWN"]


@dataclass(frozen=True, slots=True)
class PANTransformEvidence:
    """Immutable provenance record attached to derived semantic values."""

    identity: tuple
    field: str
    value: object
    origin: ValueOrigin
    version: str = ""
    reference: str = ""
    note: str = ""


__all__ = ["PANTransformEvidence", "ValueOrigin"]
