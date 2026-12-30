"""PAN-OS NAT transformation package."""

from __future__ import annotations

from .destination_translation import derive_destination_translation
from .match import derive_nat_match
from .models import (
    PANDerivedNAT,
    PANDestinationTranslationSemantics,
    PANNATMatchSemantics,
    PANSourceTranslationSemantics,
)
from .source_translation import derive_source_translation
from .transformer import transform_nat

__all__ = [
    "PANDerivedNAT",
    "PANDestinationTranslationSemantics",
    "PANNATMatchSemantics",
    "PANSourceTranslationSemantics",
    "derive_destination_translation",
    "derive_nat_match",
    "derive_source_translation",
    "transform_nat",
]
