"""Unified offline conversion package.

Source reporting does not import this package. Conversion pairs share the
ConversionEngine, ConversionPairRegistry, and ConversionCache while keeping
pair-specific vendor semantics, validation, and target-native rendering isolated.
"""

from .builtin import register_builtin_conversion_pairs
from .cache import ConversionCache
from .contracts import (
    AssembledOutput,
    ConversionCapability,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionOutput,
    ConversionPairProvider,
    ConversionSession,
    ConversionStatus,
    UnitContext,
    UnitHandler,
    UnitResult,
)
from .engine import ConversionEngine
from .registry import ConversionPairRegistry, PairRegistration, conversion_pairs

__all__ = [
    "AssembledOutput",
    "ConversionCache",
    "ConversionCapability",
    "ConversionDiagnostic",
    "ConversionEngine",
    "ConversionItem",
    "ConversionItemStatus",
    "ConversionMappingField",
    "ConversionOutput",
    "ConversionPairProvider",
    "ConversionPairRegistry",
    "ConversionSession",
    "ConversionStatus",
    "PairRegistration",
    "UnitContext",
    "UnitHandler",
    "UnitResult",
    "conversion_pairs",
    "register_builtin_conversion_pairs",
]
