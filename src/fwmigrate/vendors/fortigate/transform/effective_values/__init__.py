"""Effective-value resolution and lookup compatibility interface."""
from .resolver import FGEffectiveValue, derive_effective_values, resolve_vpn_field
from .index import EffectiveValueIndex, effective_value

__all__ = [
    "FGEffectiveValue", "derive_effective_values", "resolve_vpn_field", "effective_value",
    "EffectiveValueIndex",
]
