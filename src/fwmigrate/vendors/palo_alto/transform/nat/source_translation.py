"""PAN-OS source NAT translation semantic derivation."""

from __future__ import annotations

from ..common.normalization import normalize_bool_flag
from .models import PANSourceTranslationSemantics


def derive_source_translation(source) -> PANSourceTranslationSemantics | None:
    """Derive typed source-translation semantics from an explicit PAN-OS branch."""
    if source is None:
        return None
    addresses: list[str] = []
    if getattr(source, "translated_address", None):
        addresses.append(source.translated_address)
    if getattr(source, "translated_addresses", None):
        addresses.extend(source.translated_addresses)
    bi_raw = getattr(source, "bi_directional", None)
    return PANSourceTranslationSemantics(
        mode=getattr(source, "translation_type", None),
        translated_addresses=tuple(addresses),
        interface=getattr(source, "interface", None),
        interface_ip=getattr(source, "ip", None),
        bidirectional=normalize_bool_flag(bi_raw) if bi_raw is not None else None,
        has_fallback=bool(getattr(source, "fallback", None)),
    )


__all__ = ["derive_source_translation"]
