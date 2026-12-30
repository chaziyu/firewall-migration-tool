"""PAN-OS destination NAT translation semantic derivation."""

from __future__ import annotations

from .models import PANDestinationTranslationSemantics


def derive_destination_translation(destination, dynamic) -> PANDestinationTranslationSemantics | None:
    """Derive typed destination-translation semantics from explicit PAN-OS branches."""
    if destination is not None:
        dns_rewrite = getattr(destination, "dns_rewrite", None)
        addresses = (destination.translated_address,) if destination.translated_address else ()
        return PANDestinationTranslationSemantics(
            mode="destination-translation",
            translated_addresses=addresses,
            translated_port=destination.translated_port,
            dns_rewrite_enabled=getattr(dns_rewrite, "enabled", None) if dns_rewrite else None,
            dns_rewrite_direction=getattr(dns_rewrite, "direction", None) if dns_rewrite else None,
        )
    if dynamic is not None:
        dns_rewrite = getattr(dynamic, "dns_rewrite", None)
        addresses = tuple(dynamic.translated_addresses or ())
        return PANDestinationTranslationSemantics(
            mode="dynamic-destination-translation",
            translated_addresses=addresses,
            translated_port=dynamic.translated_port,
            distribution=dynamic.distribution,
            dns_rewrite_enabled=getattr(dns_rewrite, "enabled", None) if dns_rewrite else None,
            dns_rewrite_direction=getattr(dns_rewrite, "direction", None) if dns_rewrite else None,
        )
    return None


__all__ = ["derive_destination_translation"]
