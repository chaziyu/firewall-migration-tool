"""Single authoritative registry for supported offline conversion pairs."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from threading import Lock
from typing import Any

from .contracts import ConversionCapability, ConversionPairProvider


@dataclass(frozen=True, slots=True)
class PairRegistration:
    pair_id: str
    source_vendor: str
    target_vendor: str
    display_name: str
    target_version: str
    supported_formats: tuple[str, ...]
    output_filename: str
    provider_module: str
    provider_class: str
    supported_scopes: tuple[str, ...] = ("full", "addresses", "services", "objects")
    trailing_newline: bool = True
    partial_suffix: bool = True
    converter_version: str = "2"
    _lock: Lock = field(default_factory=Lock, repr=False, compare=False)
    _provider_box: list[ConversionPairProvider] = field(default_factory=list, repr=False, compare=False)

    def load_provider(self) -> ConversionPairProvider:
        with self._lock:
            if not self._provider_box:
                mod = import_module(self.provider_module)
                cls = getattr(mod, self.provider_class)
                self._provider_box.append(cls())
            return self._provider_box[0]

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return self.load_provider().capabilities()

    def public_metadata(self, *, include_capabilities: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "pair_id": self.pair_id,
            "source_vendor": self.source_vendor,
            "target_vendor": self.target_vendor,
            "display_name": self.display_name,
            "target_version": self.target_version,
            "supported_formats": list(self.supported_formats),
            "supported_scopes": list(self.supported_scopes),
            "output_filename": self.output_filename,
            "export_available": True,
            "offline_only": True,
        }
        if include_capabilities:
            data["capabilities"] = [cap.to_dict() for cap in self.capabilities()]
        return data


class ConversionPairRegistry:
    """Single authoritative lookup for all supported directional conversion pairs."""

    def __init__(self) -> None:
        self._by_pair: dict[str, PairRegistration] = {}
        self._by_vendors: dict[tuple[str, str], PairRegistration] = {}

    def register(self, registration: PairRegistration) -> PairRegistration:
        key = (registration.source_vendor.casefold(), registration.target_vendor.casefold())
        if registration.pair_id in self._by_pair or key in self._by_vendors:
            raise ValueError(f"Conversion pair '{registration.pair_id}' is already registered")
        self._by_pair[registration.pair_id] = registration
        self._by_vendors[key] = registration
        return registration

    def has(self, source_vendor: str, target_vendor: str) -> bool:
        return (source_vendor.strip().casefold(), target_vendor.strip().casefold()) in self._by_vendors

    def has_pair(self, pair_id: str) -> bool:
        return pair_id.strip().casefold() in self._by_pair

    def get(self, source_vendor: str, target_vendor: str) -> PairRegistration:
        key = (source_vendor.strip().casefold(), target_vendor.strip().casefold())
        try:
            return self._by_vendors[key]
        except KeyError as exc:
            raise KeyError(f"Conversion pair '{key[0]}_to_{key[1]}' is not supported") from exc

    def get_pair(self, pair_id: str) -> PairRegistration:
        normalized = pair_id.strip().casefold()
        try:
            return self._by_pair[normalized]
        except KeyError as exc:
            raise KeyError(f"Conversion pair '{normalized}' is not supported") from exc

    def list(self) -> tuple[PairRegistration, ...]:
        return tuple(self._by_pair[k] for k in sorted(self._by_pair))


conversion_pairs = ConversionPairRegistry()

__all__ = [
    "ConversionPairRegistry",
    "PairRegistration",
    "conversion_pairs",
]
