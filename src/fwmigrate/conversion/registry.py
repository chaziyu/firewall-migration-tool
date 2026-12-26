"""Single authoritative registry for supported offline conversion pairs."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from threading import Lock
from typing import Any, Callable

from .contracts import ConversionAdapter, ConversionCapability, PairMigrationPlanner


@dataclass(frozen=True, slots=True)
class PairRegistration:
    pair_id: str
    source_vendor: str
    target_vendor: str
    display_name: str
    target_version: str
    supported_formats: tuple[str, ...]
    output_filename: str
    adapter_module: str
    adapter_class: str
    supported_scopes: tuple[str, ...] = ("full", "addresses", "services", "objects")
    trailing_newline: bool = True
    partial_suffix: bool = True
    converter_version: str = "1"
    cli_module: str | None = None
    _lock: Lock = field(default_factory=Lock, repr=False, compare=False)
    _adapter_box: list[ConversionAdapter] = field(default_factory=list, repr=False, compare=False)

    def load_adapter(self) -> ConversionAdapter:
        with self._lock:
            if not self._adapter_box:
                mod = import_module(self.adapter_module)
                cls = getattr(mod, self.adapter_class)
                self._adapter_box.append(cls())
            return self._adapter_box[0]

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return self.load_adapter().capabilities()

    def run_cli(self, *args: Any, **kwargs: Any) -> Any:
        if not self.cli_module:
            raise ValueError(f"CLI export is not available for '{self.pair_id}'")
        return import_module(self.cli_module).run_cli(*args, **kwargs)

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
            "deployment_available": False,
        }
        if include_capabilities:
            data["capabilities"] = [cap.to_dict() for cap in self.capabilities()]
        return data


class ConversionPairRegistry:
    """Authoritative lookup for all supported directional conversion pairs."""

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


class MigrationPlannerRegistry:
    """Lightweight registry retained for direct pair-planner unit tests."""

    def __init__(self) -> None:
        self._planners: dict[tuple[str, str], PairMigrationPlanner] = {}
        self._loaders: dict[tuple[str, str], Callable[[], PairMigrationPlanner]] = {}

    def register(
        self,
        planner: PairMigrationPlanner,
        *,
        loader: Callable[[], PairMigrationPlanner] | None = None,
    ) -> PairMigrationPlanner:
        key = (planner.source_vendor.casefold(), planner.target_vendor.casefold())
        if key in self._planners:
            raise ValueError(f"Planner '{key[0]}_to_{key[1]}' is already registered")
        self._planners[key] = planner
        if loader is not None:
            self._loaders[key] = loader
        return planner

    def has(self, source_vendor: str, target_vendor: str) -> bool:
        return (source_vendor.strip().casefold(), target_vendor.strip().casefold()) in self._planners

    def get(self, source_vendor: str, target_vendor: str) -> PairMigrationPlanner:
        key = (source_vendor.strip().casefold(), target_vendor.strip().casefold())
        try:
            planner = self._planners[key]
        except KeyError as exc:
            raise KeyError(f"Planner '{key[0]}_to_{key[1]}' is not implemented") from exc
        loader = self._loaders.get(key)
        return loader() if loader is not None else planner


conversion_pairs = ConversionPairRegistry()
migration_planners = MigrationPlannerRegistry()

__all__ = [
    "ConversionPairRegistry",
    "MigrationPlannerRegistry",
    "PairRegistration",
    "conversion_pairs",
    "migration_planners",
]
