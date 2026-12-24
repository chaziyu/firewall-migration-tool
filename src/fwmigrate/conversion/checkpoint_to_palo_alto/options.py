"""Explicit Check Point R81 to Palo Alto PAN-OS 11.1 target choices."""

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any


def _text(value: str | None, label: str) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str) or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} must be a non-empty text value")
    return value.strip()


def _normalize_map(raw: Any, label: str) -> MappingProxyType[str, str]:
    if raw is None or raw == "":
        return MappingProxyType({})
    if not isinstance(raw, (dict, MappingProxyType)):
        raise ValueError(f"{label} must be an object mapping")
    cleaned: dict[str, str] = {}
    for key, val in raw.items():
        k = _text(str(key), f"{label} key")
        v = _text(str(val) if val is not None else None, f"{label} value")
        if k and v:
            cleaned[k] = v
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class CPPANMigrationOptions:
    source_domain: str | None = None
    source_gateway: str | None = None
    gaia_gateway: str | None = None
    policy_package: str | None = None
    access_layer: str | None = None
    target_vsys: str = "vsys1"
    virtual_router: str = "default"
    target_version: str = "11.1"
    interface_mapping: dict[str, str] = field(default_factory=dict)
    zone_mapping: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for field_name in ("source_domain", "source_gateway", "gaia_gateway", "policy_package", "access_layer"):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))
        vsys = _text(self.target_vsys, "target_vsys") or "vsys1"
        vr = _text(self.virtual_router, "virtual_router") or "default"
        ver = _text(self.target_version, "target_version") or "11.1"
        if ver != "11.1":
            raise ValueError("target_version must be 11.1")
        object.__setattr__(self, "target_vsys", vsys)
        object.__setattr__(self, "virtual_router", vr)
        object.__setattr__(self, "target_version", ver)
        object.__setattr__(self, "interface_mapping", _normalize_map(self.interface_mapping, "interface_mapping"))
        object.__setattr__(self, "zone_mapping", _normalize_map(self.zone_mapping, "zone_mapping"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_domain": self.source_domain,
            "source_gateway": self.source_gateway,
            "gaia_gateway": self.gaia_gateway,
            "policy_package": self.policy_package,
            "access_layer": self.access_layer,
            "target_vsys": self.target_vsys,
            "virtual_router": self.virtual_router,
            "target_version": self.target_version,
            "interface_mapping": dict(self.interface_mapping),
            "zone_mapping": dict(self.zone_mapping),
        }
