"""Explicit Check Point R81 to FortiOS 7.4.6 Central NAT target choices."""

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
class CPFGMigrationOptions:
    source_domain: str | None = None
    source_gateway: str | None = None
    gaia_gateway: str | None = None
    policy_package: str | None = None
    access_layer: str | None = None
    target_vdom: str = "root"
    target_version: str = "7.4.6"
    interface_mapping: dict[str, str] = field(default_factory=dict)
    zone_mapping: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for field_name in ("source_domain", "source_gateway", "gaia_gateway", "policy_package", "access_layer"):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))
        vdom = _text(self.target_vdom, "target_vdom") or "root"
        ver = _text(self.target_version, "target_version") or "7.4.6"
        if ver != "7.4.6":
            raise ValueError("target_version must be 7.4.6")
        object.__setattr__(self, "target_vdom", vdom)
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
            "target_vdom": self.target_vdom,
            "target_version": self.target_version,
            "interface_mapping": dict(self.interface_mapping),
            "zone_mapping": dict(self.zone_mapping),
        }
