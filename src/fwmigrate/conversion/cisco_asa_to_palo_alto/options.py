"""Conversion options and input validation for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any


def safe_pan_text(value: str, *, limit: int = 256, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("CLI option value must be a string")
    if not allow_empty and not value:
        raise ValueError("CLI option value cannot be empty")
    if len(value) > limit:
        raise ValueError(f"CLI option value exceeds max length {limit}")
    if any((ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch in "\u2028\u2029") for ch in value):
        raise ValueError("CLI option value contains unsafe control characters")
    return value


@dataclass(frozen=True)
class ASAPAMigrationOptions:
    """Explicit operator options for Cisco ASA -> Palo Alto PAN-OS 11.1 migration."""

    source_context: str | None = None
    target_vsys: str = "vsys1"
    virtual_router: str = "default"
    management_mode: str = "standalone"  # "standalone" only; "panorama" blocked
    target_version: str = "11.1"
    interface_mapping: dict[str, str] = field(default_factory=dict)  # e.g. {"inside": "ethernet1/1"}
    zone_mapping: dict[str, str] = field(default_factory=dict)  # e.g. {"inside": "trust"}
    rename_on_conflict: bool = False
    allow_default_route_egress: bool = False
    egress_overrides: dict[str, tuple[str, ...] | list[str] | str] = field(default_factory=dict)
    timezone_confirmed: bool = False
    allow_same_zone_security_collapse: bool = False
    generate_implicit_security_level_policies: bool = False
    authorized_configure_interfaces: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        safe_pan_text(self.target_vsys, limit=31)
        if not re.fullmatch(r"vsys[0-9]+", self.target_vsys):
            raise ValueError("target_vsys must match 'vsys<N>'")
        safe_pan_text(self.virtual_router, limit=31)
        if self.source_context is not None:
            safe_pan_text(self.source_context, limit=128)
        for src, dst in dict(self.interface_mapping).items():
            safe_pan_text(str(src), limit=128)
            safe_pan_text(str(dst), limit=31)
        for src, dst in dict(self.zone_mapping).items():
            safe_pan_text(str(src), limit=128)
            safe_pan_text(str(dst), limit=31)

    def normalized_interface_mapping(self) -> dict[str, str]:
        return dict(sorted((str(k), str(v)) for k, v in (self.interface_mapping or {}).items()))

    def normalized_zone_mapping(self) -> dict[str, str]:
        return dict(sorted((str(k), str(v)) for k, v in (self.zone_mapping or {}).items()))

    def normalized_egress_overrides(self) -> dict[str, tuple[str, ...]]:
        out: dict[str, tuple[str, ...]] = {}
        for k, v in sorted((str(k), v) for k, v in (self.egress_overrides or {}).items()):
            out[k] = (v,) if isinstance(v, str) else tuple(str(x) for x in v if str(x))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_context": self.source_context,
            "target_vsys": self.target_vsys,
            "virtual_router": self.virtual_router,
            "management_mode": self.management_mode,
            "target_version": self.target_version,
            "interface_mapping": self.normalized_interface_mapping(),
            "zone_mapping": self.normalized_zone_mapping(),
            "rename_on_conflict": self.rename_on_conflict,
            "allow_default_route_egress": self.allow_default_route_egress,
            "egress_overrides": {k: list(v) for k, v in self.normalized_egress_overrides().items()},
            "timezone_confirmed": self.timezone_confirmed,
            "allow_same_zone_security_collapse": self.allow_same_zone_security_collapse,
            "generate_implicit_security_level_policies": self.generate_implicit_security_level_policies,
            "authorized_configure_interfaces": list(self.authorized_configure_interfaces),
        }
