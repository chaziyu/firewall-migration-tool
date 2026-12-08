"""Conversion options and input validation for Cisco ASA -> FortiGate (7.4.6)."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any


def safe_cli_text(value: str, *, limit: int = 256, allow_empty: bool = False) -> str:
    """Reject control characters and line breaks to prevent CLI injection."""
    if not isinstance(value, str):
        raise ValueError("CLI option value must be a string")
    if not allow_empty and not value:
        raise ValueError("CLI option value cannot be empty")
    if len(value) > limit:
        raise ValueError(f"CLI option value exceeds maximum length {limit}")
    if any((ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch in "\u2028\u2029") for ch in value):
        raise ValueError("CLI option value contains unsafe control characters")
    return value


def _freeze_str_dict(mapping: dict[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not mapping:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in mapping.items()))


def _freeze_override_dict(
    mapping: dict[str, tuple[str, ...] | list[str] | str] | None,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not mapping:
        return ()
    result = []
    for key, raw in sorted((str(k), v) for k, v in mapping.items()):
        if isinstance(raw, str):
            vals = (raw,) if raw else ()
        else:
            vals = tuple(str(x) for x in raw if str(x))
        result.append((key, vals))
    return tuple(result)


@dataclass(frozen=True)
class ASAFGMigrationOptions:
    """Explicit operator options for Cisco ASA -> FortiGate 7.4.6 migration."""

    source_context: str | None = None
    target_vdom: str = "root"
    vdom_mode: str = "single"
    target_version: str = "7.4.6"
    target_firewall_mode: str = "nat"
    central_nat_mode: bool = True
    interface_mapping: dict[str, str] = field(default_factory=dict)
    zone_mapping: dict[str, str] = field(default_factory=dict)
    rename_on_conflict: bool = False
    allow_default_route_egress: bool = False
    egress_overrides: dict[str, tuple[str, ...] | list[str] | str] = field(default_factory=dict)
    timezone_confirmed: bool = False
    central_nat_verified: bool = False
    authorized_configure_interfaces: tuple[str, ...] = ()
    allow_management_allowaccess: dict[str, tuple[str, ...]] = field(default_factory=dict)
    allow_same_security_override: bool = False
    strict_target_snapshot: bool = True

    def __post_init__(self) -> None:
        safe_cli_text(self.target_vdom, limit=31)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", self.target_vdom):
            raise ValueError("target_vdom must contain only [A-Za-z0-9_.-]")
        if self.vdom_mode not in {"single", "multi"}:
            raise ValueError("vdom_mode must be 'single' or 'multi'")
        if self.target_firewall_mode not in {"nat"}:
            raise ValueError("Only FortiOS NAT/Route mode is supported")
        if self.source_context is not None:
            safe_cli_text(self.source_context, limit=128)
        for src, dst in dict(self.interface_mapping).items():
            safe_cli_text(str(src), limit=128)
            safe_cli_text(str(dst), limit=15)
        for src, dst in dict(self.zone_mapping).items():
            safe_cli_text(str(src), limit=128)
            safe_cli_text(str(dst), limit=35)

    def normalized_interface_mapping(self) -> dict[str, str]:
        return dict(_freeze_str_dict(self.interface_mapping))

    def normalized_zone_mapping(self) -> dict[str, str]:
        return dict(_freeze_str_dict(self.zone_mapping))

    def normalized_egress_overrides(self) -> dict[str, tuple[str, ...]]:
        return dict(_freeze_override_dict(self.egress_overrides))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_context": self.source_context,
            "target_vdom": self.target_vdom,
            "vdom_mode": self.vdom_mode,
            "target_version": self.target_version,
            "target_firewall_mode": self.target_firewall_mode,
            "central_nat_mode": self.central_nat_mode,
            "interface_mapping": self.normalized_interface_mapping(),
            "zone_mapping": self.normalized_zone_mapping(),
            "rename_on_conflict": self.rename_on_conflict,
            "allow_default_route_egress": self.allow_default_route_egress,
            "egress_overrides": {k: list(v) for k, v in self.normalized_egress_overrides().items()},
            "timezone_confirmed": self.timezone_confirmed,
            "central_nat_verified": self.central_nat_verified,
            "authorized_configure_interfaces": list(self.authorized_configure_interfaces),
            "allow_same_security_override": self.allow_same_security_override,
            "strict_target_snapshot": self.strict_target_snapshot,
        }
