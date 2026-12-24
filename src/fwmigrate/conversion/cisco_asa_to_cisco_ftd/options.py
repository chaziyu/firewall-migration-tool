"""Explicit Cisco ASA to Cisco FMC/FTD target choices."""

from dataclasses import dataclass, field
from ipaddress import ip_address
import re
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID


def _text(value: str | None, label: str) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str) or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} must be a non-empty text value")
    return value.strip()


def _normalize_zone_mapping(raw: Any) -> MappingProxyType[str, str]:
    if raw is None or raw == "":
        return MappingProxyType({})
    if not isinstance(raw, (dict, MappingProxyType)):
        raise ValueError("zone_mapping must be a mapping of ASA interface nameif to FMC security zone")
    cleaned: dict[str, str] = {}
    for key, val in raw.items():
        k = _text(str(key), "zone_mapping key")
        v = _text(str(val) if val is not None else None, "zone_mapping value")
        if k and v:
            cleaned[k] = v
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class ASAFtdMigrationOptions:
    source_context: str | None = None
    manager_target: str | None = None
    domain_id: str | None = None
    domain_name: str | None = None
    fmc_api_version: str | None = "7.7.0"
    policy_name: str | None = None
    nat_policy_name: str | None = None
    target_device_id: str | None = None
    target_device_name: str | None = None
    target_mode: str = "new"
    zone_mapping: dict[str, str] = field(default_factory=dict)
    allow_default_route_egress: bool = True

    def __post_init__(self) -> None:
        if self.target_mode not in {"new", "existing"}:
            raise ValueError("target_mode must be new or existing")
        for field_name in (
            "source_context",
            "manager_target",
            "domain_id",
            "domain_name",
            "fmc_api_version",
            "policy_name",
            "nat_policy_name",
            "target_device_id",
            "target_device_name",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))

        if self.domain_id is not None:
            try:
                parsed_id = UUID(self.domain_id)
            except ValueError as exc:
                raise ValueError("domain_id must be an explicit FMC domain UUID") from exc
            object.__setattr__(self, "domain_id", str(parsed_id))

        if self.manager_target is not None:
            try:
                parsed = urlsplit("https://" + self.manager_target)
                host = parsed.hostname
                port = parsed.port
                if (
                    not host
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.path
                    or parsed.query
                    or parsed.fragment
                    or (port is not None and port == 0)
                ):
                    raise ValueError
                try:
                    ip_address(host)
                except ValueError:
                    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
                        raise ValueError from None
                    if (
                        any(
                            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                            for label in host.split(".")
                        )
                        or len(host) > 253
                    ):
                        raise ValueError from None
            except ValueError as exc:
                raise ValueError("manager_target must be an FMC hostname or IP with an optional port") from exc

        object.__setattr__(self, "zone_mapping", _normalize_zone_mapping(self.zone_mapping))
        object.__setattr__(self, "allow_default_route_egress", bool(self.allow_default_route_egress))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_context": self.source_context,
            "manager_target": self.manager_target,
            "domain_id": self.domain_id,
            "domain_name": self.domain_name,
            "fmc_api_version": self.fmc_api_version,
            "policy_name": self.policy_name,
            "nat_policy_name": self.nat_policy_name,
            "target_device_id": self.target_device_id,
            "target_device_name": self.target_device_name,
            "target_mode": self.target_mode,
            "zone_mapping": dict(self.zone_mapping),
            "allow_default_route_egress": self.allow_default_route_egress,
        }
