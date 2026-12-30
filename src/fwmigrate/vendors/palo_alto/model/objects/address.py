from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANAddress(PANNamedSourceModel):
    ip_netmask: str | None = None
    ip_range: str | None = None
    ip_wildcard: str | None = None
    fqdn: str | None = None
    description: str | None = None
    tags: list[str] | None = None


class PANAddressGroup(PANNamedSourceModel):
    static_members: list[str] | None = None
    dynamic_filter: str | None = None
    description: str | None = None
    tags: list[str] | None = None


class PANRegion(PANNamedSourceModel):
    addresses: list[str] | None = None
    geo_location: dict[str, Any] | None = None
