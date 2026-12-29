from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGDNSDatabaseEntry(FGScopedSourceModel):
    id: int | None = None
    status: str | None = None
    type: str | None = None
    ttl: int | None = None
    preference: int | None = None
    ip: str | None = None
    ipv6: str | None = None
    hostname: str | None = None
    canonical_name: str | None = None


class FGDNSSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    primary: str | None = None
    secondary: str | None = None
    protocol: str | None = None
    ssl_certificate: str | None = None
    server_hostname: str | None = None
    domain: list[str] = Field(default_factory=list)
    ip6_primary: str | None = None
    ip6_secondary: str | None = None
    timeout: int | None = None
    retry: int | None = None
    dns_cache_limit: int | None = None
    dns_cache_ttl: int | None = None
    source_ip: str | None = None
    interface_select_method: str | None = None
    interface: list[str] = Field(default_factory=list)
    dns_over_tls: str | None = None


class FGDNSDatabase(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    domain: str | None = None
    type: str | None = None
    view: str | None = None
    authoritative: str | None = None
    forwarder: list[str] = Field(default_factory=list)
    dns_entries: list[FGDNSDatabaseEntry] = Field(default_factory=list)
    explicit_fields: set[str] = Field(default_factory=set)
