from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGDNSFilterFTGDFilter(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    action: str | None = None
    log: str | None = None


class FGDNSDomainSettings(FGScopedSourceModel):
    domain_filter_table: int | None = None


class FGDNSFortiGuardSettings(FGScopedSourceModel):
    options: list[str] | None = None


class FGDNSDomainFilterEntry(FGScopedSourceModel):
    id: int | None = None
    domain: str | None = None
    type: str | None = None
    action: str | None = None
    status: str | None = None


class FGDNSFilterProfile(FGScopedSourceModel):
    ftgd_dns: FGDNSFortiGuardSettings | None = None
    domain_filter: FGDNSDomainSettings | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    block_action: str | None = None
    redirect_portal: str | None = None
    redirect_portal6: str | None = None
    block_botnet: str | None = None
    safe_search: str | None = None
    youtube_restrict: str | None = None
    log_all_domain: str | None = None
    sdns_ftgd_err_log: str | None = None
    sdns_domain_log: str | None = None
    strip_ech: str | None = None
    external_ip_blocklist: list[str] = Field(default_factory=list)
    transparent_dns_database: list[str] = Field(default_factory=list)
    domain_filter_table: int | None = None
    ftgd_options: list[str] = Field(default_factory=list)
    ftgd_filters: list[FGDNSFilterFTGDFilter] = Field(default_factory=list)


class FGDNSDomainFilterTable(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    comment: str | None = None
    entries: list[FGDNSDomainFilterEntry] = Field(default_factory=list)
