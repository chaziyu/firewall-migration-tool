from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGFortiGuard(FGScopedSourceModel):
    vdom: str | None = "root"
    fortiguard_anycast: str | None = None
    fortiguard_anycast_source: str | None = None
    protocol: str | None = None
    port: int | None = None
    service_account_id: str | None = None
    load_balance_servers: str | None = None
    auto_join_forticloud: int | None = None
    update_server_location: str | None = None
    sandbox_region: str | None = None
    webfilter_sdns_server_ip: str | None = None
    webfilter_sdns_server_port: str | None = None
    webfilter_cache: str | None = None
    webfilter_cache_ttl: int | None = None
    webfilter_timeout: int | None = None
    antispam_cache: str | None = None
    antispam_cache_ttl: int | None = None
    antispam_timeout: int | None = None
    outbreak_prevention_cache: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    ddns_server_ip: str | None = None
    ddns_server_port: str | None = None
