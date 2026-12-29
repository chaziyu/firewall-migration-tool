from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGProxyPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    uuid: str | None = None
    name: str | None = None
    proxy: str | None = None
    status: str | None = None
    srcintf: list[str] = Field(default_factory=list)
    dstintf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr6: list[str] = Field(default_factory=list)
    dstaddr6: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    action: str | None = None
    schedule: str | None = None
    logtraffic: str | None = None
    logtraffic_start: str | None = None
    comments: str | None = None
    groups: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    poolname: list[str] = Field(default_factory=list)
    utm_status: str | None = None
    profile_type: str | None = None
    profile_group: str | None = None
    profile_protocol_options: str | None = None
    av_profile: str | None = None
    webfilter_profile: str | None = None
    emailfilter_profile: str | None = None
    dlp_profile: str | None = None
    file_filter_profile: str | None = None
    ips_sensor: str | None = None
    application_list: str | None = None
    icap_profile: str | None = None
    cifs_profile: str | None = None
    waf_profile: str | None = None
    ssh_filter_profile: str | None = None
    ssl_ssh_profile: str | None = None
    replacemsg_override_group: str | None = None
    transparent: str | None = None
    webcache: str | None = None
    webcache_https: str | None = None
    http_tunnel_auth: str | None = None
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    service_negate: str | None = None
    internet_service: str | None = None
    internet_service_name: list[str] = Field(default_factory=list)
    internet_service_group: list[str] = Field(default_factory=list)
    internet_service_custom: list[str] = Field(default_factory=list)
    access_proxy: list[str] = Field(default_factory=list)
    access_proxy6: list[str] = Field(default_factory=list)
    disclaimer: str | None = None
    redirect_url: str | None = None
    decryption_traffic_mirror: str | None = None
