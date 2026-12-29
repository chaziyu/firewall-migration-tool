from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGNACPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    source_path: str = "user nac-policy"
    category: str | None = None
    description: str | None = None
    ems_tag: str | None = None
    family: str | None = None
    firewall_address: str | None = None
    fortivoice_tag: str | None = None
    host: str | None = None
    hw_vendor: str | None = None
    hw_version: str | None = None
    mac: str | None = None
    match_period: int | None = None
    match_type: str | None = None
    os: str | None = None
    severity: list[int] = Field(default_factory=list)
    src: str | None = None
    ssid_policy: str | None = None
    status: str | None = None
    sw_version: str | None = None
    switch_fortilink: str | None = None
    switch_group: list[str] = Field(default_factory=list)
    switch_mac_policy: str | None = None
    type: str | None = None
    user: str | None = None
    user_group: str | None = None
    assign_vlan: str | None = None
    matched_devices: int | None = None
    mode: str | None = None
    onboarding_vlan: str | None = None
    auto_auth: str | None = None
    bounce_nac_port: str | None = None
    inactive_timer: int | None = None
    link_down_flush: str | None = None
