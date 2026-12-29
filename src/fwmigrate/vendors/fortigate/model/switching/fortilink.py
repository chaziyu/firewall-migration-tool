from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGFortiLinkNACPorts(FGScopedSourceModel):
    onboarding_vlan: str | None = None
    lan_segment: str | None = None
    nac_lan_interface: str | None = None
    nac_segment_vlans: list[str] = Field(default_factory=list)
    parent_key: str | None = None
    member_change: int | None = None


class FGFortiLinkSettings(FGScopedSourceModel):
    name: str
    vdom: str | None = None
    fortilink: str | None = None
    inactive_timer: int | None = None
    link_down_flush: str | None = None
    nac_ports: FGFortiLinkNACPorts | None = None
