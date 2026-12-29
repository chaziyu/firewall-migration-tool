from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGSwitch8021XPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    user_group: list[str] = Field(default_factory=list)
    mac_auth_bypass: str | None = None
    open_auth: str | None = None
    eap_passthru: str | None = None
    guest_vlan: str | None = None
    auth_fail_vlan: str | None = None
    authserver_timeout_vlan: str | None = None


class FGSwitchLocalAccessPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    mgmt_allowaccess: list[str] = Field(default_factory=list)
    internal_allowaccess: list[str] = Field(default_factory=list)


class FGSwitchPortPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    description: str | None = None
    fortilink: str | None = None
    qos_policy: str | None = None
    vlan_policy: str | None = None
    bounce_port_link: str | None = None
    user_group: list[str] = Field(default_factory=list)
    guest_vlan: str | None = None
    guest_auth_delay: int | None = None
    mac_auth_bypass: str | None = None
    eap_passthru: str | None = None
    radius_timeout_overwrite: str | None = None


class FGSwitchLLDPProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    med_tlvs: list[str] = Field(default_factory=list)
    auto_isl: str | None = None
    auto_isl_hello_timer: int | None = None
    auto_isl_receive_timeout: int | None = None
    auto_isl_port_group: int | None = None


class FGSwitchQoSPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    default_cos: int | None = None
    queue_policy: str | None = None


class FGSwitchVLANPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    description: str | None = None
    fortilink: str | None = None
    vlan: str | None = None
    allowed_vlans: list[str] = Field(default_factory=list)
    untagged_vlans: list[str] = Field(default_factory=list)
    allowed_vlans_all: str | None = None
    discard_mode: str | None = None
