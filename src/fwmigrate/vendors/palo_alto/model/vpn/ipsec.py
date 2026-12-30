from __future__ import annotations

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANIPsecCryptoProfile(PANNamedSourceModel):
    protocol: str | None = None
    protocols: list[str] | None = None
    esp_encryption: list[str] | None = None
    esp_authentication: list[str] | None = None
    ah_authentication: list[str] | None = None
    dh_group: str | None = None
    lifetime_value: str | None = None
    lifetime_unit: str | None = None


class PANIPsecProxyID(PANNestedSourceModel):
    name: str | None = None
    address_family: str | None = None
    local: str | None = None
    remote: str | None = None
    protocol: str | None = None
    protocol_number: str | None = None
    local_port: str | None = None
    remote_port: str | None = None


class PANIPsecTunnel(PANNamedSourceModel):
    tunnel_interface: str | None = None
    disabled: str | None = None
    key_type: str | None = None
    manual_key_interface: str | None = None
    manual_key_local_ip: str | None = None
    manual_key_local_floating_ip: str | None = None
    ike_gateways: list[str] | None = None
    ipsec_crypto_profile: str | None = None
    tunnel_monitor: str | None = None
    tunnel_monitor_destination_ip: str | None = None
    tunnel_monitor_profile: str | None = None
    tunnel_monitor_proxy_id: str | None = None
    globalprotect_satellite: str | None = None
    manual_key_configured: bool | None = None
    proxy_ids: list[PANIPsecProxyID] | None = None
