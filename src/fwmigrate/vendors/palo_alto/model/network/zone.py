from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANZone(PANNamedSourceModel):
    network_type: str | None = None
    members: list[str] | None = None
    zone_protection_profile: str | None = None
    packet_buffer_protection: str | None = None
    network_inspection: str | None = None
    pre_nat_user_identification: str | None = None
    pre_nat_device_identification: str | None = None
    pre_nat_source_policy_lookup: str | None = None
    pre_nat_source_ip_downstream: str | None = None
    log_setting: str | None = None
    user_identification: str | None = None
    device_identification: str | None = None
    user_acl_include: list[str] | None = None
    user_acl_exclude: list[str] | None = None
    device_acl_include: list[str] | None = None
    device_acl_exclude: list[str] | None = None


class PANZoneProtectionProfile(PANNamedSourceModel):
    description: str | None = None
    flood: dict[str, Any] | None = None
    scan: list[dict[str, Any]] | None = None
    discard_ip_spoof: str | None = None
    discard_strict_source_routing: str | None = None
    discard_loose_source_routing: str | None = None
    tcp_reject_non_syn: str | None = None
    asymmetric_path: str | None = None
    net_inspection: dict[str, Any] | None = None
    non_ip_protocol: dict[str, Any] | None = None
    discard_ip_frag: str | None = None
    strict_ip_check: str | None = None
