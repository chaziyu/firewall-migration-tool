from typing import Any

from pydantic import BaseModel, Field


class FGSDWANZone(BaseModel):
    name: str

    minimum_sla_meet_members: int | None = None

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )


class FGSDWANMember(BaseModel):
    seq_num: int | None = None

    # Direct source relationships.
    interface: str | None = None
    zone: str | None = None

    gateway: str | None = None
    source: str | None = None

    priority: int | None = None
    cost: int | None = None
    weight: int | None = None

    status: str | None = None

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )


class FGSDWANHealthCheckSLA(BaseModel):
    health_check: str | None = None
    id: int | None = None

    latency_threshold: int | None = None
    jitter_threshold: int | None = None
    packetloss_threshold: int | None = None

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )


class FGSDWANHealthCheck(BaseModel):
    update_static_route: str | None = None
    probe_packets: str | None = None
    name: str

    protocol: str | None = None
    server: str | None = None
    system_dns: str | None = None

    # References SD-WAN member sequence numbers.
    members: list[int] | None = Field(
        default_factory=list
    )

    interval: int | None = None
    probe_timeout: int | None = None
    failtime: int | None = None
    recoverytime: int | None = None
    latency_threshold: int | None = None
    jitter_threshold: int | None = None
    packetloss_threshold: int | None = None
    sla: list[FGSDWANHealthCheckSLA] = Field(
        default_factory=list
    )
    password_configured: bool = False

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )


class FGSDWANServiceSLA(BaseModel):
    health_check: str
    id: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGSDWANService(BaseModel):
    internet_service: str | None = None
    internet_service_name: list[str] | None = None
    internet_service_app_ctrl: list[int] | None = None
    use_shortcut_sla: str | None = None
    load_balance: str | None = None
    id: int | None = None

    name: str | None = None
    mode: str | None = None
    link_cost_factor: str | None = None
    status: str | None = None
    protocol: int | None = None
    start_port: int | None = None
    end_port: int | None = None

    src: list[str] = Field(
        default_factory=list
    )
    dst: list[str] = Field(
        default_factory=list
    )

    # References SD-WAN member sequence numbers.
    priority_members: list[int] | None = Field(
        default_factory=list
    )

    # References SD-WAN zone names.
    priority_zone: list[str] = Field(
        default_factory=list
    )

    # References SD-WAN health-check names.
    health_check: list[str] = Field(
        default_factory=list
    )
    sla: list[FGSDWANServiceSLA] = Field(default_factory=list)

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )




class FGSDWAN(BaseModel):
    vdom: str | None = "root"

    status: str | None = None
    load_balance_mode: str | None = None

    zones: list[FGSDWANZone] = Field(
        default_factory=list
    )
    members: list[FGSDWANMember] = Field(
        default_factory=list
    )
    health_checks: list[FGSDWANHealthCheck] = Field(
        default_factory=list
    )
    services: list[FGSDWANService] = Field(
        default_factory=list
    )

    raw_extra: dict[str, Any] = Field(
        default_factory=dict
    )
    explicit_fields: set[str] = Field(
        default_factory=set
    )
