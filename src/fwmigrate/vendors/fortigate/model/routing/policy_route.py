from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGPolicyRoute(FGScopedSourceModel):
    seq_num: int | None = None
    vdom: str | None = "root"
    address_family: str = "ipv4"
    input_device: list[str] = Field(default_factory=list)
    input_device_negate: str | None = None
    src: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    src_negate: str | None = None
    dst: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    dst_negate: str | None = None
    action: str | None = None
    protocol: int | None = None
    start_port: int | None = None
    end_port: int | None = None
    start_source_port: int | None = None
    end_source_port: int | None = None
    gateway: str | None = None
    output_device: str | None = None
    tos: int | None = None
    tos_mask: int | None = None
    status: str | None = None
    comments: str | None = None
    internet_service_id: list[str] = Field(default_factory=list)
    internet_service_custom: list[str] = Field(default_factory=list)
