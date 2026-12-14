from typing import Any

from pydantic import BaseModel, Field


class FGInternetServiceName(BaseModel):
    name: str
    internet_service_id: int | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGInternetServiceCustomPortRange(BaseModel):
    id: int | None = None
    start_port: int | None = None
    end_port: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGInternetServiceCustomEntry(BaseModel):
    id: int | None = None
    addr_mode: str | None = None
    protocol: int | None = None
    dst: list[str] = Field(default_factory=list)
    dst6: list[str] = Field(default_factory=list)
    port_ranges: list[FGInternetServiceCustomPortRange] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGInternetServiceCustom(BaseModel):
    name: str
    id: int | None = None
    comment: str | None = None
    reputation: int | None = None
    vdom: str | None = "root"
    entries: list[FGInternetServiceCustomEntry] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
