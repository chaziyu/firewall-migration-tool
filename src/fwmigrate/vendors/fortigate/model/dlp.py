from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGDLPRecord(BaseModel):
    summary_proto: list[str] | None = None
    file_size: int | None = None
    filter_by: str | None = None
    severity: str | None = None
    type: str | None = None
    filepattern: str | None = None
    name: str | None = None
    id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    action: str | None = None
    comment: str | None = None
    feature_set: str | None = None
    match_type: str | None = None
    protocol: list[str] = Field(default_factory=list)
    sensor: list[str] = Field(default_factory=list)
    dictionary: str | None = None
    count: int | None = None
    data_type: str | None = None
    file_type: list[int | str] = Field(default_factory=list)
    filter_type: str | None = None
    pattern: str | None = None
    verify: str | None = None
    transform: str | None = None
    look_back: int | None = None
    repeat: str | None = None
    eval: str | None = None
    source_path: str
    values: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    children: list[FGDLPRecord] = Field(default_factory=list)
