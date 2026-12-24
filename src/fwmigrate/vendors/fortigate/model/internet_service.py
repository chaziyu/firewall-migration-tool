from typing import Any

from pydantic import BaseModel, Field


class FGInternetServiceName(BaseModel):
    name: str
    internet_service_id: int | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
