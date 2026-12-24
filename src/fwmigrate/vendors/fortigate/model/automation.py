from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGAutomationTrigger(BaseModel):
    name: str
    vdom: str | None = "root"
    trigger_type: str | None = None
    event_type: str | None = None
    fields: list[dict[str, Any]] = Field(default_factory=list)
    values: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    cli_scope: str = "vdom"


class FGAutomationAction(BaseModel):
    name: str
    vdom: str | None = "root"
    action_type: str | None = None
    status: str | None = None
    delay: int | None = None
    script_configured: bool = False
    email_to_configured: bool = False
    email_from_configured: bool = False
    email_subject_configured: bool = False
    uri_configured: bool = False
    aws_api_key_configured: bool = False
    alicloud_access_key_secret_configured: bool = False
    http_url_configured: bool = False
    http_headers_configured: bool = False
    http_body_configured: bool = False
    http_headers: list[dict[str, Any]] = Field(default_factory=list)
    values: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    cli_scope: str = "vdom"


class FGAutomationStitchAction(BaseModel):
    id: int | None = None
    action: str | None = None
    required: str | None = None
    delay: int | None = None
    order: int = 0


class FGAutomationStitch(BaseModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    trigger: str | None = None
    actions: list[FGAutomationStitchAction] = Field(default_factory=list)
    values: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    cli_scope: str = "vdom"
